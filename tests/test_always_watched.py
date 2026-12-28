"""A server is watched if it is set up and trusted, without another `/setup` change or restart."""

from __future__ import annotations

import asyncio
import datetime as dt
import io
import json
import logging
import sqlite3
from collections.abc import Awaitable, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import discord
import pytest

from community_watcher import cli, gateway
from community_watcher.alerts.model import Alert
from community_watcher.config import AppConfig, SecretStr, Severity, SlackAlertConfig
from community_watcher.delivery.base import Delivered
from community_watcher.delivery.outbox import DeliveryManager
from community_watcher.gateway import (
    SETUP_NOT_ACTIVE_YET,
    AuditEntry,
    ChannelMessage,
    DiscordPyClient,
    GuildSnapshot,
    MemberLookupOutcome,
    MemberLookupStatus,
    PresenceState,
    SelfMemberSnapshot,
    WatcherRuntime,
)
from community_watcher.setup_state import SetupController
from community_watcher.store import Store
from tests.fake_gateway import FakeDiscordBackend

SERVER_ID = "111111111111111111"
OTHER_SERVER_ID = "121212121212121212"
OWNER_ID = "222222222222222222"
WATCHER_ID = "999000000000000001"
NOW = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=dt.UTC)
WICK_ID = "536991182035746816"
ENV = {"DISCORD_TOKEN": "FAKE_ALWAYS_WATCHED_TOKEN"}
FAILED = "Saved settings aren't active yet"
RECOVERED = "Saved settings are active"


class _Guild:
    """A server the operator owns, with Wick in it."""

    def __init__(self, server_id: str = SERVER_ID, *, unavailable: bool = False) -> None:
        self.id = int(server_id)
        self.name = f"Server {server_id}"
        self.owner_id = None if unavailable else int(OWNER_ID)
        self.unavailable = unavailable
        self.roles: list[Any] = []
        self.lookups = 0

    def come_back(self) -> None:
        self.unavailable = False
        self.owner_id = int(OWNER_ID)

    async def fetch_member(self, uid: int) -> Any:
        self.lookups += 1
        if uid == int(WICK_ID):
            return SimpleNamespace(id=uid, bot=True, name="Wick", display_name="Wick")
        raise discord.NotFound(cast(Any, SimpleNamespace(status=404, reason="Not Found")), "x")


class _Client(DiscordPyClient):
    """The real client with Discord replaced by `guilds`; `script` plays the gateway session."""

    guild_list: tuple[_Guild, ...] = ()
    script: Callable[[_Client], Awaitable[None]]
    dms: list[str]
    synced: list[int]
    sync_error: Exception | None = None
    operators: frozenset[str] | None = frozenset({OWNER_ID})  # None: Discord doesn't answer
    kicks: tuple[AuditEntry, ...] = ()

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        raw = cast(Any, self)
        raw._connection.user = SimpleNamespace(id=int(WATCHER_ID))
        raw._connection._guilds = {g.id: g for g in self.guild_list}
        self.operator_ids = frozenset({OWNER_ID})

        async def _sync(*, guild: Any = None) -> list[Any]:
            type(self).synced.append(guild.id)
            error = type(self).sync_error
            if error is not None:
                raise error
            return []

        raw.tree.sync = _sync

    async def start(self, token: str, *, reconnect: bool = True) -> None:
        await type(self).script(self)
        raise asyncio.CancelledError

    def is_connected(self) -> bool:
        return self._gateway_connected

    def get_guild(self, server_id: str) -> GuildSnapshot | None:  # type: ignore[override]
        for g in self.guild_list:
            if str(g.id) == server_id:
                return GuildSnapshot(
                    guild_id=server_id,
                    name=g.name,
                    available=not g.unavailable,
                    everyone_role_id=server_id,
                    role_permissions={server_id: 66688},
                    channels=(),
                )
        return None

    async def fetch_self_member(self, server_id: str) -> SelfMemberSnapshot:
        return SelfMemberSnapshot(user_id=WATCHER_ID, role_ids=(server_id,))

    async def fetch_member(self, server_id: str, user_id: str) -> MemberLookupOutcome:
        return MemberLookupOutcome(status=MemberLookupStatus.NOT_FOUND)

    async def query_members_with_presences(self, server_id: str, user_ids: Any) -> Any:
        return dict.fromkeys(user_ids, PresenceState.ONLINE)

    async def application_info(self) -> Any:
        operators = type(self).operators
        if operators is None:
            raise TimeoutError("secret text")
        accepted = discord.TeamMembershipState.accepted
        members = [SimpleNamespace(id=int(o), membership_state=accepted) for o in operators]
        return SimpleNamespace(team=SimpleNamespace(owner_id=None, members=members))

    async def fetch_audit_logs(self, server_id: str, **kwargs: Any) -> Any:
        after = int(kwargs.get("after_id") or 0)
        return [e for e in type(self).kicks if int(e.entry_id) > after]

    async def fetch_channel_history_first_read(self, *args: Any, **kwargs: Any) -> Any:
        return list[ChannelMessage]()

    async def shared_guild_ids_for_user(self, user_id: str) -> set[str]:
        return {SERVER_ID}

    async def send_dm(self, user_id: str, content: str, allowed_mentions: Any) -> None:
        type(self).dms.append(content)

    def watched(self) -> set[str]:
        """The servers polls really check."""
        assert self.runtime is not None
        return set(cast(Any, self.runtime)._servers_by_id)

    async def polls(self, count: int) -> None:
        """Let `count` more polls finish."""
        runtime = cast(Any, self.runtime)
        for _ in range(count):
            done = asyncio.Event()
            original = runtime._on_poll_complete

            async def _complete(
                run: Callable[[], Awaitable[None]] = original, evt: asyncio.Event = done
            ) -> None:
                try:
                    await run()
                finally:
                    evt.set()

            runtime._on_poll_complete = _complete
            runtime.trigger_poll()
            await asyncio.wait_for(done.wait(), timeout=10)
            runtime._on_poll_complete = original

    def told(self, title: str) -> int:
        return sum(title in dm for dm in type(self).dms)


def _run_watcher(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    script: Callable[[_Client], Awaitable[None]],
    *guilds: _Guild,
    env: dict[str, str] | None = None,
) -> type[_Client]:
    """Run `community-watcher run` in Zero-YAML mode, with `script` as the gateway session."""

    class _Session(_Client):
        guild_list = guilds
        dms: list[str] = []  # noqa: RUF012
        synced: list[int] = []  # noqa: RUF012

    failures: list[Exception] = []

    async def _scripted(client: _Client) -> None:
        try:
            await script(client)
        except Exception as exc:  # raised below: the watcher would only reconnect
            failures.append(exc)

    _Session.script = staticmethod(_scripted)  # type: ignore[assignment]
    monkeypatch.setattr(cli, "DiscordPyClient", _Session)
    keep_handlers = cli.configure_logging

    def _configure_logging(*, secrets: tuple[str, ...], **_kwargs: Any) -> logging.Handler:
        return keep_handlers(secrets=secrets, stream=io.StringIO())

    monkeypatch.setattr(cli, "configure_logging", _configure_logging)
    root = logging.getLogger()
    before = list(root.handlers)
    try:
        args = (
            cast(Any, cli)._build_parser().parse_args(["run", "--data-dir", str(tmp_path / "data")])
        )
        asyncio.run(
            cli._cmd_run(  # pyright: ignore[reportPrivateUsage]
                args,
                env=env or ENV,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                deps=cli.CliDeps(),
            )
        )
    finally:
        root.handlers[:] = before
    if failures:
        raise failures[0]
    return _Session


def _break_apply(
    monkeypatch: pytest.MonkeyPatch, where: str, *, times: int, error: Exception
) -> dict[str, int]:
    """Make the next `times` calls of one step of applying the settings fail."""
    owner = {"purge_removed_servers": Store, "update_destinations": DeliveryManager}[where]
    original = getattr(owner, where)
    state = {"left": times, "failed": 0}

    def _step(self: Any, *args: Any, **kwargs: Any) -> Any:
        if state["left"] > 0:
            state["left"] -= 1
            state["failed"] += 1
            raise error
        return original(self, *args, **kwargs)

    monkeypatch.setattr(owner, where, _step)
    return state


LOCKED = sqlite3.OperationalError("database is locked")


# --- Saved, but applying the settings fails ---


@pytest.mark.parametrize("where", ["purge_removed_servers", "update_destinations"])
@pytest.mark.parametrize("set_up", ["at-startup", "on-join"])
def test_server_saved_while_applying_fails_is_watched_after_the_next_poll(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str, set_up: str
) -> None:
    guild = _Guild()

    async def _script(client: _Client) -> None:
        guilds = cast(Any, client)._connection._guilds
        if set_up == "on-join":
            guilds.clear()
            await client.on_ready()
            guilds[guild.id] = guild
        broken = _break_apply(monkeypatch, where, times=1, error=LOCKED)
        if set_up == "on-join":
            await client.on_guild_join(cast(Any, guild))
        else:
            await client.on_ready()
        assert broken["failed"] == 1

        await client.polls(2)
        assert client.watched() == {SERVER_ID}
        # Its first audit-log catch-up ran too, so what happened meanwhile was read.
        store = cast(Any, client.runtime)._store
        assert store.get_audit_cursor(SERVER_ID) is not None
        assert client.told(FAILED) == 0  # the first retry worked: nothing to report

    _run_watcher(tmp_path, monkeypatch, _script, guild)


def test_owner_is_told_once_when_applying_keeps_failing_and_once_when_it_works(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    first, second = _Guild(), _Guild(OTHER_SERVER_ID)

    async def _script(client: _Client) -> None:
        guilds = cast(Any, client)._connection._guilds
        del guilds[second.id]
        await client.on_ready()
        guilds[second.id] = second
        broken = _break_apply(monkeypatch, "update_destinations", times=5, error=LOCKED)
        await client.on_guild_join(cast(Any, second))
        assert client.watched() == {SERVER_ID}
        looked_up = second.lookups

        await client.polls(4)
        await asyncio.sleep(0.1)
        assert broken["failed"] == 5
        assert (client.told(FAILED), client.told(RECOVERED)) == (1, 0)

        await client.polls(3)
        await asyncio.sleep(0.1)
        assert client.watched() == {SERVER_ID, OTHER_SERVER_ID}
        assert (client.told(FAILED), client.told(RECOVERED)) == (1, 1)
        assert second.lookups == looked_up  # retrying asks Discord nothing

    with caplog.at_level(logging.INFO):
        _run_watcher(tmp_path, monkeypatch, _script, first, second)
    logged = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert logged.count("saved_config_apply_failed error=OperationalError retry=next_poll") == 1


def test_setup_change_that_is_saved_but_not_applied_says_so_and_takes_effect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guild = _Guild()

    async def _script(client: _Client) -> None:
        await client.on_ready()
        ctrl = client.setup_controller
        assert ctrl is not None

        def _set_enabled(*, enabled: bool) -> Awaitable[str]:
            return client.apply_setup_mutation(
                guild=cast(Any, guild),
                actor_id=OWNER_ID,
                mutate=lambda c: c.set_server_enabled(SERVER_ID, enabled=enabled),
            )

        await _set_enabled(enabled=False)
        assert client.watched() == set()

        # The database locks right after the change was saved: it can't be undone either.
        _break_apply(monkeypatch, "purge_removed_servers", times=1, error=LOCKED)
        with monkeypatch.context() as locked:

            def _rollback(*_args: Any, **_kwargs: Any) -> None:
                raise LOCKED

            locked.setattr(SetupController, "rollback_state", _rollback)
            reply = await _set_enabled(enabled=True)
        assert reply.startswith(SETUP_NOT_ACTIVE_YET)
        assert "Monitoring for this server is now enabled." in reply

        await client.polls(2)
        assert client.watched() == {SERVER_ID}
        assert client.current_config == ctrl.current_config()

    _run_watcher(tmp_path, monkeypatch, _script, guild)


def test_setup_change_undone_after_a_failed_apply_stays_undone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guild = _Guild()

    async def _script(client: _Client) -> None:
        await client.on_ready()
        # Applying the change fails, and so does going back to the settings before it.
        _break_apply(monkeypatch, "update_destinations", times=2, error=LOCKED)
        with pytest.raises(sqlite3.OperationalError):
            await client.apply_setup_mutation(
                guild=cast(Any, guild),
                actor_id=OWNER_ID,
                mutate=lambda c: c.set_server_enabled(SERVER_ID, enabled=False),
            )
        await client.polls(2)
        assert client.watched() == {SERVER_ID}

    _run_watcher(tmp_path, monkeypatch, _script, guild)


def test_reload_starts_the_destination_an_earlier_one_could_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Otherwise the server is watched, but its alerts are queued and never sent."""
    sent: list[str] = []

    class _Sender:
        startup_disabled_reason = None

        def __init__(self, *, enabled: bool) -> None:
            self.is_enabled = enabled
            if not enabled:
                self.startup_disabled_reason = cast(Any, "off is disabled")

        async def send(self, payload: Any, **_kwargs: Any) -> Any:
            sent.append(json.dumps(payload))
            return Delivered()

    def _slack(name: str) -> SlackAlertConfig:
        return SlackAlertConfig(
            name=name,
            webhook_env=f"HOOK_{name}",
            webhook_url=SecretStr("https://hooks.slack.com/services/T/B/x"),
        )

    async def _run() -> None:
        with Store(tmp_path / "w.db") as store:
            mgr = DeliveryManager(store=store, destinations=())
            await mgr.start()
            senders = cast(Any, {"off": _Sender(enabled=False), "on": _Sender(enabled=True)})
            wanted = (_slack("off"), _slack("on"))
            real = store.set_meta

            def _locked(key: str, value: str) -> None:
                if key == "delivery_failing":
                    raise LOCKED
                real(key, value)

            with monkeypatch.context() as locked:
                locked.setattr(store, "set_meta", _locked)
                with pytest.raises(sqlite3.OperationalError):
                    await mgr.update_destinations(wanted, allowed_status_urls=(), senders=senders)
            await mgr.update_destinations(wanted, allowed_status_urls=(), senders=senders)
            mgr.enqueue(Alert(severity=Severity.HIGH, title="Wick was removed", lines=()))
            await mgr.wait_until_drained()
            await mgr.stop()

    asyncio.run(_run())
    assert sum("Wick was removed" in payload for payload in sent) == 1
    assert sum("off is disabled" in payload for payload in sent) == 1


# --- A server that Discord reports as unavailable at startup ---


@pytest.mark.parametrize("seen", ["event", "missed-event"])
@pytest.mark.parametrize("trusted_by", ["operator", "WATCH_SERVERS"])
def test_new_server_unavailable_at_startup_is_set_up_when_it_returns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, seen: str, trusted_by: str
) -> None:
    guild = _Guild(unavailable=True)
    env = ENV if trusted_by == "operator" else {**ENV, "WATCH_SERVERS": SERVER_ID}

    async def _script(client: _Client) -> None:
        await client.on_ready()
        await client.polls(1)
        assert guild.lookups == 0
        saved = cast(Any, client.runtime)._store.list_guild_setups

        assert saved() == {}
        guild.come_back()
        if seen == "event":
            await client.on_guild_available(cast(Any, guild))
        else:  # it returned while the connection was down, or startup was still going on
            await client.polls(1)
        assert client.synced == [guild.id]  # `/setup` works there too
        assert set(saved()) == {SERVER_ID}
        assert client.watched() == {SERVER_ID}

        looked_up = guild.lookups
        await client.polls(2)
        assert guild.lookups == looked_up  # once set up, its bots aren't looked up again

    _run_watcher(tmp_path, monkeypatch, _script, guild, env=env)


def test_returning_server_that_is_not_trusted_is_left_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guild = _Guild(unavailable=True)

    async def _script(client: _Client) -> None:
        await client.on_ready()
        guild.come_back()
        guild.owner_id = int(OWNER_ID) + 1
        await client.on_guild_available(cast(Any, guild))
        await client.polls(2)
        assert cast(Any, client.runtime)._store.list_guild_setups() == {}
        assert client.synced == []
        assert guild.lookups == 0

    _run_watcher(tmp_path, monkeypatch, _script, guild)


def test_new_server_waits_for_catchup_even_when_applying_stops_halfway(tmp_path: Path) -> None:
    """Its first cursor must come from catch-up, not from a live entry that skips older ones."""
    with Store(tmp_path / "w.db") as store:
        ctrl = SetupController(store=store, env=ENV)
        runtime = WatcherRuntime(
            config=ctrl.current_config(),
            store=store,
            backend=FakeDiscordBackend(watcher_user_id=WATCHER_ID),
            enqueue_alert=lambda _alert: None,
        )
        ctrl.set_server_enabled(SERVER_ID, enabled=True)
        config: AppConfig = ctrl.current_config()

        def _locked(_active: set[str]) -> int:
            raise LOCKED

        cast(Any, store).purge_removed_servers = _locked
        with pytest.raises(sqlite3.OperationalError):
            runtime.update_config(config)
        cast(Any, runtime)._advance_audit_cursor(SERVER_ID, "600000000000000009", NOW)
        assert store.get_audit_cursor(SERVER_ID) is None


def test_audit_modules_turned_back_on_catch_up_even_when_applying_stops_halfway(
    tmp_path: Path,
) -> None:
    with Store(tmp_path / "w.db") as store:
        ctrl = SetupController(store=store, env=ENV)
        ctrl.set_server_enabled(SERVER_ID, enabled=True)
        on = ctrl.current_config()
        off, _ = ctrl.update_modules(
            bot_watch=False, bot_added=False, people_watch=False, access_watch=False
        )
        runtime = WatcherRuntime(
            config=off,
            store=store,
            backend=FakeDiscordBackend(watcher_user_id=WATCHER_ID),
            enqueue_alert=lambda _alert: None,
        )
        store.set_audit_cursor(SERVER_ID, "600000000000000001", NOW)

        def _locked(_active: set[str]) -> int:
            raise LOCKED

        cast(Any, store).purge_removed_servers = _locked
        with pytest.raises(sqlite3.OperationalError):
            runtime.update_config(on)
        cast(Any, runtime)._advance_audit_cursor(SERVER_ID, "600000000000000009", NOW)
        assert store.get_audit_cursor(SERVER_ID) == "600000000000000001"


def test_turning_a_server_off_forgets_since_when_it_could_not_be_watched(tmp_path: Path) -> None:
    """Turned on again weeks later, it must not report what happened while it was off."""
    with Store(tmp_path / "w.db") as store:
        ctrl = SetupController(store=store, env=ENV)
        runtime = WatcherRuntime(
            config=ctrl.current_config(),
            store=store,
            backend=FakeDiscordBackend(watcher_user_id=WATCHER_ID),
            enqueue_alert=lambda _alert: None,
        )
        on, _ = ctrl.set_server_enabled(SERVER_ID, enabled=True)
        runtime.note_unapplied_servers(on)
        assert store.get_meta(f"enroll_failed_since:{SERVER_ID}") is not None
        ctrl.set_server_enabled(SERVER_ID, enabled=False)
        assert store.get_meta(f"enroll_failed_since:{SERVER_ID}") is None


# --- A server whose owner isn't trusted (any more) ---


STRANGER_ID = "333333333333333333"


async def _transfer(client: _Client, guild: _Guild, new_owner: str) -> None:
    """Hand the server over: discord.py updates its server object, then sends the event."""
    before = SimpleNamespace(id=guild.id, owner_id=guild.owner_id)
    guild.owner_id = int(new_owner)
    await client.on_guild_update(cast(Any, before), cast(Any, guild))


def _never_watch(monkeypatch: pytest.MonkeyPatch, server_id: str) -> list[str]:
    """Record each time the running settings start to include `server_id`."""
    started: list[str] = []
    original = WatcherRuntime.update_config

    def _update(self: WatcherRuntime, new_config: AppConfig, **kwargs: Any) -> None:
        if server_id in {s.id for s in new_config.servers}:
            started.append(server_id)
        original(self, new_config, **kwargs)

    monkeypatch.setattr(WatcherRuntime, "update_config", _update)
    return started


@pytest.mark.parametrize("change", ["other-server", "same-server-off", "same-server-bot"])
def test_undoing_a_failed_change_does_not_bring_back_a_server_that_lost_its_trust(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    first, second = _Guild(), _Guild(OTHER_SERVER_ID)
    lost = first if change == "other-server" else second

    async def _script(client: _Client) -> None:
        await client.on_ready()
        ctrl = client.setup_controller
        assert ctrl is not None
        assert client.watched() == {SERVER_ID, OTHER_SERVER_ID}
        before = ctrl.current_config()
        original = DeliveryManager.update_destinations
        waiting, resume = asyncio.Event(), asyncio.Event()

        async def _fail_later(self: Any, *args: Any, **kwargs: Any) -> None:
            monkeypatch.setattr(DeliveryManager, "update_destinations", original)
            waiting.set()
            await resume.wait()
            raise LOCKED

        def _mutate(c: SetupController) -> tuple[AppConfig, str]:
            if change == "same-server-off":
                return c.set_server_enabled(OTHER_SERVER_ID, enabled=False)
            return c.add_bot(OTHER_SERVER_ID, ref="dyno")

        monkeypatch.setattr(DeliveryManager, "update_destinations", _fail_later)
        change_task = asyncio.create_task(
            client.apply_setup_mutation(guild=cast(Any, second), actor_id=OWNER_ID, mutate=_mutate)
        )
        await waiting.wait()
        await _transfer(client, lost, STRANGER_ID)
        started = _never_watch(monkeypatch, str(lost.id))
        resume.set()
        with pytest.raises(sqlite3.OperationalError):
            await change_task

        kept = {SERVER_ID, OTHER_SERVER_ID} - {str(lost.id)}
        assert client.watched() == kept
        await client.polls(2)
        assert client.watched() == kept
        assert started == []
        # Apart from the server turned off, everything is as it was before the change.
        assert ctrl.current_config().servers == tuple(s for s in before.servers if s.id in kept)

    _run_watcher(tmp_path, monkeypatch, _script, first, second)


@pytest.mark.parametrize("seen", ["event", "missed-event"])
def test_saved_server_that_lost_its_trust_before_it_was_applied_is_never_watched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, seen: str
) -> None:
    guild = _Guild()

    async def _script(client: _Client) -> None:
        started = _never_watch(monkeypatch, SERVER_ID)
        _break_apply(monkeypatch, "update_destinations", times=1, error=LOCKED)
        await client.on_ready()
        ctrl = client.setup_controller
        assert ctrl is not None
        assert [s.id for s in ctrl.current_config().servers] == [SERVER_ID]

        if seen == "event":
            await _transfer(client, guild, STRANGER_ID)
            assert ctrl.current_config().servers == ()
        else:  # Discord sends no such event for what changed while the watcher was away
            guild.owner_id = int(STRANGER_ID)
        await client.polls(3)
        assert started == []
        assert ctrl.current_config().servers == ()

    _run_watcher(tmp_path, monkeypatch, _script, guild)


def test_watched_server_handed_over_during_a_disconnect_is_turned_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guild = _Guild()

    async def _script(client: _Client) -> None:
        await client.on_ready()
        assert client.watched() == {SERVER_ID}
        await client.on_disconnect()
        guild.owner_id = int(STRANGER_ID)
        await client.on_ready()  # a new session: no event says that the owner changed
        await client.polls(1)
        assert client.watched() == set()

    _run_watcher(tmp_path, monkeypatch, _script, guild)


@pytest.mark.parametrize("set_up", ["at-startup", "after-a-poll"])
def test_server_handed_over_during_its_bot_scan_is_never_watched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, set_up: str
) -> None:
    guild = _Guild(unavailable=set_up == "after-a-poll")

    async def _script(client: _Client) -> None:
        started = _never_watch(monkeypatch, SERVER_ID)
        original = guild.fetch_member

        async def _hand_over_meanwhile(uid: int) -> Any:
            guild.owner_id = int(STRANGER_ID)
            return await original(uid)

        cast(Any, guild).fetch_member = _hand_over_meanwhile
        await client.on_ready()
        if guild.unavailable:
            guild.come_back()
        await client.polls(2)
        assert guild.lookups > 0
        assert started == []

    _run_watcher(tmp_path, monkeypatch, _script, guild)


def test_setup_change_waiting_its_turn_is_refused_once_the_server_was_handed_over(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guild = _Guild()

    async def _script(client: _Client) -> None:
        await client.on_ready()
        started = _never_watch(monkeypatch, SERVER_ID)
        lock = client.apply_lock
        async with lock:  # another change is still being applied
            waiting = asyncio.create_task(
                client.apply_setup_mutation(
                    guild=cast(Any, guild),
                    actor_id=OWNER_ID,
                    mutate=lambda c: c.set_server_enabled(SERVER_ID, enabled=True),
                )
            )
            await asyncio.sleep(0)
            await _transfer(client, guild, STRANGER_ID)
        with pytest.raises(PermissionError):
            await waiting
        assert started == []
        assert client.watched() == set()

    _run_watcher(tmp_path, monkeypatch, _script, guild)


@pytest.mark.parametrize("lookup", ["works", "fails-first"])
def test_server_handed_to_a_new_team_member_is_not_turned_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lookup: str
) -> None:
    """Turning off is saved, so a list of operators from before they joined isn't enough."""
    guild = _Guild()

    async def _script(client: _Client) -> None:
        now = [1000.0]
        cast(Any, client)._mono_clock = lambda: now[0]
        await client.on_ready()
        ctrl = client.setup_controller
        assert ctrl is not None
        store = cast(Any, client.runtime)._store
        cursor = store.get_audit_cursor(SERVER_ID)
        assert cursor is not None
        session = type(client)
        session.operators = frozenset({OWNER_ID, STRANGER_ID}) if lookup == "works" else None
        await client.on_disconnect()
        guild.owner_id = int(STRANGER_ID)
        await client.on_ready()
        await client.polls(2)
        assert [s.id for s in ctrl.current_config().servers] == [SERVER_ID]  # still set up

        if lookup == "fails-first":
            assert client.watched() == set()  # nobody can say yet whether it is trusted
            session.operators = frozenset({OWNER_ID, STRANGER_ID})
            now[0] += 900.0
            await client.polls(2)
        assert client.watched() == {SERVER_ID}
        # Its place in the audit log was kept, so what happened meanwhile is still read.
        assert store.get_audit_cursor(SERVER_ID) == cursor

    _run_watcher(tmp_path, monkeypatch, _script, guild)


@pytest.mark.parametrize("saving", ["works", "fails"])
def test_server_handed_over_is_left_out_before_the_operator_lookup_answers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, saving: str
) -> None:
    first, second = _Guild(), _Guild(OTHER_SERVER_ID)

    async def _script(client: _Client) -> None:
        await client.on_ready()
        ctrl = client.setup_controller
        assert ctrl is not None
        asked, answer = asyncio.Event(), asyncio.Event()
        original = client.application_info

        async def _slow() -> Any:
            asked.set()
            await answer.wait()
            return await original()

        cast(Any, client).application_info = _slow
        handover = asyncio.create_task(_transfer(client, second, STRANGER_ID))
        await asyncio.wait_for(asked.wait(), timeout=5)
        assert client.watched() == {SERVER_ID}
        if saving == "fails":

            def _locked(*_args: Any, **_kwargs: Any) -> None:
                raise LOCKED

            monkeypatch.setattr(ctrl, "set_server_enabled", _locked)
        answer.set()
        await asyncio.gather(handover, return_exceptions=True)
        await client.polls(2)
        await client.on_disconnect()
        await client.on_ready()  # the other server's catch-up still runs
        assert client.watched() == {SERVER_ID}
        assert cast(Any, client.runtime)._catchup_pending == set()
        store = cast(Any, client.runtime)._store
        if saving == "works":  # turned off for good: turned on again, it starts afresh
            assert store.get_audit_cursor(OTHER_SERVER_ID) is None

    _run_watcher(tmp_path, monkeypatch, _script, first, second)


@pytest.mark.parametrize("gone", ["removed", "unavailable"])
@pytest.mark.parametrize("cleared", [False, True], ids=["stranger", "new-team-member"])
def test_left_out_server_stays_out_while_the_watcher_can_not_see_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, gone: str, cleared: bool
) -> None:
    first, second = _Guild(), _Guild(OTHER_SERVER_ID)

    async def _script(client: _Client) -> None:
        now = [1000.0]
        cast(Any, client)._mono_clock = lambda: now[0]
        await client.on_ready()
        ctrl = client.setup_controller
        assert ctrl is not None
        session = type(client)
        session.operators = None
        await _transfer(client, second, STRANGER_ID)
        if gone == "removed":
            session.guild_list = (first,)
            del cast(Any, client)._connection._guilds[second.id]
            await client.on_guild_remove(cast(Any, second))
        else:
            second.unavailable = True
            await client.on_guild_unavailable(cast(Any, second))
        await client.polls(3)
        await asyncio.sleep(0.1)
        assert client.watched() == {SERVER_ID}
        assert client.told(second.name) == 0

        session.operators = frozenset({OWNER_ID, STRANGER_ID} if cleared else {OWNER_ID})
        now[0] += 900.0
        await client.polls(2)
        kept = {SERVER_ID, OTHER_SERVER_ID} if cleared else {SERVER_ID}
        assert client.watched() == kept
        assert {s.id for s in ctrl.current_config().servers} == kept

    _run_watcher(tmp_path, monkeypatch, _script, first, second)


def test_operator_lookup_that_never_answers_does_not_stop_the_polls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = _Guild(), _Guild(OTHER_SERVER_ID)
    monkeypatch.setattr(gateway, "OPERATOR_LOOKUP_TIMEOUT_SECONDS", 0.05)

    async def _script(client: _Client) -> None:
        await client.on_ready()

        async def _never() -> None:
            await asyncio.Event().wait()

        cast(Any, client).application_info = _never
        await client.on_disconnect()
        second.owner_id = int(STRANGER_ID)
        await asyncio.wait_for(client.on_ready(), timeout=5)
        await client.polls(2)
        assert client.watched() == {SERVER_ID}
        assert cast(Any, client.runtime)._catchup_pending == set()

    _run_watcher(tmp_path, monkeypatch, _script, first, second)


@pytest.mark.parametrize("returns", ["new-session", "available"])
def test_nothing_is_reported_from_a_server_handed_over_while_out_of_reach(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, returns: str
) -> None:
    guild = _Guild()

    async def _script(client: _Client) -> None:
        await client.on_ready()
        await client.polls(1)
        cursor = cast(Any, client.runtime)._store.get_audit_cursor(SERVER_ID)
        type(client).kicks = (
            AuditEntry(
                entry_id=str(int(cursor) + 1),
                action="kick",
                target_id=WICK_ID,
                actor_id=STRANGER_ID,
                actor_name="Someone",
                created_at=dt.datetime.now(dt.UTC),
            ),
        )
        if returns == "new-session":
            await client.on_disconnect()
            guild.owner_id = int(STRANGER_ID)
            await client.on_guild_available(cast(Any, guild))  # discord.py sends this first
            await client.on_ready()
        else:
            guild.unavailable = True
            await client.on_guild_unavailable(cast(Any, guild))
            guild.unavailable = False
            guild.owner_id = int(STRANGER_ID)
            await client.on_guild_available(cast(Any, guild))
        await client.polls(1)
        await asyncio.sleep(0.1)
        assert client.watched() == set()
        assert client.told("Wick") == 0

    _run_watcher(tmp_path, monkeypatch, _script, guild)


def test_change_in_one_server_does_not_start_watching_another_that_lost_its_trust(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = _Guild(), _Guild(OTHER_SERVER_ID)

    async def _script(client: _Client) -> None:
        guilds = cast(Any, client)._connection._guilds
        del guilds[second.id]
        await client.on_ready()
        started = _never_watch(monkeypatch, OTHER_SERVER_ID)
        guilds[second.id] = second
        _break_apply(monkeypatch, "update_destinations", times=1, error=LOCKED)
        await client.on_guild_join(cast(Any, second))
        second.owner_id = int(STRANGER_ID)
        await client.apply_setup_mutation(
            guild=cast(Any, first),
            actor_id=OWNER_ID,
            mutate=lambda c: c.add_bot(SERVER_ID, ref="dyno"),
        )
        await client.polls(2)
        assert started == []
        assert client.watched() == {SERVER_ID}

    _run_watcher(tmp_path, monkeypatch, _script, first, second)


@pytest.mark.parametrize("change", ["modules", "first-destination"])
def test_server_set_up_while_a_change_is_being_undone_keeps_its_alerts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    first, second = _Guild(), _Guild(OTHER_SERVER_ID)

    async def _script(client: _Client) -> None:
        guilds = cast(Any, client)._connection._guilds
        del guilds[first.id], guilds[second.id]
        await client.on_ready()  # nothing set up yet, so there is no alert destination
        ctrl = client.setup_controller
        assert ctrl is not None and ctrl.current_config().alerts == ()
        original = DeliveryManager.update_destinations
        waiting, resume = asyncio.Event(), asyncio.Event()

        async def _fail_later(self: Any, *args: Any, **kwargs: Any) -> None:
            monkeypatch.setattr(DeliveryManager, "update_destinations", original)
            waiting.set()
            await resume.wait()
            raise LOCKED

        def _mutate(c: SetupController) -> tuple[AppConfig, str]:
            if change == "modules":
                return c.update_modules(bot_watch=False)
            return c.add_dm_user(STRANGER_ID)

        monkeypatch.setattr(DeliveryManager, "update_destinations", _fail_later)
        change_task = asyncio.create_task(
            client.apply_setup_mutation(guild=cast(Any, first), actor_id=OWNER_ID, mutate=_mutate)
        )
        await waiting.wait()
        guilds.update({first.id: first, second.id: second})
        joining = asyncio.create_task(client.on_guild_join(cast(Any, second)))
        await asyncio.sleep(0.05)
        resume.set()
        with pytest.raises(sqlite3.OperationalError):
            await change_task
        await joining
        await client.polls(2)

        assert OTHER_SERVER_ID in client.watched()
        config = client.current_config
        assert config.modules.bot_watch.enabled
        assert [cast(Any, dest).users for dest in config.alerts] == [(OWNER_ID,)]

    _run_watcher(tmp_path, monkeypatch, _script, first, second)


# --- `/setup` commands Discord didn't accept ---


def test_failed_command_sync_is_retried_with_growing_pauses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    guild = _Guild()

    async def _script(client: _Client) -> None:
        now = [1000.0]
        cast(Any, client)._mono_clock = lambda: now[0]
        session = type(client)
        session.sync_error = TimeoutError("secret text")
        await client.on_ready()
        assert len(session.synced) == 1
        await client.polls(3)
        assert len(session.synced) == 1  # not at every poll

        for _ in range(24 * 30):  # a day of polls, one every 2 minutes
            now[0] += 120.0
            await client.retry_operator_lookup()
        assert 90 <= len(session.synced) <= 105  # at most every 15 minutes

        session.sync_error = None
        now[0] += 900.0
        await client.polls(1)
        tries = len(session.synced)
        assert guild.id in cast(Any, client)._synced_guild_ids
        now[0] += 900.0
        await client.polls(2)
        assert len(session.synced) == tries

    with caplog.at_level(logging.INFO):
        _run_watcher(tmp_path, monkeypatch, _script, guild)
    logged = [r.getMessage() for r in caplog.records if "command_sync" in r.getMessage()]
    assert logged == [
        f"slash_command_sync_failed server={SERVER_ID} error=TimeoutError",
        f"slash_command_sync_recovered server={SERVER_ID}",
    ]


def test_command_syncs_for_one_server_do_not_overlap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guild = _Guild()

    async def _script(client: _Client) -> None:
        answered = asyncio.Event()
        calls: list[int] = []

        async def _slow(*, guild: Any = None) -> list[Any]:
            calls.append(guild.id)
            await answered.wait()
            return []

        cast(Any, client.tree).sync = _slow
        ready = asyncio.create_task(client.on_ready())
        while not calls:
            await asyncio.sleep(0.01)
        await client.retry_operator_lookup()
        answered.set()
        await ready
        assert calls == [guild.id]

    _run_watcher(tmp_path, monkeypatch, _script, guild)

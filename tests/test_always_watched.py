"""A server that is set up must be watched, without another `/setup` change or a restart."""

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

from community_watcher import cli
from community_watcher.alerts.model import Alert
from community_watcher.config import AppConfig, SecretStr, Severity, SlackAlertConfig
from community_watcher.delivery.base import Delivered
from community_watcher.delivery.outbox import DeliveryManager
from community_watcher.gateway import (
    SETUP_NOT_ACTIVE_YET,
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

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        raw = cast(Any, self)
        raw._connection.user = SimpleNamespace(id=int(WATCHER_ID))
        raw._connection._guilds = {g.id: g for g in self.guild_list}
        self.operator_ids = frozenset({OWNER_ID})

        async def _sync(*, guild: Any = None) -> list[Any]:
            type(self).synced.append(guild.id)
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

    async def fetch_audit_logs(self, server_id: str, **kwargs: Any) -> Any:
        return []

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
        off, _ = ctrl.update_modules(bot_watch=False, bot_added=False, people_watch=False)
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

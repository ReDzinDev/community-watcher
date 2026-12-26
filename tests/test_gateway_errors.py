"""An odd audit-log entry or a Discord error must not block, hide or half-finish anything."""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import discord
import pytest

from community_watcher import gateway
from community_watcher.alerts.model import Alert
from community_watcher.config import (
    AppConfig,
    BotWatchModuleConfig,
    ChannelWatchConfig,
    ModulesConfig,
    SecretStr,
    ServerConfig,
    Severity,
    WatchedBotConfig,
)
from community_watcher.gateway import (
    AUDIT_ENTRY_MAX_ATTEMPTS,
    AuditEntry,
    DiscordPyClient,
    WatcherRuntime,
)
from community_watcher.setup_state import SetupController
from community_watcher.store import Store, format_utc
from tests.fake_gateway import FakeDiscordBackend, FakeGuildState

SERVER_ID = "111111111111111111"
OTHER_SERVER_ID = "121212121212121212"
OWNER_ID = "222222222222222222"
WATCHER_ID = "999000000000000001"
WICK_ID = "536991182035746816"
DYNO_ID = "155149108183695360"
NOW = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=dt.UTC)
FIRST_ID = 600000000000000001


# --- Audit-log entries discord.py can't read ---


def _raw_entry(offset: int, action: discord.AuditLogAction, **data: Any) -> discord.AuditLogEntry:
    """A real discord.py entry, which builds its target and changes only when they are read."""

    def _no_member(_uid: int) -> None:
        return None

    guild = SimpleNamespace(id=int(SERVER_ID), _state=None, get_member=_no_member)
    payload = {
        "id": str(FIRST_ID + offset),
        "action_type": action.value,
        "user_id": OWNER_ID,
        "target_id": None,
        **data,
    }
    return discord.AuditLogEntry(
        users={},
        integrations={},
        app_commands={},
        automod_rules={},
        webhooks={},
        data=cast(Any, payload),
        guild=cast(Any, guild),
    )


def _invite_edit(offset: int) -> discord.AuditLogEntry:
    """Only the changed field: discord.py's invite target needs all of them and raises."""
    changes = [{"key": "max_uses", "old_value": 1, "new_value": 5}]
    entry = _raw_entry(offset, discord.AuditLogAction.invite_update, changes=changes)
    with pytest.raises(AttributeError):
        _ = entry.target
    return entry


class _AuditBackend(FakeDiscordBackend):
    """The fake backend, with audit logs read and converted by the real client."""

    def __init__(self, entries: list[discord.AuditLogEntry]) -> None:
        super().__init__(watcher_user_id=WATCHER_ID)
        self.guilds[SERVER_ID] = FakeGuildState(
            guild_id=SERVER_ID,
            name="Server One",
            everyone_role_id=SERVER_ID,
            role_permissions={SERVER_ID: 0},
        )

        async def _audit_logs(*, after: Any, **_kwargs: Any) -> Any:
            for entry in entries:
                if after is discord.utils.MISSING or entry.id > after.id:
                    yield entry

        def _get_guild(_gid: int) -> Any:
            return SimpleNamespace(unavailable=False, audit_logs=_audit_logs)

        self.client = DiscordPyClient(config=_config())
        cast(Any, self.client)._connection = SimpleNamespace(_get_guild=_get_guild)

    async def fetch_audit_logs(self, server_id: str, **kwargs: Any) -> list[AuditEntry]:
        return await self.client.fetch_audit_logs(server_id, **kwargs)


def _config(*, bot_watch: bool = True) -> AppConfig:
    return AppConfig(
        discord_token_env="DISCORD_TOKEN",
        discord_token=SecretStr("fake-token"),
        modules=ModulesConfig(
            bot_watch=BotWatchModuleConfig(
                enabled=bot_watch, offline=False, offline_after_seconds=240
            ),
            bot_added=True,
            channel_watch=False,
        ),
        servers=(
            ServerConfig(
                id=SERVER_ID,
                bots=(WatchedBotConfig(user_id=WICK_ID, name="Wick", preset_key="wick"),),
                channels=ChannelWatchConfig(auto=True),
            ),
        ),
        alerts=(),
    )


def _runtime(
    store: Store,
    backend: FakeDiscordBackend,
    emitted: list[Alert],
    config: AppConfig,
    *,
    cursor: bool = True,
) -> WatcherRuntime:
    if cursor:
        store.set_audit_cursor(SERVER_ID, str(FIRST_ID), NOW)
    return WatcherRuntime(
        config=config,
        store=store,
        backend=backend,
        enqueue_alert=emitted.append,
        utc_clock=lambda: NOW,
        settle_delay_seconds=0.0,
    )


def test_invite_edit_does_not_block_catchup(tmp_path: Path) -> None:
    """Nobody is alerted about invites, so one that can't be read is passed like any other."""

    async def _run() -> None:
        kick = _raw_entry(2, discord.AuditLogAction.kick, target_id=WICK_ID)
        backend = _AuditBackend([_invite_edit(1), kick, _invite_edit(3)])
        emitted: list[Alert] = []
        with Store(tmp_path / "w.db") as store:
            await _runtime(store, backend, emitted, _config()).run_audit_catchup(SERVER_ID)
            assert len(emitted) == 1
            assert any(WICK_ID in line for line in emitted[0].lines)
            assert store.get_audit_cursor(SERVER_ID) == str(FIRST_ID + 3)

    asyncio.run(_run())


def test_unreadable_removal_is_reported_before_catchup_moves_past_it(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """It may be a watched bot's removal: retried, then alerted, and later entries still count."""

    async def _run() -> None:
        # discord.py can't build an integration target without an ID.
        unreadable = _raw_entry(1, discord.AuditLogAction.integration_delete)
        kick = _raw_entry(2, discord.AuditLogAction.kick, target_id=WICK_ID)
        backend = _AuditBackend([unreadable, kick])
        emitted: list[Alert] = []
        with Store(tmp_path / "w.db") as store:
            rt = _runtime(store, backend, emitted, _config())
            for _ in range(AUDIT_ENTRY_MAX_ATTEMPTS - 1):
                await rt.run_audit_catchup(SERVER_ID)
            assert emitted == []
            assert store.get_audit_cursor(SERVER_ID) == str(FIRST_ID)

            await rt.run_audit_catchup(SERVER_ID)
            gave_up, removed = emitted
            assert gave_up.severity is Severity.HIGH
            assert "could not be processed" in gave_up.title
            assert f"Entry ID: {unreadable.id}" in gave_up.lines
            assert "Action: integration_delete" in gave_up.lines
            assert any(WICK_ID in line for line in removed.lines)
            assert store.get_audit_cursor(SERVER_ID) == str(kick.id)

    asyncio.run(_run())
    logged = [r.getMessage() for r in caplog.records if "audit_entry_unreadable" in r.getMessage()]
    assert len(logged) == AUDIT_ENTRY_MAX_ATTEMPTS
    assert logged[0] == (
        f"audit_entry_unreadable server={SERVER_ID} entry={FIRST_ID + 1} "
        "action=integration_delete error=TypeError"
    )


def test_unreadable_entry_of_an_unwatched_kind_is_passed_without_an_alert(tmp_path: Path) -> None:
    async def _run() -> None:
        backend = _AuditBackend([_raw_entry(1, discord.AuditLogAction.integration_delete)])
        emitted: list[Alert] = []
        with Store(tmp_path / "w.db") as store:
            rt = _runtime(store, backend, emitted, _config(bot_watch=False))
            await rt.run_audit_catchup(SERVER_ID)
            assert emitted == []
            assert store.get_audit_cursor(SERVER_ID) == str(FIRST_ID + 1)

    asyncio.run(_run())


class _BrokenPageGuild:
    """discord.py's own page reading, over raw entries; one of them makes it raise."""

    def __init__(self, raw_entries: list[dict[str, Any]], extras: dict[str, Any]) -> None:
        self.id = int(SERVER_ID)
        self.unavailable = False
        self._state = SimpleNamespace(http=self)
        self.raw_entries = raw_entries
        self.extras = extras

    def get_member(self, _uid: int) -> None:
        return None

    def get_channel_or_thread(self, _cid: int) -> None:
        return None

    async def get_audit_logs(
        self, _guild_id: int, *, limit: int, after: int | None = None, **_kwargs: Any
    ) -> dict[str, Any]:
        entries = [e for e in self.raw_entries if after is None or int(e["id"]) > after]
        if after is None:
            entries.reverse()
        return {"audit_log_entries": entries[:limit], **self.extras}

    def audit_logs(self, **kwargs: Any) -> Any:
        return discord.Guild.audit_logs(cast(Any, self), **kwargs)


def _raw(offset: int, action: discord.AuditLogAction, **data: Any) -> dict[str, Any]:
    return {
        "id": str(FIRST_ID + offset),
        "action_type": action.value,
        "user_id": OWNER_ID,
        "target_id": WICK_ID,
        **data,
    }


@pytest.mark.parametrize("first_cursor", [False, True], ids=["after-cursor", "first-start"])
@pytest.mark.parametrize("broken", ["entry", "integration"])
def test_page_discord_py_cannot_build_is_read_entry_by_entry(
    tmp_path: Path, broken: str, first_cursor: bool
) -> None:
    """discord.py raises for the whole page: at one entry, or at what comes with the entries."""

    async def _run() -> None:
        raw_entries = [
            _raw(0, discord.AuditLogAction.channel_create),
            _raw(1, discord.AuditLogAction.kick),
            _raw(2, discord.AuditLogAction.channel_create),
            _raw(103, discord.AuditLogAction.bot_add, target_id=DYNO_ID),
        ]
        raw_entries[3:3] = [_raw(n, discord.AuditLogAction.channel_create) for n in range(3, 103)]
        extras: dict[str, Any] = {}
        if broken == "entry":
            raw_entries[2] = _raw(2, discord.AuditLogAction.message_delete, options={"count": "1"})
        else:
            extras["integrations"] = [{"id": "1", "name": "x", "type": "discord"}]
        guild = _BrokenPageGuild(raw_entries, extras)
        with pytest.raises(KeyError):
            async for _ in guild.audit_logs(limit=None, oldest_first=True):
                pass

        def _get_guild(_gid: int) -> Any:
            return guild

        backend = _AuditBackend([])
        cast(Any, backend.client)._connection = SimpleNamespace(_get_guild=_get_guild, http=guild)
        backend.client.http = cast(Any, guild)
        emitted: list[Alert] = []
        with Store(tmp_path / "w.db") as store:
            rt = _runtime(store, backend, emitted, _config(), cursor=not first_cursor)
            if first_cursor:
                started = discord.utils.snowflake_time(FIRST_ID) - dt.timedelta(minutes=10)
                store.set_meta(f"audit_first_start:{SERVER_ID}", format_utc(started))
            await rt.run_audit_catchup(SERVER_ID)
            assert store.get_audit_cursor(SERVER_ID) == str(FIRST_ID + 103)
        text = "\n".join(line for alert in emitted for line in alert.lines)
        assert "kicked" in text
        assert DYNO_ID in text

    asyncio.run(_run())


def test_removal_on_a_page_read_entry_by_entry_is_reported(tmp_path: Path) -> None:
    """Which bot an integration was is only in the page's extras, so it can't be passed."""

    async def _run() -> None:
        guild = _BrokenPageGuild(
            [_raw(1, discord.AuditLogAction.integration_delete)],
            {"integrations": [{"id": "1", "name": "x", "type": "discord"}]},
        )

        def _get_guild(_gid: int) -> Any:
            return guild

        backend = _AuditBackend([])
        cast(Any, backend.client)._connection = SimpleNamespace(_get_guild=_get_guild)
        backend.client.http = cast(Any, guild)
        emitted: list[Alert] = []
        with Store(tmp_path / "w.db") as store:
            rt = _runtime(store, backend, emitted, _config())
            for _ in range(AUDIT_ENTRY_MAX_ATTEMPTS):
                await rt.run_audit_catchup(SERVER_ID)
            assert ["could not be processed" in alert.title for alert in emitted] == [True]
            assert store.get_audit_cursor(SERVER_ID) == str(FIRST_ID + 1)

    asyncio.run(_run())


def test_unreadable_live_removal_is_left_to_catchup(tmp_path: Path) -> None:
    """A newer live entry must not save the cursor past one that couldn't be read."""

    async def _run() -> None:
        unreadable = _raw_entry(1, discord.AuditLogAction.integration_delete)
        newer = _raw_entry(2, discord.AuditLogAction.channel_create)
        backend = _AuditBackend([unreadable, newer])
        with Store(tmp_path / "w.db") as store:
            backend.client.runtime = _runtime(store, backend, [], _config())
            with pytest.raises(LookupError):
                await backend.client.on_audit_log_entry_create(unreadable)
            await backend.client.on_audit_log_entry_create(newer)
            assert store.get_audit_cursor(SERVER_ID) == str(FIRST_ID)

    asyncio.run(_run())


# --- Discord errors while a server's bots are being checked ---


class _Guild:
    """A server with Wick and Dyno in it, where Discord fails to answer about Dyno."""

    def __init__(self, server_id: str = SERVER_ID, *, error: Exception | None = None) -> None:
        self.id = int(server_id)
        self.name = "Owner Server"
        self.owner_id = int(OWNER_ID)
        self.unavailable = False
        self.roles: list[Any] = []
        self.error = error

    async def fetch_member(self, uid: int) -> Any:
        if uid == int(DYNO_ID) and self.error is not None:
            raise self.error
        if uid in {int(WICK_ID), int(DYNO_ID)}:
            return SimpleNamespace(id=uid, bot=True, name="Bot", display_name="Bot")
        raise discord.NotFound(cast(Any, SimpleNamespace(status=404, reason="Not Found")), "x")


def _http_error(cls: type[discord.HTTPException], status: int) -> discord.HTTPException:
    return cls(cast(Any, SimpleNamespace(status=status, reason="error")), "secret text")


ERRORS = [
    _http_error(discord.DiscordServerError, 503),
    _http_error(discord.Forbidden, 403),
    TimeoutError("secret text"),
]


def _setup_client(store: Store, *guilds: _Guild) -> DiscordPyClient:
    ctrl = SetupController(store=store, env={"DISCORD_TOKEN": "FAKE_TOKEN"})
    client = DiscordPyClient(config=ctrl.current_config(), setup_controller=ctrl)
    client.operator_ids = frozenset({OWNER_ID})
    raw = cast(Any, client)
    raw._connection.user = SimpleNamespace(id=int(WATCHER_ID))
    raw._connection._guilds = {g.id: g for g in guilds}

    async def _no_sync(*, guild: Any = None) -> list[Any]:
        return []

    raw.tree.sync = _no_sync
    return client


def _saved_bots(store: Store, server_id: str = SERVER_ID) -> set[str]:
    config = SetupController(store=store, env={"DISCORD_TOKEN": "FAKE_TOKEN"}).current_config()
    return {b.user_id for s in config.servers if s.id == server_id for b in s.bots}


@pytest.mark.parametrize("error", ERRORS, ids=lambda e: type(e).__name__)
def test_auto_enroll_waits_for_discord_instead_of_saving_a_partial_list(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, error: Exception
) -> None:
    async def _run() -> None:
        guild = _Guild(error=error)
        with Store(tmp_path / "w.db") as store:
            client = _setup_client(store, guild)
            await client.on_guild_join(cast(Any, guild))
            await client.retry_operator_lookup()  # runs after every poll
            assert store.list_guild_setups() == {}

            guild.error = None
            await client.retry_operator_lookup()
            assert _saved_bots(store) == {WICK_ID, DYNO_ID}
            await client.close()

    with caplog.at_level(logging.INFO):
        asyncio.run(_run())
    failed = [r.getMessage() for r in caplog.records if "auto_enroll_failed" in r.getMessage()]
    assert failed == [
        f"guild_auto_enroll_failed server={SERVER_ID} error={type(error).__name__} retry=next_poll"
    ]  # once per outage


@pytest.mark.parametrize("enrolled_by", ["retry", "setup-command", "restart"])
def test_late_enrollment_looks_back_to_the_first_try(tmp_path: Path, enrolled_by: str) -> None:
    """A bot added while Discord kept failing must still be reported once the server is set up."""

    async def _run() -> None:
        now = {"at": NOW}
        guild = _Guild(error=ERRORS[0])

        def _connect(store: Store) -> DiscordPyClient:
            client = _setup_client(store, guild)
            runtime = client.runtime = WatcherRuntime(
                config=client.current_config,
                store=store,
                backend=FakeDiscordBackend(watcher_user_id=WATCHER_ID),
                enqueue_alert=lambda _alert: None,
                utc_clock=lambda: now["at"],
            )

            async def _apply(config: AppConfig) -> None:
                runtime.update_config(config)

            cast(Any, client)._on_config_updated = _apply
            return client

        with Store(tmp_path / "w.db") as store:
            client = _connect(store)
            # Left from an earlier stay in this server: joining again starts afresh.
            store.set_meta(f"enroll_failed_since:{SERVER_ID}", format_utc(NOW - dt.timedelta(9)))
            await client.on_guild_join(cast(Any, guild))
            now["at"] += dt.timedelta(hours=1)
            await client.retry_operator_lookup()

            if enrolled_by == "setup-command":
                await client.apply_setup_mutation(
                    guild=cast(Any, guild),
                    actor_id=OWNER_ID,
                    mutate=lambda ctrl: ctrl.add_bot(SERVER_ID, ref="wick"),
                )
            else:
                guild.error = None
                if enrolled_by == "restart":
                    await client.close()
                    client = _connect(store)
                    await client.on_guild_available(cast(Any, guild))
                    cast(Any, client)._enroll_retry_ids.add(guild.id)
                await client.retry_operator_lookup()
            saved = store.get_meta(f"audit_first_start:{SERVER_ID}")
            assert saved == format_utc(NOW - dt.timedelta(minutes=10))
            assert store.get_meta(f"enroll_failed_since:{SERVER_ID}") is None
            await client.close()

    asyncio.run(_run())


def test_watcher_removed_during_the_scan_saves_nothing(tmp_path: Path) -> None:
    async def _run() -> None:
        gone = {"code": 10004, "message": "Unknown Guild"}
        response = cast(Any, SimpleNamespace(status=404, reason="Not Found"))
        guild = _Guild(error=discord.NotFound(response, cast(Any, gone)))
        with Store(tmp_path / "w.db") as store:
            client = _setup_client(store, guild)
            await client.on_guild_join(cast(Any, guild))
            assert store.list_guild_setups() == {}
            await client.close()

    asyncio.run(_run())


def test_startup_scan_leaves_out_only_the_server_that_failed(tmp_path: Path) -> None:
    async def _run() -> None:
        failing = _Guild(error=ERRORS[0])
        with Store(tmp_path / "w.db") as store:
            client = _setup_client(store, failing, _Guild(OTHER_SERVER_ID))
            found = await client.discover_joined_guilds_for_setup()
            assert [(sid, set(keys)) for sid, _, keys in found] == [
                (OTHER_SERVER_ID, {"wick", "dyno"})
            ]

            failing.error = None
            await client.retry_operator_lookup()
            assert _saved_bots(store) == {WICK_ID, DYNO_ID}
            await client.close()

    asyncio.run(_run())


@pytest.mark.parametrize("use_button", [False, True], ids=["command", "button"])
def test_setup_bot_detect_says_discord_failed_and_changes_nothing(
    tmp_path: Path, use_button: bool
) -> None:
    async def _run() -> None:
        replies: list[str] = []

        async def _defer(**_kwargs: Any) -> None:
            return None

        async def _send(content: str, **_kwargs: Any) -> None:
            replies.append(content)

        guild = _Guild(error=ERRORS[0])
        inter = SimpleNamespace(
            user=SimpleNamespace(id=int(OWNER_ID)),
            guild=guild,
            response=SimpleNamespace(defer=_defer, is_done=lambda: False),
            followup=SimpleNamespace(send=_send),
        )
        with Store(tmp_path / "w.db") as store:
            client = _setup_client(store, guild)
            if use_button:
                view = cast(Any, gateway)._SetupStatusView(client, guild_id=guild.id)
                await view.detect_bots_btn.callback(inter)
            else:
                grp = cast(Any, client.tree.get_command("setup"))
                await grp.bot_detect.callback(grp, inter)
            assert store.list_guild_setups() == {}
            assert len(replies) == 1
            assert "nothing was changed. Try again" in replies[0]
            await client.close()

    asyncio.run(_run())


def test_discover_leaves_out_a_server_whose_bots_could_not_be_checked(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    async def _run() -> None:
        async def _channels() -> list[Any]:
            return []

        guilds: dict[int, Any] = {
            int(SERVER_ID): _Guild(error=ERRORS[0]),
            int(OTHER_SERVER_ID): _Guild(OTHER_SERVER_ID),
        }
        for guild in guilds.values():
            guild.fetch_channels = _channels

        async def _fetch_guilds(*, limit: int | None = None) -> Any:
            for guild in guilds.values():
                yield guild

        async def _fetch_guild(guild_id: int) -> Any:
            return guilds[guild_id]

        async def _application_info() -> Any:
            return SimpleNamespace(id=999, team=None, owner=SimpleNamespace(id=int(OWNER_ID)))

        async def _close() -> None:
            return None

        async def _login(_token: str) -> Any:
            return SimpleNamespace(
                user=SimpleNamespace(id=int(WATCHER_ID)),
                fetch_guilds=_fetch_guilds,
                fetch_guild=_fetch_guild,
                application_info=_application_info,
                close=_close,
            )

        monkeypatch.setattr(gateway, "_login_rest_client", _login)
        report = await gateway.inspect_for_discover("fake-token")
        assert [g.guild_id for g in report.guilds] == [OTHER_SERVER_ID]

    asyncio.run(_run())
    assert f"discover_guild_failed server={SERVER_ID} status=503" in caplog.text

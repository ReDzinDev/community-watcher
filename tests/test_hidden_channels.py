"""Channels the watcher can't view. Discord sends a stand-in for them, with a flag."""

from __future__ import annotations

import asyncio
import datetime as dt
from collections.abc import Callable, Coroutine
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

from community_watcher.alerts.model import Alert
from community_watcher.config import (
    AppConfig,
    BotWatchModuleConfig,
    ChannelWatchConfig,
    ModulesConfig,
    SecretStr,
    ServerConfig,
    Severity,
)
from community_watcher.core.channels import ChannelMessage, MessageKind
from community_watcher.gateway import (
    AuditEntry,
    DiscordPyClient,
    GuildSnapshot,
    WatcherRuntime,
    utc_to_snowflake,
)
from community_watcher.store import Store
from tests.fake_gateway import FakeDiscordBackend, FakeGuildState

SERVER = "111111111111111111"
WATCHER = "999000000000000001"
RULES, OTHER = "500000000000000001", "500000000000000002"
STAFF, STRANGER = "777000000000000001", "777000000000000002"
VIEW, SEND, HISTORY = 1 << 10, 1 << 11, 1 << 16
AUDIT_LOG = 1 << 7
LOST = "Channel(s) can't be watched"


def _channel(channel_id: str, name: str, *, deny: int, flags: int = 0) -> dict[str, Any]:
    return {
        "id": channel_id,
        "guild_id": SERVER,
        "type": 0,
        "name": name,
        "position": 0,
        "parent_id": None,
        "flags": flags,
        "permission_overwrites": [{"id": SERVER, "type": 0, "allow": "0", "deny": str(deny)}],
    }


def _read_only(channel_id: str = RULES, name: str = "rules") -> dict[str, Any]:
    return _channel(channel_id, name, deny=SEND)


def _hidden(channel_id: str = RULES) -> dict[str, Any]:
    """What Discord sends for a channel the bot can't view, since 16 November 2026."""
    return _channel(channel_id, "___hidden___", deny=VIEW, flags=1 << 17)


def _ignore(*_: Any) -> None:
    """The watcher's own handlers for these events aren't part of the test."""


class _Backend(FakeDiscordBackend):
    """The fake, except that the server and its channels come from discord.py itself."""

    client: DiscordPyClient

    def get_guild(self, server_id: str) -> GuildSnapshot | None:
        return self.client.get_guild(server_id)  # type: ignore[return-value]

    def channel_name(self, server_id: str, channel_id: str) -> str | None:
        return self.client.channel_name(server_id, channel_id)


class _World:
    def __init__(self, tmp_path: Path, *, include: tuple[str, ...] = ()) -> None:
        self.now = dt.datetime(2026, 12, 27, 12, 0, tzinfo=dt.UTC)
        self.alerts: list[Alert] = []
        self.watch(ChannelWatchConfig(include=include))
        self.backend = _Backend(watcher_user_id=WATCHER)
        self.server = FakeGuildState(SERVER, "My Server", SERVER, {})
        self.backend.guilds[SERVER] = self.server
        self.store = Store(tmp_path / "w.db")

    def watch(self, channels: ChannelWatchConfig) -> None:
        self.config = AppConfig(
            discord_token_env="DISCORD_TOKEN",
            discord_token=SecretStr("fake-token"),
            modules=ModulesConfig(
                bot_watch=BotWatchModuleConfig(), channel_watch=True, access_watch=True
            ),
            servers=(ServerConfig(id=SERVER, bots=(), channels=channels),),
            alerts=(),
        )

    async def start(self, *channels: dict[str, Any]) -> None:
        """Start the watcher (again) and let Discord send it the server."""
        self.client = self.backend.client = DiscordPyClient(config=self.config)
        cast(Any, self.client)._connection.dispatch = _ignore
        self.runtime = WatcherRuntime(
            config=self.config,
            store=self.store,
            backend=self.backend,
            enqueue_alert=self.alerts.append,
            mono_clock=lambda: self.now.timestamp(),
            utc_clock=lambda: self.now,
            settle_delay_seconds=0.0,
        )
        self.runtime.load_persisted_state()
        everyone = str(VIEW | SEND | HISTORY | AUDIT_LOG)
        self.discord(
            "GUILD_CREATE",
            {
                "id": SERVER,
                "name": "My Server",
                "roles": [{"id": SERVER, "name": "@everyone", "permissions": everyone}],
                "channels": list(channels),
                "members": [],
                "member_count": 1,
            },
        )
        await self.runtime.run_poll()

    def discord(self, event: str, data: dict[str, Any]) -> None:
        """An event as it comes in over discord.py's connection."""
        cast(Any, self.client)._connection.parsers[event](data)

    def everyone(self, permissions: int) -> None:
        role = {"id": SERVER, "name": "@everyone", "permissions": str(permissions)}
        self.discord("GUILD_ROLE_UPDATE", {"guild_id": SERVER, "role": role})

    async def wait(self, minutes: int) -> None:
        for _ in range(minutes // 2):
            self.now += dt.timedelta(minutes=2)
            await self.runtime.run_poll()

    def post(self, author_id: str, *, days_ago: int = 0) -> None:
        self.now += dt.timedelta(seconds=1)
        when = self.now - dt.timedelta(days=days_ago)
        self.server.channel_history.setdefault(RULES, []).append(
            ChannelMessage(
                message_id=utc_to_snowflake(when),
                channel_id=RULES,
                server_id=SERVER,
                created_at=when,
                kind=MessageKind.DEFAULT,
                author_id=author_id,
                author_name=author_id,
            )
        )

    def titles(self) -> list[str]:
        return [alert.title for alert in self.alerts]

    async def status(self) -> str:
        """What `/setup status` replies."""
        self.client.runtime = self.runtime
        replies: list[str] = []

        async def _send(text: str, **_: Any) -> None:
            replies.append(text)

        group = cast(Any, self.client.tree.get_command("setup"))
        guild = SimpleNamespace(id=int(SERVER), name="My Server", owner_id=1)

        async def _owner(_: Any) -> Any:
            return guild

        group._require_owner = _owner
        interaction = SimpleNamespace(
            guild=guild, user=SimpleNamespace(id=1), response=SimpleNamespace(send_message=_send)
        )
        await group.status.callback(group, interaction)
        return replies[0]


def _run(
    tmp_path: Path,
    story: Callable[[_World], Coroutine[Any, Any, None]],
    *,
    include: tuple[str, ...] = (),
) -> None:
    async def _go() -> None:
        world = _World(tmp_path, include=include)
        try:
            await story(world)
        finally:
            world.store.close()

    asyncio.run(_go())


def test_watched_channel_that_becomes_hidden_is_reported_until_it_is_back(tmp_path: Path) -> None:
    async def _story(w: _World) -> None:
        w.post(STAFF, days_ago=3)
        await w.start(_read_only())
        assert w.alerts == []

        w.discord("CHANNEL_UPDATE", _hidden())
        await w.wait(4)
        assert w.alerts == [], "a short gap isn't reported"
        await w.wait(20)
        assert w.titles() == [LOST]
        assert w.alerts[0].severity is Severity.MEDIUM
        line = w.alerts[0].lines[0]
        assert line.startswith(f"#rules ({RULES}) in My Server: hidden from the watcher")
        assert "___hidden___" not in line

        await w.start(_hidden())
        await w.wait(20)
        assert w.titles() == [LOST], "a restart neither repeats nor drops it"

        w.post(STRANGER)
        w.discord("CHANNEL_UPDATE", _read_only())
        await w.wait(10)
        assert sorted(w.titles()[1:]) == [
            "Unusual sender in #rules (My Server)",
            "Watched channel(s) readable again",
        ], "the post made while it was hidden is found too"

    _run(tmp_path, _story)


def test_role_change_that_takes_the_view_away_is_reported(tmp_path: Path) -> None:
    async def _story(w: _World) -> None:
        w.post(STAFF, days_ago=3)
        await w.start(_read_only())
        w.everyone(SEND | HISTORY | AUDIT_LOG)
        await w.wait(2)  # a look before Discord sends the stand-in
        assert "can't be read: 1." in await w.status()
        w.discord("CHANNEL_UPDATE", _hidden())
        await w.wait(10)
        assert w.titles() == [LOST]

        w.discord("CHANNEL_UPDATE", _read_only())
        w.everyone(VIEW | SEND | HISTORY | AUDIT_LOG)
        await w.wait(10)
        assert w.titles() == [LOST, "Watched channel(s) readable again"]

        w.everyone(SEND | HISTORY | AUDIT_LOG)  # and if Discord sends nothing about the channel
        await w.wait(12)
        assert w.titles()[2:] == [LOST]
        await w.start(_hidden())
        await w.wait(20)
        assert w.titles()[3:] == []

    _run(tmp_path, _story)


def test_channel_hidden_while_the_watcher_was_off_is_reported(tmp_path: Path) -> None:
    async def _story(w: _World) -> None:
        await w.start(_read_only())
        await w.start(_hidden())
        await w.wait(10)
        assert w.titles() == [LOST]
        assert RULES in w.alerts[0].lines[0]

    _run(tmp_path, _story)


def test_channel_hidden_from_the_first_start_is_counted_not_reported(tmp_path: Path) -> None:
    async def _story(w: _World) -> None:
        await w.start(_hidden(), _read_only(OTHER, "news"))
        await w.wait(20)
        assert w.alerts == []
        status = await w.status()
        assert "(1 readable)" in status
        assert "Channels hidden from the watcher: 1." in status

        w.discord("CHANNEL_UPDATE", _read_only())
        await w.wait(2)
        status = await w.status()
        assert "(2 readable)" in status
        assert "hidden from the watcher" not in status

    _run(tmp_path, _story)


def test_channel_chosen_by_hand_is_reported_when_hidden_from_the_first_start(
    tmp_path: Path,
) -> None:
    async def _story(w: _World) -> None:
        await w.start(_hidden())
        await w.wait(10)
        assert w.titles() == [LOST]
        assert "hidden from the watcher" in w.alerts[0].lines[0]

    _run(tmp_path, _story, include=(RULES,))


def test_hidden_channel_that_is_excluded_or_deleted_is_no_longer_watched(tmp_path: Path) -> None:
    async def _story(w: _World) -> None:
        await w.start(_read_only(), _read_only(OTHER, "news"))
        w.discord("CHANNEL_UPDATE", _hidden())
        w.discord("CHANNEL_UPDATE", _hidden(OTHER))
        await w.wait(10)
        assert w.titles() == [LOST]

        w.discord("CHANNEL_DELETE", _hidden())
        w.watch(ChannelWatchConfig(exclude=(OTHER,)))
        await w.start(_hidden(OTHER))
        await w.wait(20)
        assert w.titles() == [LOST, "Channel(s) no longer watched"]
        assert "(1 readable)" not in await w.status()

    _run(tmp_path, _story)


def test_one_message_about_a_channel_back_and_one_excluded_says_both(tmp_path: Path) -> None:
    async def _story(w: _World) -> None:
        await w.start(_read_only(), _read_only(OTHER, "news"))
        w.discord("CHANNEL_UPDATE", _hidden())
        w.discord("CHANNEL_UPDATE", _hidden(OTHER))
        await w.wait(10)
        w.discord("CHANNEL_UPDATE", _read_only())
        w.watch(ChannelWatchConfig(exclude=(OTHER,)))
        w.runtime.update_config(w.config)
        await w.wait(14)
        assert w.titles() == [LOST, "Channel(s) readable again or no longer watched"]

    _run(tmp_path, _story)


def test_status_counts_only_channels_it_can_read(tmp_path: Path) -> None:
    async def _story(w: _World) -> None:
        unreadable = _channel(OTHER, "news", deny=SEND | HISTORY)
        await w.start(_read_only(), unreadable)
        status = await w.status()
        assert "(1 readable)" in status
        assert "Channels that should be watched but can't be read: 1." in status

    _run(tmp_path, _story)


def test_status_says_so_when_the_audit_log_cannot_be_read(tmp_path: Path) -> None:
    async def _story(w: _World) -> None:
        await w.start(_read_only())
        assert "Audit-log catch-up: ok" in await w.status()
        w.everyone(VIEW | HISTORY)
        await w.wait(2)
        status = await w.status()
        assert "Audit-log catch-up: ok" not in status
        assert "not running: View Audit Log is missing" in status

        async def _refuse(*_: Any, **__: Any) -> Any:
            raise RuntimeError("403")

        cast(Any, w.backend).fetch_audit_logs = _refuse
        await w.runtime.run_audit_catchup(SERVER)
        assert "not running: View Audit Log is missing" in await w.status()

    _run(tmp_path, _story)


def test_webhook_moved_into_a_hidden_watched_channel_is_high_and_names_it(tmp_path: Path) -> None:
    async def _story(w: _World) -> None:
        await w.start(_read_only())
        w.discord("CHANNEL_UPDATE", _hidden())
        await w.wait(2)
        w.now += dt.timedelta(seconds=1)
        await w.runtime.handle_audit_log_entry(
            SERVER,
            AuditEntry(
                entry_id=utc_to_snowflake(w.now),
                action="webhook_create",
                target_id="600000000000000001",
                target_name="News",
                actor_id=STAFF,
                actor_name="Staff",
                created_at=w.now,
                channel_id=RULES,
            ),
        )
        assert [alert.severity for alert in w.alerts] == [Severity.HIGH]
        assert f'Channel: "#rules" (ID: {RULES})' in w.alerts[0].lines

    _run(tmp_path, _story)

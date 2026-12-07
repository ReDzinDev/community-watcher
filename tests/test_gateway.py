"""Tests for gateway intents, permissions, reconnect safety, live events, and audit catch-up."""

from __future__ import annotations

import asyncio
import datetime as dt
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import discord

from community_watcher.alerts.model import Alert
from community_watcher.config import (
    AppConfig,
    BotWatchModuleConfig,
    ChannelWatchConfig,
    ModulesConfig,
    SecretStr,
    ServerConfig,
    Severity,
    SlackAlertConfig,
    WatchedBotConfig,
)
from community_watcher.core.channels import (
    READ_MESSAGE_HISTORY_BIT,
    SEND_MESSAGES_BIT,
    VIEW_AUDIT_LOG_BIT,
    VIEW_CHANNEL_BIT,
    ChannelKind,
    ChannelMessage,
    ChannelSnapshot,
    MessageKind,
    PermissionOverwrite,
)
from community_watcher.core.grading import BAN_MEMBERS_BIT, KICK_MEMBERS_BIT, MANAGE_ROLES_BIT
from community_watcher.gateway import (
    AuditEntry,
    DiscordPyClient,
    MemberDetails,
    PresenceState,
    SelfMemberSnapshot,
    WatcherRuntime,
    build_intents,
    convert_audit_entry,
    convert_discord_message,
    convert_member_details,
    map_discord_fatal_error,
    required_permissions_int,
)
from community_watcher.store import Store
from tests.fake_gateway import FakeDiscordBackend, FakeGuildState

UTC = dt.UTC
SERVER_ID = "111111111111111111"
WATCHER_ID = "999000000000000001"
WICK_ID = "536991182035746816"
DYNO_USER_ID = "155149108183695360"
DYNO_APP_ID = "161660517914509312"


class _FakeClock:
    def __init__(self) -> None:
        self.mono = 1000.0
        self.utc = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)

    def advance(self, seconds: float) -> None:
        self.mono += seconds
        self.utc += dt.timedelta(seconds=seconds)


def _make_config(
    *,
    bot_watch: bool = True,
    offline: bool = True,
    bot_added: bool = True,
    channel_watch: bool = True,
    bots: tuple[WatchedBotConfig, ...] = (
        WatchedBotConfig(
            user_id=WICK_ID,
            name="Wick",
            preset_key="wick",
            status_page="https://wickbot.com/status",
        ),
    ),
) -> AppConfig:
    return AppConfig(
        discord_token_env="DISCORD_TOKEN",
        discord_token=SecretStr("fake-token"),
        modules=ModulesConfig(
            bot_watch=BotWatchModuleConfig(
                enabled=bot_watch,
                offline=offline,
                offline_after_seconds=240,
            ),
            bot_added=bot_added,
            channel_watch=channel_watch,
        ),
        custom_bots={},
        servers=(
            ServerConfig(
                id=SERVER_ID,
                bots=bots,
                channels=ChannelWatchConfig(auto=True),
            ),
        ),
        alerts=(
            SlackAlertConfig(
                name="slack",
                webhook_env="SLACK",
                webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok"),
            ),
        ),
    )


def _make_guild(*, include_wick: bool = True, wick_online: bool = True) -> FakeGuildState:
    watcher_role = "300000000000000001"
    members: dict[str, MemberDetails] = {}
    presences: dict[str, PresenceState] = {}
    if include_wick:
        members[WICK_ID] = MemberDetails(
            user_id=WICK_ID,
            username="wick",
            display_name="Wick",
            is_bot=True,
            role_ids=(SERVER_ID,),
            role_names=(),
            joined_at=dt.datetime(2025, 1, 1, tzinfo=UTC),
        )
        presences[WICK_ID] = PresenceState.ONLINE if wick_online else PresenceState.OFFLINE
    return FakeGuildState(
        guild_id=SERVER_ID,
        name="Test Server",
        everyone_role_id=SERVER_ID,
        role_permissions={
            SERVER_ID: VIEW_CHANNEL_BIT | SEND_MESSAGES_BIT | READ_MESSAGE_HISTORY_BIT,
            watcher_role: VIEW_AUDIT_LOG_BIT | VIEW_CHANNEL_BIT | READ_MESSAGE_HISTORY_BIT,
        },
        self_member=SelfMemberSnapshot(user_id=WATCHER_ID, role_ids=(watcher_role,)),
        members=members,
        presences=presences,
    )


def test_intents_and_permissions_match_exact_spec_matrix() -> None:
    all_on = ModulesConfig(
        bot_watch=BotWatchModuleConfig(enabled=True, offline=True),
        bot_added=True,
        channel_watch=True,
    )
    intents = build_intents(all_on)
    # Exact 4 intents: Guilds, Guild Moderation, Guild Presences, Guild Messages
    assert intents.guilds is True
    assert intents.moderation is True
    assert intents.presences is True
    assert intents.guild_messages is True
    assert intents.dm_messages is False
    assert intents.members is False
    assert intents.message_content is False
    expected_bits = (
        discord.Intents(guilds=True).value
        | discord.Intents(moderation=True).value
        | discord.Intents(presences=True).value
        | discord.Intents(guild_messages=True).value
    )
    assert intents.value == expected_bits
    assert required_permissions_int(all_on) == 66_688

    # Turning offline off drops Guild Presences only
    no_offline = ModulesConfig(
        bot_watch=BotWatchModuleConfig(enabled=True, offline=False),
        bot_added=True,
        channel_watch=True,
    )
    assert build_intents(no_offline).presences is False
    assert build_intents(no_offline).moderation is True
    assert required_permissions_int(no_offline) == 66_688

    # Turning channel_watch off drops Guild Messages + View Channel + Read Message History
    no_ch = ModulesConfig(
        bot_watch=BotWatchModuleConfig(enabled=True, offline=False),
        bot_added=True,
        channel_watch=False,
    )
    assert build_intents(no_ch).guild_messages is False
    assert required_permissions_int(no_ch) == 128

    # Turning both bot_watch and bot_added off drops Guild Moderation + View Audit Log
    only_ch = ModulesConfig(
        bot_watch=BotWatchModuleConfig(enabled=False, offline=True),
        bot_added=False,
        channel_watch=True,
    )
    assert build_intents(only_ch).moderation is False
    assert build_intents(only_ch).presences is False
    assert build_intents(only_ch).guild_messages is True
    assert required_permissions_int(only_ch) == 1024 + 65536


def test_reconnect_empty_gateway_lookup_confirms_over_rest_no_false_removed(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(include_wick=True, wick_online=True)
        guild.gateway_query_returns_empty = True  # Simulate reconnect clearing chunk request!
        backend.guilds[SERVER_ID] = guild

        emitted: list[Alert] = []
        with Store(tmp_path / "gw.db") as store:
            rt = WatcherRuntime(
                config=_make_config(channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            await rt.run_poll()
            # Gateway returned empty, REST confirmed Wick IS present -> NO false removed or offline!
            assert (SERVER_ID, WICK_ID) in backend.rest_member_calls
            assert emitted == []

            # Advance past offline_after + quiet poll: still no false offline/removed alert!
            for _ in range(4):
                clock.advance(120)
                await rt.run_poll()
            assert emitted == []

    asyncio.run(_run())


def test_kick_and_readd_between_polls_is_still_reported(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        backend.guilds[SERVER_ID] = _make_guild(include_wick=True, wick_online=True)

        emitted: list[Alert] = []
        with Store(tmp_path / "kick.db") as store:
            rt = WatcherRuntime(
                config=_make_config(channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            # Initial healthy poll
            await rt.run_poll()
            assert emitted == []

            # Between polls: Wick is kicked (live audit event), then immediately re-added!
            clock.advance(10)
            await rt.handle_audit_log_entry(
                SERVER_ID,
                AuditEntry(
                    entry_id="500000000000000100",
                    action="kick",
                    target_id=WICK_ID,
                    actor_id="777000000000000001",
                    actor_name="RogueMod",
                    created_at=clock.utc,
                ),
            )
            assert len(emitted) == 1
            assert emitted[0].severity is Severity.HIGH
            assert emitted[0].mention is True
            assert "Wick" in emitted[0].title
            assert any("RogueMod" in line for line in emitted[0].lines)

            # Next poll sees Wick back in the server (re-added!) -> resolves after quiet poll
            clock.advance(120)
            await rt.run_poll()
            clock.advance(120)
            await rt.run_poll()
            assert len(emitted) == 2
            assert emitted[1].is_resolved is True

    asyncio.run(_run())


def test_watcher_removed_posts_high_and_suppresses_server_problems(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        backend.guilds[SERVER_ID] = _make_guild(include_wick=True, wick_online=False)

        emitted: list[Alert] = []
        with Store(tmp_path / "rm.db") as store:
            rt = WatcherRuntime(
                config=_make_config(channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            # Start Wick offline (pending)
            await rt.run_poll()
            assert emitted == []

            # Watcher removed from guild -> posts HIGH immediately and suppresses Wick offline!
            clock.advance(30)
            del backend.guilds[SERVER_ID]
            await rt.handle_guild_remove(SERVER_ID)
            assert len(emitted) == 1
            assert emitted[0].severity is Severity.HIGH
            assert emitted[0].mention is True
            assert "removed" in emitted[0].title.lower()

            # Polls while watcher stays removed emit NOTHING else (no cant_check, no bot alerts)
            for _ in range(10):
                clock.advance(120)
                await rt.run_poll()
            assert len(emitted) == 1

    asyncio.run(_run())


def test_audit_catchup_finds_bot_added_and_integration_removal_while_disconnected(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        dyno_cfg = WatchedBotConfig(
            user_id=DYNO_USER_ID,
            name="Dyno",
            preset_key="dyno",
            application_id=DYNO_APP_ID,
            status_page="https://dyno.gg/status",
        )
        guild = _make_guild(include_wick=True, wick_online=True)
        dangerous_role = "400000000000000001"
        guild.role_permissions[dangerous_role] = (
            BAN_MEMBERS_BIT | KICK_MEMBERS_BIT | MANAGE_ROLES_BIT
        )
        new_bot_id = "888000000000000001"
        guild.members[new_bot_id] = MemberDetails(
            user_id=new_bot_id,
            username="SketchyBot",
            display_name="SketchyBot",
            is_bot=True,
            role_ids=(SERVER_ID, dangerous_role),
            role_names=("ModBot",),
            joined_at=clock.utc - dt.timedelta(minutes=2),
        )
        # Audit log entries that happened while disconnected (after cursor 500000000000000010)
        guild.audit_log = [
            AuditEntry(
                entry_id="500000000000000020",
                action="bot_add",
                target_id=new_bot_id,
                target_name="SketchyBot",
                actor_id="777000000000000002",
                actor_name="CompromisedAdmin",
                created_at=clock.utc - dt.timedelta(minutes=2),
            ),
            AuditEntry(
                entry_id="500000000000000021",
                action="integration_delete",
                target_id="600000000000000999",  # Integration ID, NOT Dyno user ID!
                application_id=DYNO_APP_ID,  # Matches Dyno via application_id!
                actor_id="777000000000000002",
                actor_name="CompromisedAdmin",
                created_at=clock.utc - dt.timedelta(minutes=1),
            ),
        ]
        backend.guilds[SERVER_ID] = guild

        emitted: list[Alert] = []
        with Store(tmp_path / "catchup.db") as store:
            store.set_audit_cursor(
                SERVER_ID, "500000000000000010", clock.utc - dt.timedelta(minutes=5)
            )
            rt = WatcherRuntime(
                config=_make_config(channel_watch=False, bots=(dyno_cfg,)),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            await rt.run_audit_catchup(SERVER_ID)
            # Both bot_add (HIGH: 3 manage-level perms) AND Dyno integration_delete (HIGH) found!
            assert len(emitted) == 2
            bot_add_alert = next(a for a in emitted if "bot added" in a.title.lower())
            assert bot_add_alert.severity is Severity.HIGH
            assert bot_add_alert.mention is True
            assert any("Found on catch-up" in line for line in bot_add_alert.lines)
            assert any("CompromisedAdmin" in line for line in bot_add_alert.lines)

            dyno_alert = next(a for a in emitted if "Dyno" in a.title)
            assert dyno_alert.severity is Severity.HIGH
            assert dyno_alert.mention is True
            assert any("integration removed" in line.lower() for line in dyno_alert.lines)
            assert store.get_audit_cursor(SERVER_ID) == "500000000000000021"

    asyncio.run(_run())


def test_channel_watch_end_to_end_live_alert_and_404_fallback(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(include_wick=True, wick_online=True)
        ch_id = "500000000000000001"
        guild.channels = [
            ChannelSnapshot(
                channel_id=ch_id,
                server_id=SERVER_ID,
                name="announcements",
                kind=ChannelKind.ANNOUNCEMENT,
                overwrites=(
                    PermissionOverwrite(SERVER_ID, "role", allow=VIEW_CHANNEL_BIT, deny=0),
                ),
                last_message_id="100000000000000001",
            )
        ]
        guild.channel_history[ch_id] = [
            ChannelMessage(
                message_id="100000000000000001",
                channel_id=ch_id,
                server_id=SERVER_ID,
                created_at=clock.utc - dt.timedelta(days=5),
                kind=MessageKind.DEFAULT,
                author_id="700000000000000001",
            )
        ]
        backend.guilds[SERVER_ID] = guild

        emitted: list[Alert] = []
        with Store(tmp_path / "ch.db") as store:
            rt = WatcherRuntime(
                config=_make_config(bot_watch=False, bot_added=False, channel_watch=True),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            # First poll performs first-read learning (no alerts)
            await rt.run_poll()
            assert emitted == []

            # Live post from an unknown user who already left (404 on REST fetch) -> HIGH alert!
            intruder_msg = ChannelMessage(
                message_id="100000000000000099",
                channel_id=ch_id,
                server_id=SERVER_ID,
                created_at=clock.utc + dt.timedelta(seconds=5),
                kind=MessageKind.DEFAULT,
                author_id="888000000000000099",
                author_name="HitAndRun",
            )
            await rt.handle_live_message(intruder_msg)
            assert len(emitted) == 1
            alert = emitted[0]
            assert alert.severity is Severity.HIGH
            assert alert.mention is True
            assert alert.title == "Unusual sender in #announcements (Test Server)"
            assert any("not in the server any more" in line for line in alert.lines)
            assert (
                alert.links[0].url
                == f"https://discord.com/channels/{SERVER_ID}/{ch_id}/100000000000000099"
            )

    asyncio.run(_run())


def test_first_start_catchup_10m_watched_bot_skipped_unknown_role_high_and_fatal_map(
    tmp_path: Path,
) -> None:
    assert map_discord_fatal_error(discord.LoginFailure("bad token")) == "token_rejected"
    assert (
        map_discord_fatal_error(discord.PrivilegedIntentsRequired(shard_id=None))
        == "privileged_intent_refused"
    )

    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(include_wick=True, wick_online=True)
        # Bot with an unreadable role ID missing from guild.role_permissions -> unknown -> HIGH!
        mystery_bot = "888000000000000055"
        guild.members[mystery_bot] = MemberDetails(
            user_id=mystery_bot,
            username="MysteryBot",
            display_name="MysteryBot",
            is_bot=True,
            role_ids=(SERVER_ID, "999999999999999999"),
            role_names=("MissingRole",),
            joined_at=clock.utc - dt.timedelta(minutes=2),
        )
        guild.audit_log = [
            # Too old (15 min ago) -> outside first-start 10-min lookback!
            AuditEntry(
                entry_id="500000000000000001",
                action="bot_add",
                target_id="888000000000000002",
                target_name="OldBot",
                actor_id="777",
                actor_name="Mod",
                created_at=clock.utc - dt.timedelta(minutes=15),
            ),
            # Watched bot re-added (Wick) -> skipped by bot_added!
            AuditEntry(
                entry_id="500000000000000002",
                action="bot_add",
                target_id=WICK_ID,
                target_name="Wick",
                actor_id="777",
                actor_name="Mod",
                created_at=clock.utc - dt.timedelta(minutes=3),
            ),
            # Mystery bot added 2 min ago -> unknown role -> HIGH!
            AuditEntry(
                entry_id="500000000000000003",
                action="bot_add",
                target_id=mystery_bot,
                target_name="MysteryBot",
                actor_id="777",
                actor_name="Mod",
                created_at=clock.utc - dt.timedelta(minutes=2),
            ),
        ]
        backend.guilds[SERVER_ID] = guild

        emitted: list[Alert] = []
        with Store(tmp_path / "first_catchup.db") as store:
            rt = WatcherRuntime(
                config=_make_config(offline=False, channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            await rt.run_audit_catchup(SERVER_ID)
            assert len(emitted) == 1
            assert emitted[0].severity is Severity.HIGH
            assert emitted[0].mention is True
            assert any("unknown" in line.lower() for line in emitted[0].lines)

            # With offline=False, poll uses REST member fetch only (zero gateway query calls)
            await rt.run_poll()
            assert backend.query_calls == []
            assert (SERVER_ID, WICK_ID) in backend.rest_member_calls
            assert SERVER_ID in backend.self_member_calls

    asyncio.run(_run())


def test_converters_never_read_message_content_preserve_raw_roles_and_live_audit_fields() -> None:
    # 1. convert_discord_message MUST NEVER touch content, embeds, or attachments
    class _ForbiddenContentMsg:
        id = 100000000000000001
        channel = SimpleNamespace(id=500000000000000001)
        guild = SimpleNamespace(id=111111111111111111)
        created_at = dt.datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
        type = discord.MessageType.chat_input_command
        author = SimpleNamespace(id=200000000000000001, bot=True, name="bot", display_name="Bot")
        webhook_id = None
        flags = SimpleNamespace(is_crossposted=False)
        interaction_metadata = SimpleNamespace(user=SimpleNamespace(id=300000000000000001))

        @property
        def content(self) -> str:
            raise AssertionError("content must never be read")

        @property
        def embeds(self) -> list[object]:
            raise AssertionError("embeds must never be read")

        @property
        def attachments(self) -> list[object]:
            raise AssertionError("attachments must never be read")

    converted_msg = convert_discord_message(cast(discord.Message, _ForbiddenContentMsg()))
    assert converted_msg.interaction_user_id == "300000000000000001"
    assert converted_msg.kind is MessageKind.CHAT_INPUT_COMMAND

    # 2. convert_audit_entry preserves user_id when user=None and dict account on integration_delete
    fake_entry = SimpleNamespace(
        id=900000000000000001,
        action=discord.AuditLogAction.integration_delete,
        target=SimpleNamespace(id=800000000000000001, name="Dyno"),
        user=None,
        user_id=777000000000000009,
        before=SimpleNamespace(application_id=None, account={"id": DYNO_USER_ID}),
        created_at=dt.datetime(2026, 12, 7, 12, 0, tzinfo=UTC),
    )
    audit = convert_audit_entry(cast(discord.AuditLogEntry, fake_entry))
    assert audit is not None
    assert audit.actor_id == "777000000000000009"
    assert audit.account_id == DYNO_USER_ID

    # 3. convert_member_details preserves uncached role IDs from _roles missing from .roles
    cached_everyone = SimpleNamespace(id=int(SERVER_ID), name="@everyone", position=0)
    fake_member = SimpleNamespace(
        id=888000000000000077,
        name="newbot",
        display_name="NewBot",
        bot=True,
        guild=SimpleNamespace(id=int(SERVER_ID)),
        roles=[cached_everyone],
        _roles=[999888777666555444],  # uncached role absent from .roles!
        joined_at=dt.datetime(2026, 12, 7, 12, 0, tzinfo=UTC),
    )
    details = convert_member_details(cast(discord.Member, fake_member))
    assert "999888777666555444" in details.role_ids


def test_dynamic_watcher_id_unreadable_channel_skips_live_and_exception_does_not_drop_alert(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        # Start with empty watcher_user_id (before Discord login!)
        backend = FakeDiscordBackend(watcher_user_id="")
        guild = _make_guild(include_wick=True, wick_online=True)
        ch_id = "500000000000000001"
        guild.channels = [
            ChannelSnapshot(
                channel_id=ch_id,
                server_id=SERVER_ID,
                name="announcements",
                kind=ChannelKind.ANNOUNCEMENT,
                overwrites=(
                    PermissionOverwrite(SERVER_ID, "role", allow=VIEW_CHANNEL_BIT, deny=0),
                ),
                last_message_id="100000000000000001",
            )
        ]
        guild.channel_history[ch_id] = [
            ChannelMessage(
                message_id="100000000000000001",
                channel_id=ch_id,
                server_id=SERVER_ID,
                created_at=clock.utc - dt.timedelta(days=5),
                kind=MessageKind.DEFAULT,
                author_id="700000000000000001",
            )
        ]
        backend.guilds[SERVER_ID] = guild

        emitted: list[Alert] = []
        with Store(tmp_path / "dyn.db") as store:
            rt = WatcherRuntime(
                config=_make_config(bot_watch=False, bot_added=False, channel_watch=True),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            # Login completes -> watcher_user_id becomes known AFTER WatcherRuntime.__init__!
            backend.set_watcher_user_id(WATCHER_ID)
            await rt.run_poll()
            assert emitted == []

            # Watcher's own message MUST still be ignored!
            await rt.handle_live_message(
                ChannelMessage(
                    message_id="100000000000000005",
                    channel_id=ch_id,
                    server_id=SERVER_ID,
                    created_at=clock.utc,
                    kind=MessageKind.DEFAULT,
                    author_id=WATCHER_ID,
                    author_is_bot=True,
                )
            )
            assert emitted == []

            # Channel becomes unreadable -> live message MUST NOT advance watermark or alert!
            guild.channel_read_error.add(ch_id)
            clock.advance(120)
            await rt.run_poll()
            gap_msg = ChannelMessage(
                message_id="100000000000000050",
                channel_id=ch_id,
                server_id=SERVER_ID,
                created_at=clock.utc + dt.timedelta(seconds=10),
                kind=MessageKind.DEFAULT,
                author_id="888000000000000050",
            )
            guild.channel_history[ch_id].append(gap_msg)
            await rt.handle_live_message(gap_msg)
            assert emitted == []
            ch_row = store.get_channel(ch_id)
            assert ch_row is not None
            assert ch_row.watermark == "100000000000000005"

            # Channel readable again + fetch_member raises TimeoutError -> alert still fires!
            guild.channel_read_error.clear()
            guild.rest_member_raise = True
            clock.advance(120)
            await rt.run_poll()
            assert len(emitted) == 1
            assert emitted[0].severity is Severity.HIGH
            assert any("member details unavailable" in line for line in emitted[0].lines)

    asyncio.run(_run())


def test_audit_cursor_seeded_deduped_and_live_removal_beats_inflight_poll(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(include_wick=True, wick_online=True)
        ch_id = "500000000000000001"
        guild.channels = [
            ChannelSnapshot(
                channel_id=ch_id,
                server_id=SERVER_ID,
                name="announcements",
                kind=ChannelKind.ANNOUNCEMENT,
                overwrites=(
                    PermissionOverwrite(SERVER_ID, "role", allow=VIEW_CHANNEL_BIT, deny=0),
                ),
                last_message_id="100000000000000001",
            )
        ]
        guild.channel_history[ch_id] = [
            ChannelMessage(
                message_id="100000000000000001",
                channel_id=ch_id,
                server_id=SERVER_ID,
                created_at=clock.utc - dt.timedelta(days=5),
                kind=MessageKind.DEFAULT,
                author_id="700000000000000001",
            )
        ]
        backend.guilds[SERVER_ID] = guild

        emitted: list[Alert] = []
        with Store(tmp_path / "race.db") as store:
            rt = WatcherRuntime(
                config=_make_config(channel_watch=True),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            # 1. Empty first-start catch-up seeds audit_cursor so later 20m disconnects don't miss
            await rt.run_audit_catchup(SERVER_ID)
            seeded = store.get_audit_cursor(SERVER_ID)
            assert seeded is not None

            # Duplicate live + catch-up for same bot_add entry emits ONCE
            entry = AuditEntry(
                entry_id=str(int(seeded) + 100),
                action="bot_add",
                target_id="888000000000000088",
                target_name="DupBot",
                actor_id="777000000000000001",
                created_at=clock.utc,
            )
            guild.audit_log.append(entry)
            await asyncio.gather(
                rt.run_audit_catchup(SERVER_ID),
                rt.handle_audit_log_entry(SERVER_ID, entry),
            )
            assert sum(1 for a in emitted if "bot added" in a.title.lower()) == 1

            # 2. First poll seeds channel watermark; second poll awaits hook where live kick fires!
            emitted.clear()
            await rt.run_poll()
            assert emitted == []

            async def kick_mid_poll(_cid: str) -> None:
                await rt.handle_audit_log_entry(
                    SERVER_ID,
                    AuditEntry(
                        entry_id=str(int(seeded) + 200),
                        action="kick",
                        target_id=WICK_ID,
                        actor_id="777000000000000001",
                        actor_name="Mod",
                        created_at=clock.utc,
                    ),
                )

            guild.on_channel_read = kick_mid_poll
            clock.advance(120)
            await rt.run_poll()
            # Live kick opened BOT_REMOVED HIGH, and stale poll snapshot MUST NOT resolve it!
            assert len(emitted) == 1
            assert emitted[0].is_resolved is False
            assert len(rt.tracker.carried_over_incidents()) == 1

            # 3. Cached server name preserved when watcher is removed after guild eviction
            del backend.guilds[SERVER_ID]
            await rt.handle_guild_remove(SERVER_ID)
            assert "Test Server" in emitted[-1].title

    asyncio.run(_run())


def test_discord_py_client_is_connected_and_close_code_4004_4014() -> None:
    async def _run() -> None:
        client = DiscordPyClient(config=_make_config())
        assert client.is_connected() is False
        # Simulate ready + open ws, then disconnect
        ready_ev = asyncio.Event()
        ready_ev.set()
        cast(Any, client)._ready = ready_ev
        cast(Any, client).ws = SimpleNamespace(open=True)
        await client.on_ready()
        assert client.is_connected() is True
        await client.on_disconnect()
        assert client.is_connected() is False
        await client.on_resumed()
        assert client.is_connected() is True

    asyncio.run(_run())

    ws_4004 = SimpleNamespace(close_code=4004, closed=True)
    ws_4014 = SimpleNamespace(close_code=4014, closed=True)
    exc_4004 = discord.ConnectionClosed(cast(Any, ws_4004), shard_id=None, code=4004)
    exc_4014 = discord.ConnectionClosed(cast(Any, ws_4014), shard_id=None, code=4014)
    assert map_discord_fatal_error(exc_4004) == "token_rejected"
    assert map_discord_fatal_error(exc_4014) == "privileged_intent_refused"

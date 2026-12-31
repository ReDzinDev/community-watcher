"""Tests for gateway intents, permissions, reconnect safety, live events, and audit catch-up."""

from __future__ import annotations

import asyncio
import datetime as dt
import itertools
import socket
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import discord
import pytest
from aiohttp import web

from community_watcher import gateway
from community_watcher.alerts.model import Alert
from community_watcher.config import (
    AppConfig,
    BotWatchModuleConfig,
    ChannelWatchConfig,
    DiscordDmAlertConfig,
    DiscordWebhookAlertConfig,
    ModulesConfig,
    SecretStr,
    ServerConfig,
    Severity,
    SlackAlertConfig,
    TelegramAlertConfig,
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
from community_watcher.core.incidents import IncidentKind
from community_watcher.delivery.discord_dm import DmSendError
from community_watcher.delivery.discord_webhook import DiscordWebhookSender
from community_watcher.delivery.outbox import DeliveryManager
from community_watcher.delivery.slack import SlackSender
from community_watcher.delivery.telegram import TelegramSender
from community_watcher.gateway import (
    AUDIT_CATCHUP_FAILING_ALERT_AFTER,
    AUDIT_CATCHUP_LIMIT,
    AUDIT_ENTRY_MAX_ATTEMPTS,
    DISCORD_STATUS_URL,
    SWEEP_MAX_MESSAGES,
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
    required_intent_names,
    required_permission_names,
    required_permissions_int,
    utc_to_snowflake,
)
from community_watcher.store import IncidentRow, Store
from tests.fake_gateway import FakeDiscordBackend, FakeGuildState

UTC = dt.UTC
SERVER_ID = "111111111111111111"
WATCHER_ID = "999000000000000001"
WICK_ID = "536991182035746816"
BEEMO_ID = "515067662028636170"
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
        people_watch=True,
        access_watch=True,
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

    # people_watch alone needs Guild Moderation + View Audit Log, no Presences/Messages.
    only_people = ModulesConfig(
        bot_watch=BotWatchModuleConfig(enabled=False, offline=False),
        people_watch=True,
    )
    people_intents = build_intents(only_people)
    assert people_intents.guilds is True
    assert people_intents.moderation is True
    assert people_intents.presences is False
    assert people_intents.guild_messages is False
    assert people_intents.members is False
    assert people_intents.message_content is False
    assert required_permissions_int(only_people) == 128
    assert required_intent_names(only_people) == ("Guilds", "Guild Moderation")
    assert required_permission_names(only_people) == ("View Audit Log",)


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
                entry_id=utc_to_snowflake(clock.utc - dt.timedelta(minutes=15)),
                action="bot_add",
                target_id="888000000000000002",
                target_name="OldBot",
                actor_id="777",
                actor_name="Mod",
                created_at=clock.utc - dt.timedelta(minutes=15),
            ),
            # Watched bot re-added (Wick) -> skipped by bot_added!
            AuditEntry(
                entry_id=utc_to_snowflake(clock.utc - dt.timedelta(minutes=3)),
                action="bot_add",
                target_id=WICK_ID,
                target_name="Wick",
                actor_id="777",
                actor_name="Mod",
                created_at=clock.utc - dt.timedelta(minutes=3),
            ),
            # Mystery bot added 2 min ago -> unknown role -> HIGH!
            AuditEntry(
                entry_id=utc_to_snowflake(clock.utc - dt.timedelta(minutes=2)),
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


def test_discord_py_unavailable_guild_does_not_crash_and_other_servers_still_poll(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        unavailable_id = "111111111111111111"
        healthy_id = "222222222222222222"
        cfg = AppConfig(
            discord_token_env="DISCORD_TOKEN",
            discord_token=SecretStr("fake-token"),
            modules=ModulesConfig(
                bot_watch=BotWatchModuleConfig(enabled=True, offline=False),
                bot_added=False,
                channel_watch=False,
            ),
            servers=(
                ServerConfig(id=unavailable_id, bots=(), channels=ChannelWatchConfig()),
                ServerConfig(id=healthy_id, bots=(), channels=ChannelWatchConfig()),
            ),
            alerts=(),
        )
        client = DiscordPyClient(config=cfg)
        cast(Any, client)._gateway_connected = True
        ready_ev = asyncio.Event()
        ready_ev.set()
        cast(Any, client)._ready = ready_ev
        cast(Any, client).ws = SimpleNamespace(open=True)
        # Build both guilds through discord.py's own payload path, as READY does.
        cast(Any, client)._connection._add_guild_from_data(
            {"id": unavailable_id, "unavailable": True}
        )
        cast(Any, client)._connection._add_guild_from_data(
            {
                "id": healthy_id,
                "name": "Healthy Server",
                "roles": [
                    {
                        "id": healthy_id,
                        "name": "@everyone",
                        "permissions": "128",
                        "position": 0,
                        "color": 0,
                        "hoist": False,
                        "managed": False,
                        "mentionable": False,
                    }
                ],
                "channels": [],
                "unavailable": False,
            }
        )

        async def _fake_fetch_self_member(server_id: str) -> SelfMemberSnapshot:
            assert server_id == healthy_id
            return SelfMemberSnapshot(user_id=WATCHER_ID, role_ids=())

        cast(Any, client).fetch_self_member = _fake_fetch_self_member

        snap = client.get_guild(unavailable_id)
        assert snap is not None
        assert snap.available is False
        assert snap.name == ""
        assert snap.everyone_role_id == unavailable_id
        assert snap.role_permissions == {}
        assert snap.channels == ()

        poll_completed = False

        async def _on_poll_complete() -> None:
            nonlocal poll_completed
            poll_completed = True

        with Store(tmp_path / "unavailable.db") as store:
            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=client,
                enqueue_alert=lambda _a: None,
                on_poll_complete=_on_poll_complete,
            )
            await rt.run_poll()
            assert poll_completed is True
            active = {(r.key.server_id, r.key.kind) for r in rt.tracker.active_records()}
            assert active == {(unavailable_id, IncidentKind.CANT_CHECK_SERVER)}

    asyncio.run(_run())


def test_unavailable_guild_does_not_overwrite_stored_server_name(tmp_path: Path) -> None:
    async def _run() -> None:
        server_id = "222222222222222222"
        cfg = AppConfig(
            discord_token_env="DISCORD_TOKEN",
            discord_token=SecretStr("fake-token"),
            modules=ModulesConfig(
                bot_watch=BotWatchModuleConfig(enabled=True, offline=False),
                bot_added=False,
                channel_watch=False,
            ),
            servers=(ServerConfig(id=server_id, bots=(), channels=ChannelWatchConfig()),),
            alerts=(),
        )
        client = DiscordPyClient(config=cfg)
        cast(Any, client)._gateway_connected = True
        ready_ev = asyncio.Event()
        ready_ev.set()
        cast(Any, client)._ready = ready_ev
        cast(Any, client).ws = SimpleNamespace(open=True)

        def _add_guild(*, available: bool) -> None:
            data: dict[str, Any] = {"id": server_id, "unavailable": not available}
            if available:
                data.update(
                    name="Stored Server Name",
                    roles=[
                        {
                            "id": server_id,
                            "name": "@everyone",
                            "permissions": "128",
                            "position": 0,
                            "color": 0,
                            "hoist": False,
                            "managed": False,
                            "mentionable": False,
                        }
                    ],
                    channels=[],
                )
            cast(Any, client)._connection._add_guild_from_data(data)

        async def _fake_fetch_self_member(_server_id: str) -> SelfMemberSnapshot:
            return SelfMemberSnapshot(user_id=WATCHER_ID, role_ids=())

        cast(Any, client).fetch_self_member = _fake_fetch_self_member
        _add_guild(available=True)
        with Store(tmp_path / "unavailable_name.db") as store:
            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=client,
                enqueue_alert=lambda _a: None,
            )
            await rt.run_poll()
            assert cast(Any, rt)._guild_names[server_id] == "Stored Server Name"

            _add_guild(available=False)
            snap = client.get_guild(server_id)
            assert snap is not None and snap.available is False and snap.name == ""
            await rt.run_poll()
            assert cast(Any, rt)._guild_names[server_id] == "Stored Server Name"
            assert cast(Any, rt)._server_label(server_id) == "Stored Server Name"

    asyncio.run(_run())


def test_audit_cursor_never_advances_past_inflight_bot_add_or_cancel(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        guild = _make_guild()
        new_bot = "888000000000000055"
        guild.members[new_bot] = MemberDetails(
            user_id=new_bot,
            username="SettlingBot",
            display_name="SettlingBot",
            is_bot=True,
            role_ids=(SERVER_ID,),
            role_names=(),
            joined_at=clock.utc,
        )
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []

        with Store(tmp_path / "inflight_cursor.db") as store:
            store.set_audit_cursor(SERVER_ID, "100", clock.utc)
            rt = WatcherRuntime(
                config=_make_config(channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.15,
            )

            bot_add_entry = AuditEntry(
                entry_id="101",
                action="bot_add",
                target_id=new_bot,
                target_name="SettlingBot",
                actor_id="777",
                actor_name="Admin",
                created_at=clock.utc,
            )
            role_create_entry = AuditEntry(
                entry_id="102",
                action="other",
                target_id="999",
                created_at=clock.utc,
            )

            # Start bot_add (sleeps 150ms), then receive higher-ID role_create ("other").
            task_add = asyncio.create_task(rt.handle_audit_log_entry(SERVER_ID, bot_add_entry))
            await asyncio.sleep(0.02)
            await rt.handle_audit_log_entry(SERVER_ID, role_create_entry)

            # While bot_add 101 is still settling, SQLite audit_cursor MUST remain at 100!
            assert store.get_audit_cursor(SERVER_ID) == "100"

            await task_add
            # Once bot_add completes, deferred cursor 102 flushes cleanly.
            assert store.get_audit_cursor(SERVER_ID) == "102"
            assert len(emitted) == 1

            # Cancelling a settling bot_add (201) after 202 ("other") MUST leave cursor at 102!
            entry_201 = AuditEntry(
                entry_id="201",
                action="bot_add",
                target_id=new_bot,
                target_name="SettlingBot",
                actor_id="777",
                actor_name="Admin",
                created_at=clock.utc,
            )
            entry_202 = AuditEntry(
                entry_id="202",
                action="other",
                target_id="999",
                created_at=clock.utc,
            )
            task_cancel = asyncio.create_task(rt.handle_audit_log_entry(SERVER_ID, entry_201))
            await asyncio.sleep(0.02)
            await rt.handle_audit_log_entry(SERVER_ID, entry_202)
            task_cancel.cancel()
            await asyncio.gather(task_cancel, return_exceptions=True)
            assert store.get_audit_cursor(SERVER_ID) == "102"

    asyncio.run(_run())


def test_load_persisted_state_prunes_orphaned_incidents_and_marks_channels_unwatched(
    tmp_path: Path,
) -> None:
    clock = _FakeClock()
    backend = FakeDiscordBackend()
    removed_server = "222222222222222222"
    removed_bot = "515067662028636170"
    ch_active_id = "600000000000000001"
    ch_removed_id = "600000000000000002"

    with Store(tmp_path / "orphan_state.db") as store:
        store.upsert_channel(ch_active_id, SERVER_ID, "1000", first_watched_at=clock.utc)
        store.upsert_channel(ch_removed_id, removed_server, "1000", first_watched_at=clock.utc)
        for kind, sid, tid, sev in [
            (IncidentKind.BOT_REMOVED.value, SERVER_ID, WICK_ID, "high"),  # still monitored
            (IncidentKind.BOT_OFFLINE.value, SERVER_ID, WICK_ID, "medium"),  # offline disabled
            (IncidentKind.BOT_REMOVED.value, SERVER_ID, removed_bot, "high"),  # bot removed
            (IncidentKind.CHANNEL_UNWATCHABLE.value, SERVER_ID, ch_active_id, "medium"),  # ch off
            (IncidentKind.WATCHER_REMOVED.value, removed_server, removed_server, "high"),  # srv off
        ]:
            store.upsert_incident(
                IncidentRow(
                    incident_key=f"{kind}:{sid}:{tid}",
                    kind=kind,
                    server_id=sid,
                    target_id=tid,
                    severity=sev,
                    state="open",
                    opened_at=clock.utc,
                    clearing_since=None,
                    payload_json='{"detail":"prev"}',
                )
            )

        cfg = _make_config(offline=False, channel_watch=False)
        rt = WatcherRuntime(
            config=cfg,
            store=store,
            backend=backend,
            enqueue_alert=lambda _a: None,
            mono_clock=lambda: clock.mono,
            utc_clock=lambda: clock.utc,
        )
        carried = rt.load_persisted_state()

        # Only BOT_REMOVED for WICK_ID in SERVER_ID remains monitored!
        assert len(carried) == 1
        assert WICK_ID in carried[0]
        remaining_rows = store.list_incidents()
        assert [r.incident_key for r in remaining_rows] == [f"bot_removed:{SERVER_ID}:{WICK_ID}"]

        ch_active = store.get_channel(ch_active_id)
        ch_removed = store.get_channel(ch_removed_id)
        assert ch_active is not None and ch_active.unwatched_since == clock.utc
        assert ch_removed is not None and ch_removed.unwatched_since == clock.utc


def test_removal_audit_search_picks_newest_entry_and_skips_repeat_rest_polls(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        guild = _make_guild(include_wick=False)
        guild.audit_log = [
            AuditEntry(
                entry_id="100",
                action="kick",
                target_id=WICK_ID,
                actor_id="777",
                actor_name="OldKicker",
                created_at=clock.utc - dt.timedelta(hours=1),
            ),
            AuditEntry(
                entry_id="200",
                action="ban",
                target_id=WICK_ID,
                actor_id="888",
                actor_name="NewBanner",
                created_at=clock.utc - dt.timedelta(seconds=30),
            ),
        ]
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []

        with Store(tmp_path / "removal_search.db") as store:
            rt = WatcherRuntime(
                config=_make_config(offline=False, channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
            )
            await rt.run_poll()
            assert len(emitted) == 1
            assert any("banned by NewBanner" in line for line in emitted[0].lines)

            # Clear audit log (simulating entry scrolling past 50) and poll again.
            calls_before = len(backend.audit_log_calls)
            guild.audit_log.clear()
            clock.advance(120)
            await rt.run_poll()
            assert len(backend.audit_log_calls) == calls_before
            stored = store.list_incidents()
            assert len(stored) == 1
            assert "NewBanner" in stored[0].payload_json

    asyncio.run(_run())


def test_removal_alert_says_when_the_audit_log_could_not_be_read(tmp_path: Path) -> None:
    async def _run() -> None:
        backend = FakeDiscordBackend()
        backend.guilds[SERVER_ID] = _make_guild(include_wick=False)
        emitted: list[Alert] = []

        async def _fail(*_: Any, **__: Any) -> Any:
            raise TimeoutError("simulated audit log outage")

        cast(Any, backend).fetch_audit_logs = _fail
        with Store(tmp_path / "removal_unread.db") as store:
            rt = WatcherRuntime(
                config=_make_config(offline=False, channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
            )
            await rt.run_poll()
        text = " ".join(emitted[0].lines)
        assert "the audit log couldn't be read" in text
        assert "not found in the audit log" not in text

    asyncio.run(_run())


def test_discord_py_client_on_ready_isolates_callback_errors_and_guards_dm_before_login() -> None:
    async def _run() -> None:
        cfg = _make_config(offline=False, channel_watch=False)

        async def _boom(_c: DiscordPyClient) -> None:
            raise RuntimeError("transient warning failure")

        client = DiscordPyClient(config=cfg, on_ready_callback=_boom)
        try:
            await client.send_dm("333333333333333333", "hello", {"parse": []})
            raise AssertionError("expected DmSendError")
        except DmSendError as exc:
            assert exc.status == 0

        calls: list[int] = []

        class _FakeGuild:
            def __init__(self, gid: int, *, fail: bool = False) -> None:
                self.id = gid
                self.unavailable = False
                self._fail = fail

            async def fetch_member(self, _uid: int) -> object:
                calls.append(self.id)
                if self._fail:
                    raise TimeoutError("timed out")
                return object()

        unwatched_err = _FakeGuild(999999999999999991, fail=True)
        unwatched_ok = _FakeGuild(999999999999999992, fail=False)
        watched_guild = _FakeGuild(int(SERVER_ID), fail=False)
        cast(Any, client)._connection._guilds = {
            watched_guild.id: watched_guild,
            unwatched_err.id: unwatched_err,
            unwatched_ok.id: unwatched_ok,
        }
        shared = await client.shared_guild_ids_for_user("333333333333333333")
        assert str(unwatched_ok.id) in shared
        assert watched_guild.id not in calls

        events_order: list[str] = []
        catchup_called: list[str] = []
        poll_triggered = {"called": False}

        async def _boom_ordered(_c: DiscordPyClient) -> None:
            events_order.append("callback")
            raise RuntimeError("transient warning failure")

        cast(Any, client)._on_ready_callback = _boom_ordered

        class _StubRuntime:
            def mark_catchup_pending(self, _sids: object = None) -> None:
                events_order.append("mark_catchup_pending")

            async def run_audit_catchup(self, sid: str) -> None:
                events_order.append("catchup")
                catchup_called.append(sid)

            def trigger_poll(self) -> None:
                poll_triggered["called"] = True

        client.runtime = cast(Any, _StubRuntime())
        await client.on_ready()
        assert events_order[:3] == ["mark_catchup_pending", "callback", "catchup"]
        assert catchup_called == [SERVER_ID]
        assert poll_triggered["called"] is True

        # Closed client with user still set must also raise DmSendError(0), not RuntimeError.
        cast(Any, client)._connection.user = SimpleNamespace(id=int(WATCHER_ID))
        await client.close()
        try:
            await client.send_dm("333333333333333333", "hello", {"parse": []})
            raise AssertionError("expected DmSendError")
        except DmSendError as exc:
            assert exc.status == 0

    asyncio.run(_run())


def test_set_backend_updates_watcher_user_id_for_own_message_suppression(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        stale_backend = FakeDiscordBackend(watcher_user_id="")
        live_watcher_id = "999000000000000777"
        new_backend = FakeDiscordBackend(watcher_user_id=live_watcher_id)
        guild = _make_guild()
        ch_id = "600000000000000009"
        guild.channels = [
            ChannelSnapshot(
                channel_id=ch_id,
                server_id=SERVER_ID,
                name="announcements",
                kind=ChannelKind.ANNOUNCEMENT,
                overwrites=(
                    PermissionOverwrite(
                        target_id=SERVER_ID,
                        target_type="role",
                        allow=0,
                        deny=SEND_MESSAGES_BIT,
                    ),
                ),
                last_message_id="130000000000000100",
            )
        ]
        guild.channel_history[ch_id] = [
            ChannelMessage(
                message_id="130000000000000100",
                channel_id=ch_id,
                server_id=SERVER_ID,
                created_at=clock.utc - dt.timedelta(days=10),
                kind=MessageKind.DEFAULT,
                author_id="444000000000000001",
                author_is_bot=False,
                author_name="Admin",
            )
        ]
        new_backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []

        with Store(tmp_path / "retry_backend.db") as store:
            rt = WatcherRuntime(
                config=_make_config(offline=False, channel_watch=True),
                store=store,
                backend=stale_backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
            )
            rt.set_backend(new_backend)
            await rt.run_poll()
            assert emitted == []

            # Message authored by the swapped-in backend's watcher user MUST be ignored!
            await rt.handle_live_message(
                ChannelMessage(
                    message_id="130000000000000200",
                    channel_id=ch_id,
                    server_id=SERVER_ID,
                    created_at=clock.utc,
                    kind=MessageKind.DEFAULT,
                    author_id=live_watcher_id,
                    author_is_bot=True,
                    author_name="WatcherBot",
                )
            )
            assert emitted == []

    asyncio.run(_run())


def test_catchup_pending_blocks_live_cursor_before_catchup_and_recovers_after_failure(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()

        class _FlakyAuditBackend(FakeDiscordBackend):
            def __init__(self) -> None:
                super().__init__()
                self.fail_audit = False

            async def fetch_audit_logs(
                self,
                server_id: str,
                *,
                after_id: str | None = None,
                after_time: dt.datetime | None = None,
                actions: Any = None,
                limit: int = 50,
            ) -> list[AuditEntry]:
                if self.fail_audit:
                    raise RuntimeError("transient Discord 503")
                return await super().fetch_audit_logs(
                    server_id,
                    after_id=after_id,
                    after_time=after_time,
                    actions=actions,
                    limit=limit,
                )

        backend = _FlakyAuditBackend()
        guild = _make_guild()
        downtime_bot = "888000000000000066"
        guild.members[downtime_bot] = MemberDetails(
            user_id=downtime_bot,
            username="DowntimeBot",
            display_name="DowntimeBot",
            is_bot=True,
            role_ids=(SERVER_ID,),
            role_names=(),
            joined_at=clock.utc,
        )
        guild.audit_log = [
            AuditEntry(
                entry_id="150",
                action="bot_add",
                target_id=downtime_bot,
                target_name="DowntimeBot",
                actor_id="777",
                actor_name="Admin",
                created_at=clock.utc - dt.timedelta(minutes=2),
            ),
            AuditEntry(
                entry_id="200",
                action="other",
                target_id="999",
                created_at=clock.utc,
            ),
            AuditEntry(
                entry_id="201",
                action="other",
                target_id="999",
                created_at=clock.utc,
            ),
        ]
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []

        with Store(tmp_path / "catchup_pending.db") as store:
            store.set_audit_cursor(SERVER_ID, "100", clock.utc - dt.timedelta(minutes=5))
            rt = WatcherRuntime(
                config=_make_config(offline=False, channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            rt.mark_catchup_pending()

            # (a) Live "other" entry arriving BEFORE run_audit_catchup must NOT advance cursor!
            await rt.handle_audit_log_entry(SERVER_ID, guild.audit_log[1])
            assert store.get_audit_cursor(SERVER_ID) == "100"

            # (b) Transient failure in run_audit_catchup keeps barrier active!
            backend.fail_audit = True
            await rt.run_audit_catchup(SERVER_ID)
            await rt.handle_audit_log_entry(SERVER_ID, guild.audit_log[2])
            assert store.get_audit_cursor(SERVER_ID) == "100"

            # (c) Next poll retries catch-up, alerts downtime bot_add 150, and flushes 201!
            backend.fail_audit = False
            await rt.run_poll()
            assert len(emitted) == 1
            assert "Bot added" in emitted[0].title
            assert store.get_audit_cursor(SERVER_ID) == "201"

    asyncio.run(_run())


def test_end_to_end_runtime_to_delivery_links_escaping_and_mentions(tmp_path: Path) -> None:
    async def _run() -> None:
        slack_posts: list[dict[str, Any]] = []
        tg_posts: list[dict[str, Any]] = []
        wh_posts: list[dict[str, Any]] = []

        app = web.Application()

        async def _slack(req: web.Request) -> web.Response:
            slack_posts.append(await req.json())
            return web.Response(text="ok")

        async def _tg(req: web.Request) -> web.Response:
            tg_posts.append(await req.json())
            return web.json_response({"ok": True, "result": {"message_id": 1}})

        async def _wh(req: web.Request) -> web.Response:
            wh_posts.append(await req.json())
            return web.Response(status=204)

        tg_token = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
        app.router.add_post("/slack", _slack)
        app.router.add_post(f"/bot{tg_token}/sendMessage", _tg)
        app.router.add_post("/wh", _wh)

        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])
        site = web.SockSite(runner, sock)
        await site.start()
        base_url = f"http://127.0.0.1:{port}"

        try:
            clock = _FakeClock()
            backend = FakeDiscordBackend()
            guild = _make_guild()
            announce_ch_id = "600000000000000001"
            guild.channels = [
                ChannelSnapshot(
                    channel_id=announce_ch_id,
                    server_id=SERVER_ID,
                    name="announcements",
                    kind=ChannelKind.ANNOUNCEMENT,
                    overwrites=(
                        PermissionOverwrite(
                            target_id=SERVER_ID,
                            target_type="role",
                            allow=0,
                            deny=SEND_MESSAGES_BIT,
                        ),
                    ),
                    last_message_id="130000000000000100",
                )
            ]
            guild.channel_history[announce_ch_id] = [
                ChannelMessage(
                    message_id="130000000000000100",
                    channel_id=announce_ch_id,
                    server_id=SERVER_ID,
                    created_at=clock.utc - dt.timedelta(days=10),
                    kind=MessageKind.DEFAULT,
                    author_id="444000000000000001",
                    author_is_bot=False,
                    author_name="UsualAdmin",
                )
            ]
            attacker_id = "444000000000000999"
            guild.members[attacker_id] = MemberDetails(
                user_id=attacker_id,
                username="bad_user",
                display_name="@everyone <https://evil.test> **bold** <script>",
                is_bot=False,
                role_ids=(SERVER_ID,),
                role_names=(),
                joined_at=clock.utc,
            )
            backend.guilds[SERVER_ID] = guild

            slack_dest = SlackAlertConfig(
                name="s1",
                webhook_env="SLACK_WEBHOOK_URL",
                webhook_url=SecretStr("https://hooks.slack.com/services/T/B/X"),
                mention="<!here>",
                min_severity=Severity.LOW,
            )
            tg_dest = TelegramAlertConfig(
                name="t1",
                token_env="TELEGRAM_BOT_TOKEN",
                token=SecretStr(tg_token),
                chat_id="-1001234567890",
                mention="@oncall",
                min_severity=Severity.LOW,
            )
            wh_dest = DiscordWebhookAlertConfig(
                name="w1",
                url_env="DISCORD_ALERT_WEBHOOK",
                webhook_url=SecretStr("https://discord.com/api/webhooks/111111111111111111/token"),
                webhook_id="111111111111111111",
                mention_role="222222222222222222",
                min_severity=Severity.LOW,
            )
            cfg = AppConfig(
                discord_token_env="DISCORD_TOKEN",
                discord_token=SecretStr("token"),
                modules=ModulesConfig(
                    bot_watch=BotWatchModuleConfig(
                        enabled=True, offline=True, offline_after_seconds=600
                    ),
                    bot_added=True,
                    channel_watch=True,
                ),
                servers=(
                    ServerConfig(
                        id=SERVER_ID,
                        bots=(
                            WatchedBotConfig(
                                user_id=WICK_ID,
                                name="Wick",
                                preset_key="wick",
                                status_page="https://wickbot.com/status",
                            ),
                        ),
                        channels=ChannelWatchConfig(auto=True),
                    ),
                ),
                alerts=(slack_dest, tg_dest, wh_dest),
            )
            allowed_urls = {DISCORD_STATUS_URL, "https://wickbot.com/status"}

            with Store(tmp_path / "e2e.db") as store:
                delivery = DeliveryManager(
                    store=store,
                    destinations=cfg.alerts,
                    senders={
                        "s1": SlackSender(slack_dest, endpoint_override=f"{base_url}/slack"),
                        "t1": TelegramSender(tg_dest, api_base=base_url),
                        "w1": DiscordWebhookSender(wh_dest, endpoint_override=f"{base_url}/wh"),
                    },
                    allowed_status_urls=allowed_urls,
                    clock=lambda: clock.utc,
                )
                await delivery.start()
                try:

                    async def _fake_status(url: str) -> str | None:
                        return f"All good at {url}"

                    rt = WatcherRuntime(
                        config=cfg,
                        store=store,
                        backend=backend,
                        enqueue_alert=delivery.enqueue,
                        mono_clock=lambda: clock.mono,
                        utc_clock=lambda: clock.utc,
                        status_fetcher=_fake_status,
                        settle_delay_seconds=0.0,
                    )

                    await rt.run_poll()
                    assert slack_posts == []

                    # 1. BOT_OFFLINE (10m + 1 quiet poll) preserves status links.
                    guild.presences[WICK_ID] = PresenceState.OFFLINE
                    clock.advance(120)
                    await rt.run_poll()
                    clock.advance(600)
                    await rt.run_poll()
                    clock.advance(120)
                    await rt.run_poll()
                    await delivery.wait_until_drained(timeout=5.0)
                    assert len(slack_posts) == 1
                    assert "https://wickbot.com/status" in slack_posts[0]["text"]
                    assert DISCORD_STATUS_URL in slack_posts[0]["text"]
                    assert "https://wickbot.com/status" in tg_posts[0]["text"]
                    assert "https://wickbot.com/status" in wh_posts[0]["content"]
                    assert "<!here>" not in slack_posts[0]["text"]

                    # 2. UNUSUAL_SENDER with adversarial name -> preserves discord.com/channels link
                    #    and neutralizes mentions/HTML/fake URLs across all 3 destinations!
                    await rt.handle_live_message(
                        ChannelMessage(
                            message_id="130000000000000200",
                            channel_id=announce_ch_id,
                            server_id=SERVER_ID,
                            created_at=clock.utc,
                            kind=MessageKind.DEFAULT,
                            author_id=attacker_id,
                            author_is_bot=False,
                            author_name="@everyone <https://evil.test> **bold** <script>",
                        )
                    )
                    await delivery.wait_until_drained(timeout=5.0)
                    expected_jump = (
                        f"https://discord.com/channels/{SERVER_ID}/"
                        f"{announce_ch_id}/130000000000000200"
                    )
                    assert expected_jump in slack_posts[-1]["text"]
                    assert "https://evil.test" not in slack_posts[-1]["text"]
                    assert "@everyone" not in slack_posts[-1]["text"]
                    assert expected_jump in tg_posts[-1]["text"]
                    assert "<script>" not in tg_posts[-1]["text"]
                    assert expected_jump in wh_posts[-1]["content"]
                    assert "@everyone" not in wh_posts[-1]["content"]

                    # 3. BOT_REMOVED HIGH (mentions enabled) -> restored (resolved, no mention).
                    del guild.members[WICK_ID]
                    del guild.presences[WICK_ID]
                    clock.advance(120)
                    await rt.run_poll()
                    await delivery.wait_until_drained(timeout=5.0)
                    assert "<!here>" in slack_posts[-1]["text"]
                    assert wh_posts[-1]["allowed_mentions"] == {
                        "parse": [],
                        "roles": ["222222222222222222"],
                        "users": [],
                    }

                    guild.members[WICK_ID] = MemberDetails(
                        user_id=WICK_ID,
                        username="Wick",
                        display_name="Wick",
                        is_bot=True,
                        role_ids=(SERVER_ID,),
                        role_names=(),
                        joined_at=clock.utc,
                    )
                    guild.presences[WICK_ID] = PresenceState.ONLINE
                    clock.advance(120)
                    await rt.run_poll()
                    clock.advance(120)
                    await rt.run_poll()
                    await delivery.wait_until_drained(timeout=5.0)
                    assert "[RESOLVED]" in slack_posts[-1]["text"]
                    assert "<!here>" not in slack_posts[-1]["text"]
                    assert wh_posts[-1]["allowed_mentions"] == {
                        "parse": [],
                        "roles": [],
                        "users": [],
                    }
                finally:
                    await delivery.stop()
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_hot_reload_runtime_and_delivery_updates_config_and_prunes_removed_incidents(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        beemo_id = "515067662028636170"
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        guild = _make_guild()
        guild.members[beemo_id] = MemberDetails(
            user_id=beemo_id,
            username="Beemo",
            display_name="Beemo",
            is_bot=True,
            role_ids=(SERVER_ID,),
            role_names=(),
            joined_at=clock.utc,
        )
        guild.presences[WICK_ID] = PresenceState.OFFLINE
        guild.presences[beemo_id] = PresenceState.OFFLINE
        backend.guilds[SERVER_ID] = guild

        dm_calls: list[tuple[str, str]] = []
        dm_evt = asyncio.Event()

        async def _dm_transport(uid: str, content: str, _allowed: dict[str, list[str]]) -> None:
            dm_calls.append((uid, content))
            dm_evt.set()

        cfg_initial = AppConfig(
            discord_token_env="DISCORD_TOKEN",
            discord_token=SecretStr("fake_tok"),
            modules=ModulesConfig(
                bot_watch=BotWatchModuleConfig(
                    enabled=True, offline=True, offline_after_seconds=600
                ),
                bot_added=True,
                channel_watch=False,
            ),
            servers=(
                ServerConfig(
                    id=SERVER_ID,
                    bots=(
                        WatchedBotConfig(user_id=WICK_ID, name="Wick", preset_key="wick"),
                        WatchedBotConfig(user_id=beemo_id, name="Beemo", preset_key="beemo"),
                    ),
                    channels=ChannelWatchConfig(auto=True),
                ),
            ),
            alerts=(),
        )

        with Store(tmp_path / "hotreload.db") as store:
            delivery = DeliveryManager(
                store=store,
                destinations=(),
                dm_transport=_dm_transport,
                clock=lambda: clock.utc,
            )
            await delivery.start()
            try:
                rt = WatcherRuntime(
                    config=cfg_initial,
                    store=store,
                    backend=backend,
                    enqueue_alert=delivery.enqueue,
                    mono_clock=lambda: clock.mono,
                    utc_clock=lambda: clock.utc,
                )
                # Poll once -> both Wick and Beemo are PENDING offline.
                await rt.run_poll()
                active_targets = {r.key.target_id for r in rt.tracker.active_records()}
                assert active_targets == {WICK_ID, beemo_id}

                # Hot-reload: remove Beemo, lower offline_after to 240s, add Discord DM dest!
                owner_id = "222222222222222222"
                cfg_updated = AppConfig(
                    discord_token_env="DISCORD_TOKEN",
                    discord_token=SecretStr("fake_tok"),
                    modules=ModulesConfig(
                        bot_watch=BotWatchModuleConfig(
                            enabled=True, offline=True, offline_after_seconds=240
                        ),
                        bot_added=True,
                        channel_watch=False,
                    ),
                    servers=(
                        ServerConfig(
                            id=SERVER_ID,
                            bots=(
                                WatchedBotConfig(user_id=WICK_ID, name="Wick", preset_key="wick"),
                            ),
                            channels=ChannelWatchConfig(auto=True),
                        ),
                    ),
                    alerts=(
                        DiscordDmAlertConfig(
                            name="discord_dm",
                            users=(owner_id,),
                            min_severity=Severity.LOW,
                        ),
                    ),
                )
                await delivery.update_destinations(
                    cfg_updated.alerts,
                    allowed_status_urls={DISCORD_STATUS_URL},
                )
                rt.update_config(cfg_updated)

                # Beemo's pending incident was pruned while Wick's pending incident survived!
                remaining_targets = {r.key.target_id for r in rt.tracker.active_records()}
                assert remaining_targets == {WICK_ID}

                # Advance 240s (new threshold) + 1 quiet poll -> Wick offline DM delivered!
                clock.advance(240)
                await rt.run_poll()
                clock.advance(120)
                await rt.run_poll()
                await asyncio.wait_for(dm_evt.wait(), timeout=5.0)
                assert len(dm_calls) == 1
                assert dm_calls[0][0] == owner_id
                assert "Wick" in dm_calls[0][1]
                assert "Beemo" not in dm_calls[0][1]
            finally:
                await delivery.stop()

    asyncio.run(_run())


def test_setup_slash_commands_enforce_server_owner_and_hot_reload_without_leaking_secrets(
    tmp_path: Path,
) -> None:
    from community_watcher.setup_state import SetupController

    class _FakeResponse:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []
            self.deferred = False

        def is_done(self) -> bool:
            return self.deferred or bool(self.messages)

        async def send_message(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

        async def defer(self, **kwargs: Any) -> None:
            self.deferred = True
            self.defer_kwargs = kwargs

    class _FakeFollowup:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []

        async def send(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

    class _FakeInteraction:
        def __init__(self, *, user_id: int, guild: Any) -> None:
            self.user = SimpleNamespace(id=user_id)
            self.guild = guild
            self.response = _FakeResponse()
            self.followup = _FakeFollowup()

    async def _run() -> None:
        owner_id = 222222222222222222
        other_admin_id = 333333333333333333
        custom_bot_id = 444444444444444444
        env = {
            "DISCORD_TOKEN": "SUPER_SECRET_DISCORD_SETUP_TOK",
            "SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/T1/B1/SUPER_SECRET_SLACK_URL",
            "TELEGRAM_BOT_TOKEN": "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890",
            "DISCORD_ALERT_WEBHOOK": "https://discord.com/api/webhooks/111111111111111111/SUPER_SECRET_WH",
        }
        with Store(tmp_path / "slash.db") as store:
            ctrl = SetupController(store=store, env=env)
            reloaded: list[AppConfig] = []
            audit_alerts: list[Alert] = []
            test_alert_calls = {"count": 0}

            async def _on_updated(new_cfg: AppConfig) -> None:
                reloaded.append(new_cfg)

            def _enqueue_tests() -> tuple[int, int]:
                test_alert_calls["count"] += 1
                return 5, len(ctrl.current_config().alerts)

            client = DiscordPyClient(
                config=ctrl.current_config(),
                setup_controller=ctrl,
                on_config_updated=_on_updated,
                enqueue_test_alerts=_enqueue_tests,
                enqueue_audit_alert=audit_alerts.append,
            )
            cast(Any, client)._connection.user = SimpleNamespace(id=int(WATCHER_ID))
            client.operator_ids = frozenset({str(owner_id)})

            # 1. Verify /setup group & all 8 subcommands registered with guild_only + admin perm.
            top_cmds = client.tree.get_commands()
            assert len(top_cmds) == 1
            setup_grp = top_cmds[0]
            assert setup_grp.name == "setup"
            assert setup_grp.guild_only is True
            assert setup_grp.default_permissions is not None
            assert setup_grp.default_permissions.administrator is True
            sub_names = {c.name for c in cast(Any, setup_grp).commands}
            assert sub_names == {
                "status",
                "modules",
                "bot-add",
                "bot-remove",
                "bot-detect",
                "people",
                "channels",
                "alerts",
                "test-alerts",
            }

            class _FakeGuildObj:
                def __init__(self) -> None:
                    self.id = int(SERVER_ID)
                    self.name = "Owner Server"
                    self.owner_id = owner_id
                    self.unavailable = False
                    self.roles = [
                        SimpleNamespace(
                            id=777,
                            tags=SimpleNamespace(bot_id=custom_bot_id),
                        )
                    ]

                async def fetch_member(self, uid: int) -> Any:
                    if uid == int(WICK_ID):
                        return SimpleNamespace(id=uid, bot=True, name="Wick", display_name="Wick")
                    if uid == custom_bot_id:
                        return SimpleNamespace(
                            id=uid, bot=True, name="HouseBot", display_name="HouseBot"
                        )
                    raise discord.NotFound(
                        SimpleNamespace(status=404, reason="Not Found"),  # type: ignore[arg-type]
                        "not found",
                    )

            fake_guild = _FakeGuildObj()
            grp = cast(Any, client.tree.get_command("setup"))

            # 2. Non-owner admin is strictly rejected (and gets empty autocomplete choices).
            bad_inter = _FakeInteraction(user_id=other_admin_id, guild=fake_guild)
            await grp.modules.callback(grp, bad_inter, bot_watch=False)
            assert len(bad_inter.response.messages) == 1
            assert "Only the server owner" in bad_inter.response.messages[0]["content"]
            assert bad_inter.response.messages[0]["ephemeral"] is True
            assert reloaded == []
            assert await grp._preset_autocomplete(bad_inter, "wick") == []

            # 2b. The owner of a server the host never vouched for is refused everywhere,
            # even though they own the server the command runs in.
            stranger_id = 555555555555555555
            stranger_guild = SimpleNamespace(
                id=666666666666666666, name="Stranger Server", owner_id=stranger_id
            )
            stranger_calls: list[tuple[Any, dict[str, Any]]] = [
                (grp.modules, {"bot_watch": False}),
                (grp.alerts, {"dm_add": SimpleNamespace(id=stranger_id), "min_severity": "high"}),
                (grp.channels, {"auto": True}),
                (grp.test_alerts, {}),
                (grp.status, {}),
            ]
            for command, kwargs in stranger_calls:
                stranger_inter = _FakeInteraction(user_id=stranger_id, guild=stranger_guild)
                await command.callback(grp, stranger_inter, **kwargs)
                assert len(stranger_inter.response.messages) == 1
                assert "trust this server" in stranger_inter.response.messages[0]["content"]
                assert stranger_inter.response.messages[0]["ephemeral"] is True
            assert reloaded == []
            assert audit_alerts == []
            assert test_alert_calls["count"] == 0
            assert store.list_guild_setups() == {}

            # 3. Owner runs /setup bot-detect -> defers, detects Wick, hot-reloads, emits LOW audit!
            detect_inter = _FakeInteraction(user_id=owner_id, guild=fake_guild)
            await grp.bot_detect.callback(grp, detect_inter, include_other_bots=False)
            assert detect_inter.response.deferred is True
            assert len(detect_inter.followup.messages) == 1
            assert "Wick" in detect_inter.followup.messages[0]["content"]
            assert len(reloaded) == 1
            assert [b.preset_key for b in reloaded[-1].servers[0].bots] == ["wick"]
            assert len(audit_alerts) == 1
            assert audit_alerts[0].severity is Severity.LOW
            assert audit_alerts[0].mention is False

            # 4. Owner runs /setup bot-add with human user -> rejected safely!
            human_inter = _FakeInteraction(user_id=owner_id, guild=fake_guild)
            await grp.bot_add.callback(
                grp,
                human_inter,
                bot=SimpleNamespace(
                    id=other_admin_id, bot=False, name="Human", display_name="Human"
                ),
            )
            assert "not a Discord bot" in human_inter.response.messages[0]["content"]

            # 5. Owner runs /setup alerts + /setup channels + /setup modules + /setup test-alerts.
            alert_inter = _FakeInteraction(user_id=owner_id, guild=fake_guild)
            await grp.alerts.callback(
                grp,
                alert_inter,
                dm_add=SimpleNamespace(id=owner_id),
                telegram_chat_id="-1009876543210",
                min_severity="medium",
                destination="slack",
            )
            assert alert_inter.response.deferred is True
            assert alert_inter.followup.messages[0]["ephemeral"] is True
            assert alert_inter.followup.messages[0]["allowed_mentions"].to_dict() == {"parse": []}

            test_inter = _FakeInteraction(user_id=owner_id, guild=fake_guild)
            await grp.test_alerts.callback(grp, test_inter)
            assert test_alert_calls["count"] == 1
            assert "[TEST]" in test_inter.response.messages[0]["content"]

            # 5b. A second /setup test-alerts inside the cooldown sends nothing.
            again_inter = _FakeInteraction(user_id=owner_id, guild=fake_guild)
            await grp.test_alerts.callback(grp, again_inter)
            assert test_alert_calls["count"] == 1
            assert "Try again in" in again_inter.response.messages[0]["content"]

            # 6. Owner runs /setup status -> interactive view (owner-gated) & ZERO secrets!
            status_inter = _FakeInteraction(user_id=owner_id, guild=fake_guild)
            await grp.status.callback(grp, status_inter)
            status_text = status_inter.response.messages[0]["content"]
            status_view = status_inter.response.messages[0]["view"]
            assert "Owner Server" in status_text
            assert "Wick" in status_text
            for secret in (
                "SUPER_SECRET_DISCORD_SETUP_TOK",
                "SUPER_SECRET_SLACK_URL",
                "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890",
                "SUPER_SECRET_WH",
            ):
                assert secret not in status_text
            # Button view interaction_check also rejects non-owner!
            non_owner_btn_inter = _FakeInteraction(user_id=other_admin_id, guild=fake_guild)
            assert await status_view.interaction_check(non_owner_btn_inter) is False
            assert await status_view.interaction_check(status_inter) is True

            # 7. YAML-mode client allows /setup status read-only and blocks edits.
            yaml_client = DiscordPyClient(config=_make_config(), setup_controller=None)
            yaml_grp = cast(Any, yaml_client.tree.get_command("setup"))
            yaml_status_inter = _FakeInteraction(user_id=owner_id, guild=fake_guild)
            await yaml_grp.status.callback(yaml_grp, yaml_status_inter)
            assert "YAML config (read-only)" in yaml_status_inter.response.messages[0]["content"]
            yaml_edit_inter = _FakeInteraction(user_id=owner_id, guild=fake_guild)
            await yaml_grp.modules.callback(yaml_grp, yaml_edit_inter, bot_watch=False)
            assert "YAML config mode" in yaml_edit_inter.response.messages[0]["content"]
            # A server missing from the YAML `servers:` list gets no status and no test alerts.
            yaml_stranger_inter = _FakeInteraction(user_id=stranger_id, guild=stranger_guild)
            await yaml_grp.status.callback(yaml_grp, yaml_stranger_inter)
            assert "trust this server" in yaml_stranger_inter.response.messages[0]["content"]

            await client.close()
            await yaml_client.close()

    asyncio.run(_run())


class _OwnerLookupGuild:
    """A joined server owned by OPERATOR_ID with no bots to detect."""

    def __init__(self) -> None:
        self.id = int(SERVER_ID)
        self.name = "Operator Server"
        self.owner_id = int(OPERATOR_ID)
        self.unavailable = False
        self.roles: list[Any] = []

    async def fetch_member(self, uid: int) -> Any:
        raise discord.NotFound(
            SimpleNamespace(status=404, reason="Not Found"),  # type: ignore[arg-type]
            "not found",
        )


class _OwnerLookupResponse:
    def __init__(self) -> None:
        self.messages: list[str] = []

    def is_done(self) -> bool:
        return bool(self.messages)

    async def send_message(self, content: str = "", **_kwargs: Any) -> None:
        self.messages.append(content)


OPERATOR_ID = "222222222222222222"


def _owner_lookup_client(
    store: Store,
    clock: _FakeClock,
    app_info: Any,
    *,
    env: dict[str, str] | None = None,
) -> tuple[DiscordPyClient, list[AppConfig]]:
    from community_watcher.setup_state import SetupController

    ctrl = SetupController(store=store, env=env or {"DISCORD_TOKEN": "FAKE_LOOKUP_TOKEN"})
    reloaded: list[AppConfig] = []

    async def _on_updated(new_cfg: AppConfig) -> None:
        reloaded.append(new_cfg)

    client = DiscordPyClient(
        config=ctrl.current_config(),
        setup_controller=ctrl,
        on_config_updated=_on_updated,
    )
    raw = cast(Any, client)
    raw._connection.user = SimpleNamespace(id=int(WATCHER_ID))
    raw._connection._guilds = {int(SERVER_ID): _OwnerLookupGuild()}
    raw._mono_clock = lambda: clock.mono
    raw.application_info = app_info
    return client, reloaded


async def _setup_status_reply(client: DiscordPyClient) -> str:
    grp = cast(Any, client.tree.get_command("setup"))
    inter = SimpleNamespace(
        user=SimpleNamespace(id=int(OPERATOR_ID)),
        guild=_OwnerLookupGuild(),
        response=_OwnerLookupResponse(),
    )
    await grp.status.callback(grp, inter)
    return inter.response.messages[0]


def test_failed_owner_lookup_is_retried_and_enrolls_skipped_servers(tmp_path: Path) -> None:
    """A transient application_info failure must not leave the owner's servers unwatched."""

    async def _run() -> None:
        clock = _FakeClock()
        calls = {"n": 0}
        fail = {"on": True}
        release = asyncio.Event()

        async def _app_info() -> Any:
            calls["n"] += 1
            if fail["on"]:
                raise OSError("network down")
            await release.wait()
            return SimpleNamespace(team=None, owner=SimpleNamespace(id=int(OPERATOR_ID)))

        with Store(tmp_path / "lookup.db") as store:
            client, reloaded = _owner_lookup_client(store, clock, _app_info)
            ctrl = client.setup_controller
            assert ctrl is not None

            await client.on_ready()
            assert calls["n"] == 1
            assert client.operator_ids == frozenset()
            assert not ctrl.has_guild_setup(SERVER_ID)
            assert not client.is_trusted_guild(SERVER_ID, OPERATOR_ID)

            # Backoff: an early poll tick does not ask Discord again.
            await client.retry_operator_lookup()
            assert calls["n"] == 1

            # Retry in flight: /setup gets the "try again" answer, a second retry is a no-op.
            fail["on"] = False
            clock.advance(60)
            retry = asyncio.create_task(client.retry_operator_lookup())
            await asyncio.sleep(0)
            assert calls["n"] == 2
            assert "couldn't verify" in await _setup_status_reply(client)
            await client.retry_operator_lookup()
            assert calls["n"] == 2

            release.set()
            await retry
            assert client.operator_ids == frozenset({OPERATOR_ID})
            assert ctrl.has_guild_setup(SERVER_ID)
            assert len(reloaded) == 1

            # Recovered: no more lookups and no second enrolment.
            clock.advance(3600)
            await client.retry_operator_lookup()
            await client.on_ready()
            assert calls["n"] == 2
            assert len(reloaded) == 1

            await client.close()

    asyncio.run(_run())


def test_owner_lookup_that_keeps_failing_stays_closed_and_backs_off(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        calls: list[float] = []

        async def _app_info() -> Any:
            calls.append(clock.mono)
            raise OSError("network down")

        with Store(tmp_path / "lookup.db") as store:
            client, reloaded = _owner_lookup_client(store, clock, _app_info)
            ctrl = client.setup_controller
            assert ctrl is not None
            start = clock.mono

            await client.on_ready()
            # Poll ticks every 30 s for 4 hours (more often than the real 2-minute poll).
            for _ in range(4 * 120):
                clock.advance(30)
                await client.retry_operator_lookup()

            last_hour = [t for t in calls if t > clock.mono - 3600]
            assert len(last_hour) <= 4
            assert len(calls) <= 21  # ramp 60/120/240/480 s, then every 900 s
            assert min(b - a for a, b in itertools.pairwise(calls)) >= 60
            assert calls[-1] - start > 3 * 3600  # still retrying, not given up
            assert client.operator_ids == frozenset()
            assert not client.is_trusted_guild(SERVER_ID, OPERATOR_ID)
            assert not ctrl.has_guild_setup(SERVER_ID)
            assert reloaded == []
            failures = [
                r
                for r in caplog.records
                if "operator_lookup_failed" in r.getMessage() and r.levelname == "WARNING"
            ]
            assert len(failures) == 1

            await client.close()

    caplog.set_level("DEBUG", logger="community_watcher")
    asyncio.run(_run())


def test_setup_while_owner_unknown_says_try_again(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()

        async def _app_info() -> Any:
            raise OSError("network down")

        with Store(tmp_path / "lookup.db") as store:
            client, _ = _owner_lookup_client(store, clock, _app_info)
            await client.on_ready()
            reply = await _setup_status_reply(client)
            assert "couldn't verify" in reply
            assert "try" in reply and "again" in reply
            assert "WATCH_SERVERS" not in reply
            await client.close()

        # With WATCH_SERVERS set the owner lookup is irrelevant: an unlisted server is untrusted.
        with Store(tmp_path / "listed.db") as store:
            client, _ = _owner_lookup_client(
                store,
                clock,
                _app_info,
                env={"DISCORD_TOKEN": "FAKE_LOOKUP_TOKEN", "WATCH_SERVERS": "333333333333333333"},
            )
            await client.on_ready()
            assert "trust this server" in await _setup_status_reply(client)
            await client.close()

    asyncio.run(_run())


def test_discord_py_audit_catchup_reads_oldest_entries_after_cursor() -> None:
    """With more than `limit` entries after the cursor, catch-up must read the oldest ones.

    Reading the newest ones moves the cursor past entries that were never handled.
    """

    async def _run() -> None:
        client = DiscordPyClient(config=_make_config())
        calls: list[dict[str, Any]] = []

        async def _audit_logs(**kwargs: Any) -> Any:
            calls.append(kwargs)
            for _ in ():
                yield None

        fake_guild = SimpleNamespace(unavailable=False, audit_logs=_audit_logs)

        def _get_guild(_gid: int) -> Any:
            return fake_guild

        cast(Any, client)._connection = SimpleNamespace(_get_guild=_get_guild)
        await client.fetch_audit_logs(SERVER_ID, after_id="600000000000000000", limit=500)
        await client.fetch_audit_logs(
            SERVER_ID, after_time=dt.datetime(2026, 12, 7, tzinfo=UTC), limit=500
        )
        await client.fetch_audit_logs(SERVER_ID, actions=("kick",), limit=50)
        assert [c["oldest_first"] for c in calls] == [True, True, False]

    asyncio.run(_run())


def test_catchup_entry_newer_than_inflight_live_entry_saves_cursor(tmp_path: Path) -> None:
    """A catch-up entry handled while an older live entry settles is saved once that ends."""

    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        guild = _make_guild()
        live = AuditEntry(
            entry_id="600000000000000010",
            action="bot_add",
            target_id="888000000000000001",
            created_at=clock.utc,
        )
        later = AuditEntry(
            entry_id="600000000000000020",
            action="bot_add",
            target_id="888000000000000002",
            created_at=clock.utc,
        )
        guild.audit_log = [live, later]
        backend.guilds[SERVER_ID] = guild

        def _runtime(store: Store, emitted: list[Alert], settle: float) -> WatcherRuntime:
            return WatcherRuntime(
                config=_make_config(channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=settle,
            )

        with Store(tmp_path / "w.db") as store:
            store.set_audit_cursor(SERVER_ID, "600000000000000001", clock.utc)
            emitted: list[Alert] = []
            rt = _runtime(store, emitted, 0.2)
            live_task = asyncio.create_task(rt.handle_audit_log_entry(SERVER_ID, live))
            await asyncio.sleep(0)
            await rt.run_audit_catchup(SERVER_ID)
            await live_task
            assert len(emitted) == 2
            assert store.get_audit_cursor(SERVER_ID) == later.entry_id

            # After a restart, catch-up must not post the same bot again.
            emitted_after_restart: list[Alert] = []
            await _runtime(store, emitted_after_restart, 0.0).run_audit_catchup(SERVER_ID)
            assert emitted_after_restart == []

    asyncio.run(_run())


def test_catchup_reads_every_entry_when_backlog_exceeds_one_page(tmp_path: Path) -> None:
    """More entries than one read returns must all be handled before live entries move on.

    Otherwise the next live entry saves its cursor past the unread rest of the backlog.
    """

    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        guild = _make_guild()
        base = 600000000000001000
        backlog = [
            AuditEntry(entry_id=str(base + i), action="other", target_id="", created_at=clock.utc)
            for i in range(AUDIT_CATCHUP_LIMIT + 100)
        ]
        late_bot = AuditEntry(
            entry_id=str(base + AUDIT_CATCHUP_LIMIT + 50),
            action="bot_add",
            target_id="888000000000000003",
            created_at=clock.utc,
        )
        backlog[AUDIT_CATCHUP_LIMIT + 50] = late_bot
        guild.audit_log = backlog
        backend.guilds[SERVER_ID] = guild

        with Store(tmp_path / "w.db") as store:
            store.set_audit_cursor(SERVER_ID, str(base - 1), clock.utc)
            emitted: list[Alert] = []
            rt = WatcherRuntime(
                config=_make_config(channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            await rt.run_audit_catchup(SERVER_ID)
            assert len(emitted) == 1
            assert any(late_bot.target_id in line for line in emitted[0].lines)
            assert store.get_audit_cursor(SERVER_ID) == backlog[-1].entry_id

    asyncio.run(_run())


def test_discord_py_audit_read_after_cursor_is_full_despite_dropped_entries() -> None:
    """discord.py drops raw entries with no action type but counts them against `limit`.

    A page that comes back short only because of them must not look like the end of the log.
    """

    async def _run() -> None:
        client = DiscordPyClient(config=_make_config())
        created = dt.datetime(2026, 12, 7, tzinfo=UTC)
        base = 600000000000001000
        raw_entries = [
            SimpleNamespace(
                id=base + i,
                # The first 10 have no action type, as Discord sometimes sends.
                action=None if i < 10 else discord.AuditLogAction.channel_create,
                target=None,
                user=None,
                user_id=None,
                created_at=created,
            )
            for i in range(AUDIT_CATCHUP_LIMIT + 100)
        ]

        async def _audit_logs(*, limit: int | None, after: Any, **_kwargs: Any) -> Any:
            # Like discord.py 2.7.1 Guild.audit_logs with `after`: oldest first, `limit`
            # counts raw entries, and an entry with no action type is skipped.
            remaining = limit
            for raw in raw_entries:
                if raw.id <= after.id:
                    continue
                if remaining is not None:
                    if remaining < 1:
                        return
                    remaining -= 1
                if raw.action is None:
                    continue
                yield raw

        fake_guild = SimpleNamespace(unavailable=False, audit_logs=_audit_logs)

        def _get_guild(_gid: int) -> Any:
            return fake_guild

        cast(Any, client)._connection = SimpleNamespace(_get_guild=_get_guild)

        first = await client.fetch_audit_logs(
            SERVER_ID, after_id=str(base - 1), limit=AUDIT_CATCHUP_LIMIT
        )
        assert len(first) == AUDIT_CATCHUP_LIMIT
        assert first[0].entry_id == str(base + 10)
        rest = await client.fetch_audit_logs(
            SERVER_ID, after_id=first[-1].entry_id, limit=AUDIT_CATCHUP_LIMIT
        )
        assert [e.entry_id for e in rest] == [str(r.id) for r in raw_entries[510:]]

    asyncio.run(_run())


def test_catchup_bounds_pages_per_run_and_carries_on_next_poll(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A huge backlog is read a bounded number of pages per run; the rest on the next poll.

    Until then live entries must not save the cursor past the unread rest.
    """
    monkeypatch.setattr(gateway, "AUDIT_CATCHUP_MAX_PAGES", 2)

    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        guild = _make_guild()
        base = 600000000000001000
        backlog = [
            AuditEntry(entry_id=str(base + i), action="other", target_id="", created_at=clock.utc)
            for i in range(2 * AUDIT_CATCHUP_LIMIT + 100)
        ]
        late_bot = AuditEntry(
            entry_id=str(base + 2 * AUDIT_CATCHUP_LIMIT + 50),
            action="bot_add",
            target_id="888000000000000003",
            created_at=clock.utc,
        )
        backlog[2 * AUDIT_CATCHUP_LIMIT + 50] = late_bot
        guild.audit_log = backlog
        backend.guilds[SERVER_ID] = guild

        with Store(tmp_path / "w.db") as store:
            store.set_audit_cursor(SERVER_ID, str(base - 1), clock.utc)
            emitted: list[Alert] = []
            rt = WatcherRuntime(
                config=_make_config(channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            rt.mark_catchup_pending()
            await rt.run_audit_catchup(SERVER_ID)
            assert emitted == []
            page_end = backlog[2 * AUDIT_CATCHUP_LIMIT - 1].entry_id
            assert store.get_audit_cursor(SERVER_ID) == page_end

            live = AuditEntry(
                entry_id=str(base + 5000), action="other", target_id="", created_at=clock.utc
            )
            await rt.handle_audit_log_entry(SERVER_ID, live)
            assert store.get_audit_cursor(SERVER_ID) == page_end

            await rt.run_poll()
            assert len(emitted) == 1
            assert any(late_bot.target_id in line for line in emitted[0].lines)
            assert store.get_audit_cursor(SERVER_ID) == live.entry_id

    asyncio.run(_run())


def test_catchup_error_in_one_server_spares_others_and_heartbeat(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A catch-up failure in one server must not stop the other servers or the heartbeat.

    The failing server keeps its cursor and retries each poll, warning once per outage.
    """
    caplog.set_level("DEBUG", logger="community_watcher")
    other_id = "222000000000000002"

    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        failing = _make_guild()
        healthy = _make_guild()
        healthy.guild_id = other_id
        bad_entry = AuditEntry(
            entry_id="600000000000000010",
            action="bot_add",
            target_id="888000000000000001",
            created_at=clock.utc,
        )
        good_entry = AuditEntry(
            entry_id="600000000000000020",
            action="bot_add",
            target_id="888000000000000002",
            created_at=clock.utc,
        )
        failing.audit_log = [bad_entry]
        healthy.audit_log = [good_entry]
        backend.guilds[SERVER_ID] = failing
        backend.guilds[other_id] = healthy
        base_cfg = _make_config(channel_watch=False)
        cfg = replace(
            base_cfg, servers=(*base_cfg.servers, replace(base_cfg.servers[0], id=other_id))
        )
        heartbeats: list[None] = []

        async def _heartbeat() -> None:
            heartbeats.append(None)

        with Store(tmp_path / "w.db") as store:
            start = "600000000000000001"
            store.set_audit_cursor(SERVER_ID, start, clock.utc)
            store.set_audit_cursor(other_id, start, clock.utc)
            emitted: list[Alert] = []
            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
                on_poll_complete=_heartbeat,
            )
            handle = rt.handle_audit_log_entry
            broken = True

            async def _handle(server_id: str, entry: AuditEntry, *, catchup: bool = False) -> None:
                if broken and server_id == SERVER_ID:
                    raise RuntimeError("simulated failure")
                await handle(server_id, entry, catchup=catchup)

            cast(Any, rt).handle_audit_log_entry = _handle
            rt.mark_catchup_pending()

            await rt.run_poll()
            await rt.run_poll()
            assert len(heartbeats) == 2
            assert len(emitted) == 1
            assert any(good_entry.target_id in line for line in emitted[0].lines)
            assert store.get_audit_cursor(SERVER_ID) == start
            assert store.get_audit_cursor(other_id) == good_entry.entry_id
            failed = [r for r in caplog.records if r.getMessage().startswith("audit_catchup_")]
            msg = f"audit_catchup_failed server={SERVER_ID} error=RuntimeError attempt="
            assert [(r.levelname, r.getMessage()) for r in failed] == [
                ("WARNING", msg + "1"),
                ("DEBUG", msg + "2"),
            ]

            broken = False
            await rt.run_poll()
            assert len(heartbeats) == 3
            assert len(emitted) == 2
            assert any(bad_entry.target_id in line for line in emitted[1].lines)
            assert store.get_audit_cursor(SERVER_ID) == bad_entry.entry_id
            assert any(
                r.levelname == "INFO"
                and r.getMessage() == f"audit_catchup_recovered server={SERVER_ID} failures=2"
                for r in caplog.records
            )

    asyncio.run(_run())


def test_failed_live_audit_entry_is_retried_by_catchup(tmp_path: Path) -> None:
    """A later live entry must not save the cursor past an earlier one that failed.

    The next poll's catch-up reads the failed entry again and alerts.
    """

    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        guild = _make_guild()
        failed = AuditEntry(
            entry_id="600000000000000010",
            action="bot_add",
            target_id="888000000000000001",
            created_at=clock.utc,
        )
        later = AuditEntry(
            entry_id="600000000000000020", action="other", target_id="", created_at=clock.utc
        )
        guild.audit_log = [failed, later]
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        broken = True

        def _enqueue(alert: Alert) -> None:
            if broken:
                raise RuntimeError("simulated failure")
            emitted.append(alert)

        with Store(tmp_path / "w.db") as store:
            start = "600000000000000001"
            store.set_audit_cursor(SERVER_ID, start, clock.utc)
            rt = WatcherRuntime(
                config=_make_config(channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            with pytest.raises(RuntimeError):
                await rt.handle_audit_log_entry(SERVER_ID, failed)
            await rt.handle_audit_log_entry(SERVER_ID, later)
            assert store.get_audit_cursor(SERVER_ID) == start

            broken = False
            await rt.run_poll()
            assert len(emitted) == 1
            assert any(failed.target_id in line for line in emitted[0].lines)
            assert store.get_audit_cursor(SERVER_ID) == later.entry_id

    asyncio.run(_run())


def test_owner_lookup_trusts_only_accepted_team_members(tmp_path: Path) -> None:
    """A user invited to the application's team who hasn't accepted is not a member yet."""

    async def _run() -> None:
        invitee_id = 444444444444444444
        team_owner_id = 333333333333333333

        async def _app_info() -> Any:
            accepted = discord.TeamMembershipState.accepted
            invited = discord.TeamMembershipState.invited
            members = [
                SimpleNamespace(id=int(OPERATOR_ID), membership_state=accepted),
                SimpleNamespace(id=invitee_id, membership_state=invited),
            ]
            return SimpleNamespace(team=SimpleNamespace(members=members, owner_id=team_owner_id))

        with Store(tmp_path / "lookup.db") as store:
            client, _ = _owner_lookup_client(store, _FakeClock(), _app_info)
            await client.on_ready()
            assert client.operator_ids == frozenset({OPERATOR_ID, str(team_owner_id)})
            assert not client.is_trusted_guild("666666666666666666", str(invitee_id))
            await client.close()

    asyncio.run(_run())


def test_catchup_moves_past_an_entry_that_always_fails_after_alerting(tmp_path: Path) -> None:
    """One entry that fails every time must not hold back the newer entries forever.

    After AUDIT_ENTRY_MAX_ATTEMPTS it is reported once (ID and action only) and skipped.
    """

    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        guild = _make_guild()
        poison = AuditEntry(
            entry_id="600000000000000010",
            action="bot_add",
            target_id="888000000000000001",
            created_at=clock.utc,
        )
        newer = AuditEntry(
            entry_id="600000000000000020",
            action="bot_add",
            target_id="888000000000000002",
            created_at=clock.utc,
        )
        guild.audit_log = [poison, newer]
        backend.guilds[SERVER_ID] = guild

        with Store(tmp_path / "w.db") as store:
            start = "600000000000000001"
            store.set_audit_cursor(SERVER_ID, start, clock.utc)
            emitted: list[Alert] = []
            rt = WatcherRuntime(
                config=_make_config(channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            grade = cast(Any, rt)._grade_and_alert_bot_added

            async def _grade(server_id: str, entry: AuditEntry, **kwargs: Any) -> None:
                if entry.entry_id == poison.entry_id:
                    raise RuntimeError("simulated failure")
                await grade(server_id, entry, **kwargs)

            cast(Any, rt)._grade_and_alert_bot_added = _grade
            rt.mark_catchup_pending()

            for _ in range(AUDIT_ENTRY_MAX_ATTEMPTS - 1):
                await rt.run_poll()
            assert emitted == []
            assert store.get_audit_cursor(SERVER_ID) == start

            await rt.run_poll()
            assert len(emitted) == 2
            gave_up, found = emitted
            assert gave_up.severity is Severity.HIGH
            assert "could not be processed" in gave_up.title
            text = "\n".join(gave_up.lines)
            assert poison.entry_id in text
            assert "bot_add" in text
            assert poison.target_id not in text
            assert any(newer.target_id in line for line in found.lines)
            assert store.get_audit_cursor(SERVER_ID) == newer.entry_id

            await rt.run_poll()
            assert len(emitted) == 2

    asyncio.run(_run())


def test_live_entry_failing_during_catchup_is_still_retried(tmp_path: Path) -> None:
    """A live entry that fails while catch-up is running must not be left behind.

    Catch-up skips it as in flight; entries it handles afterwards must not save the cursor
    past it, and the run must stay pending so the next poll reads it again.
    """

    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        guild = _make_guild()
        base = 600000000000000000
        failing = AuditEntry(
            entry_id=str(base + 10),
            action="bot_add",
            target_id="888000000000000001",
            created_at=clock.utc,
        )
        between = AuditEntry(
            entry_id=str(base + 11), action="other", target_id="", created_at=clock.utc
        )
        after = AuditEntry(
            entry_id=str(base + 12),
            action="bot_add",
            target_id="888000000000000002",
            created_at=clock.utc,
        )
        guild.audit_log = [failing, between, after]
        backend.guilds[SERVER_ID] = guild

        with Store(tmp_path / "w.db") as store:
            start = str(base + 1)
            store.set_audit_cursor(SERVER_ID, start, clock.utc)
            emitted: list[Alert] = []
            rt = WatcherRuntime(
                config=_make_config(channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            grade = cast(Any, rt)._grade_and_alert_bot_added
            fail_now = asyncio.Event()

            async def _grade(
                server_id: str, entry: AuditEntry, *, settle: bool, catchup: bool
            ) -> None:
                if entry.entry_id == failing.entry_id and not catchup:
                    await fail_now.wait()
                    raise RuntimeError("simulated failure")
                if entry.entry_id == after.entry_id:
                    # The live entry fails while catch-up is in the middle of a later one.
                    fail_now.set()
                    for _ in range(3):
                        await asyncio.sleep(0)
                await grade(server_id, entry, settle=settle, catchup=catchup)

            cast(Any, rt)._grade_and_alert_bot_added = _grade
            rt.mark_catchup_pending()
            live = asyncio.create_task(rt.handle_audit_log_entry(SERVER_ID, failing))
            await asyncio.sleep(0)

            await rt.run_audit_catchup(SERVER_ID)
            with pytest.raises(RuntimeError):
                await live
            assert len(emitted) == 1
            assert int(store.get_audit_cursor(SERVER_ID) or 0) < int(failing.entry_id)

            await rt.run_poll()
            assert len(emitted) == 2
            assert any(failing.target_id in line for line in emitted[1].lines)
            assert store.get_audit_cursor(SERVER_ID) == after.entry_id

            await rt.run_poll()
            assert len(emitted) == 2

    asyncio.run(_run())


def test_failing_catchup_is_listed_and_alerted_once_then_recovery_once(tmp_path: Path) -> None:
    """A server whose catch-up keeps failing shows in health with its ID and start time.

    One alert once it has failed for AUDIT_CATCHUP_FAILING_ALERT_AFTER, one on recovery.
    """

    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        backend.guilds[SERVER_ID] = _make_guild()

        with Store(tmp_path / "w.db") as store:
            store.set_audit_cursor(SERVER_ID, "600000000000000001", clock.utc)
            emitted: list[Alert] = []
            rt = WatcherRuntime(
                config=_make_config(channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            fetch = backend.fetch_audit_logs
            broken = True

            async def _fetch(server_id: str, **kwargs: Any) -> list[AuditEntry]:
                if broken:
                    raise RuntimeError("simulated failure")
                return await fetch(server_id, **kwargs)

            cast(Any, backend).fetch_audit_logs = _fetch
            rt.mark_catchup_pending()
            assert rt.catchup_failing() == ()

            since = clock.utc
            await rt.run_poll()
            assert rt.catchup_failing() == ((SERVER_ID, since),)
            threshold = AUDIT_CATCHUP_FAILING_ALERT_AFTER.total_seconds()
            clock.advance(threshold - 1)
            await rt.run_poll()
            assert emitted == []

            clock.advance(1)
            await rt.run_poll()
            clock.advance(600)
            await rt.run_poll()
            assert rt.catchup_failing() == ((SERVER_ID, since),)
            assert len(emitted) == 1
            failing = emitted[0]
            assert not failing.is_resolved
            assert failing.bypass_min_severity
            assert "catch-up failing" in failing.title
            assert any(SERVER_ID in line for line in failing.lines)
            assert "Test Server" not in failing.title + "".join(failing.lines)

            broken = False
            await rt.run_poll()
            await rt.run_poll()
            assert rt.catchup_failing() == ()
            assert len(emitted) == 2
            assert emitted[1].is_resolved
            assert any(SERVER_ID in line for line in emitted[1].lines)

    asyncio.run(_run())


def test_short_catchup_failure_is_listed_but_not_alerted(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        guild = _make_guild()
        backend.guilds[SERVER_ID] = guild

        with Store(tmp_path / "w.db") as store:
            store.set_audit_cursor(SERVER_ID, "600000000000000001", clock.utc)
            emitted: list[Alert] = []
            rt = WatcherRuntime(
                config=_make_config(channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            rt.mark_catchup_pending()
            guild.available = False
            await rt.run_audit_catchup(SERVER_ID)
            assert len(rt.catchup_failing()) == 1
            guild.available = True
            clock.advance(120)
            await rt.run_poll()
            assert rt.catchup_failing() == ()
            assert emitted == []

    asyncio.run(_run())


def test_first_cursor_comes_from_discord_ids_not_the_local_clock(tmp_path: Path) -> None:
    """With the host clock ahead, a first cursor built from it sits past real entries.

    A bot added before real time reaches that cursor would then never be read by catch-up.
    """

    async def _run() -> None:
        clock = _FakeClock()
        real_now = clock.utc
        clock.utc = real_now + dt.timedelta(hours=1)  # host clock runs an hour ahead
        backend = FakeDiscordBackend()
        guild = _make_guild()
        old = AuditEntry(
            entry_id=utc_to_snowflake(real_now - dt.timedelta(hours=2)),
            action="other",
            target_id="",
            created_at=real_now - dt.timedelta(hours=2),
        )
        guild.audit_log = [old]
        backend.guilds[SERVER_ID] = guild
        empty = _make_guild()
        empty.guild_id = "222000000000000002"
        backend.guilds[empty.guild_id] = empty
        base_cfg = _make_config(channel_watch=False)
        cfg = replace(
            base_cfg,
            servers=(*base_cfg.servers, replace(base_cfg.servers[0], id=empty.guild_id)),
        )

        with Store(tmp_path / "w.db") as store:
            emitted: list[Alert] = []
            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            rt.mark_catchup_pending()
            await rt.run_poll()
            assert emitted == []
            assert store.get_audit_cursor(SERVER_ID) == old.entry_id
            # An empty log has no entry ID to start from: the server's own ID is older than any.
            assert store.get_audit_cursor(empty.guild_id) == empty.guild_id

            # Added 5 real minutes later while the watcher is disconnected.
            added_id = int(utc_to_snowflake(real_now + dt.timedelta(minutes=5)))
            for n, g in enumerate((guild, empty)):
                g.audit_log.append(
                    AuditEntry(
                        entry_id=str(added_id + n),
                        action="bot_add",
                        target_id="888000000000000003",
                        created_at=real_now + dt.timedelta(minutes=5),
                    )
                )
            rt.mark_catchup_pending()
            await rt.run_poll()
            assert len(emitted) == 2
            assert all("888000000000000003" in "".join(a.lines) for a in emitted)

    asyncio.run(_run())


def test_first_start_lookback_does_not_slide_while_catchup_keeps_failing(tmp_path: Path) -> None:
    """A first catch-up that fails for a while must still read the same 10 minutes.

    The window was measured back from each retry, so a bot added 5 minutes before the first
    attempt fell out of it once catch-up had failed for 6 minutes, and was never reported.
    """

    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        guild = _make_guild()
        added = AuditEntry(
            entry_id=utc_to_snowflake(clock.utc - dt.timedelta(minutes=5)),
            action="bot_add",
            target_id="888000000000000004",
            created_at=clock.utc - dt.timedelta(minutes=5),
        )
        guild.audit_log = [added]
        backend.guilds[SERVER_ID] = guild

        with Store(tmp_path / "w.db") as store:
            emitted: list[Alert] = []
            rt = WatcherRuntime(
                config=_make_config(channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            fetch = backend.fetch_audit_logs
            broken = True

            async def _fetch(server_id: str, **kwargs: Any) -> list[AuditEntry]:
                if broken:
                    raise RuntimeError("simulated failure")
                return await fetch(server_id, **kwargs)

            cast(Any, backend).fetch_audit_logs = _fetch
            rt.mark_catchup_pending()
            for _ in range(3):
                await rt.run_poll()
                clock.advance(120)
            assert store.get_audit_cursor(SERVER_ID) is None

            broken = False
            await rt.run_poll()
            assert len(emitted) == 1
            assert any(added.target_id in line for line in emitted[0].lines)
            assert store.get_audit_cursor(SERVER_ID) == added.entry_id

    asyncio.run(_run())


def test_live_entry_failing_during_last_read_of_first_catchup_is_retried(tmp_path: Path) -> None:
    """A live entry that fails during the last read of a first catch-up must stay pending.

    The run finished as healthy and cleared the pending flag the failure had just set, so
    nothing retried the entry and the cursor stayed held before it.
    """

    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        guild = _make_guild()
        backend.guilds[SERVER_ID] = guild
        added = AuditEntry(
            entry_id=utc_to_snowflake(clock.utc),
            action="bot_add",
            target_id="888000000000000005",
            created_at=clock.utc,
        )

        with Store(tmp_path / "w.db") as store:
            emitted: list[Alert] = []
            rt = WatcherRuntime(
                config=_make_config(channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            grade = cast(Any, rt)._grade_and_alert_bot_added
            fail_live = True

            async def _grade(server_id: str, entry: AuditEntry, **kwargs: Any) -> None:
                if fail_live and not kwargs["catchup"]:
                    raise RuntimeError("simulated failure")
                await grade(server_id, entry, **kwargs)

            cast(Any, rt)._grade_and_alert_bot_added = _grade
            fetch = backend.fetch_audit_logs

            async def _fetch(server_id: str, **kwargs: Any) -> list[AuditEntry]:
                entries = await fetch(server_id, **kwargs)
                if kwargs.get("after_time") is not None:
                    # The last read: right after it a bot is added and its live entry fails.
                    guild.audit_log.append(added)
                    with pytest.raises(RuntimeError):
                        await rt.handle_audit_log_entry(SERVER_ID, added)
                return entries

            cast(Any, backend).fetch_audit_logs = _fetch
            rt.mark_catchup_pending()
            await rt.run_poll()
            assert emitted == []

            await rt.run_poll()
            assert len(emitted) == 1
            assert any(added.target_id in line for line in emitted[0].lines)
            assert store.get_audit_cursor(SERVER_ID) == added.entry_id

    asyncio.run(_run())


def test_entry_failing_again_live_during_its_retry_run_is_not_dropped(tmp_path: Path) -> None:
    """A failed entry that catch-up could not retry because its live event was being handled.

    The run passed it as in flight, the live handling failed too, and the run then dropped
    it as "not seen again" and saved the cursor past it.
    """

    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        guild = _make_guild()
        base = 600000000000000000
        failing = AuditEntry(
            entry_id=str(base + 10),
            action="bot_add",
            target_id="888000000000000001",
            created_at=clock.utc,
        )
        after = AuditEntry(
            entry_id=str(base + 12),
            action="bot_add",
            target_id="888000000000000002",
            created_at=clock.utc,
        )
        guild.audit_log = [failing, after]
        backend.guilds[SERVER_ID] = guild

        with Store(tmp_path / "w.db") as store:
            store.set_audit_cursor(SERVER_ID, str(base + 1), clock.utc)
            emitted: list[Alert] = []
            rt = WatcherRuntime(
                config=_make_config(channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            grade = cast(Any, rt)._grade_and_alert_bot_added
            fail_now = asyncio.Event()
            failures_left = 2

            async def _grade(
                server_id: str, entry: AuditEntry, *, settle: bool, catchup: bool
            ) -> None:
                nonlocal failures_left
                if entry.entry_id == failing.entry_id and failures_left:
                    if not catchup:
                        await fail_now.wait()
                    failures_left -= 1
                    raise RuntimeError("simulated failure")
                if entry.entry_id == after.entry_id:
                    # The live handling fails while catch-up is in the middle of a later entry.
                    fail_now.set()
                    for _ in range(3):
                        await asyncio.sleep(0)
                await grade(server_id, entry, settle=settle, catchup=catchup)

            cast(Any, rt)._grade_and_alert_bot_added = _grade
            rt.mark_catchup_pending()
            await rt.run_poll()  # catch-up reads the entry before its live event; it fails
            assert emitted == []

            live = asyncio.create_task(rt.handle_audit_log_entry(SERVER_ID, failing))
            await asyncio.sleep(0)
            await rt.run_poll()
            with pytest.raises(RuntimeError):
                await live
            assert len(emitted) == 1
            assert int(store.get_audit_cursor(SERVER_ID) or 0) < int(failing.entry_id)

            await rt.run_poll()
            assert len(emitted) == 2
            assert any(failing.target_id in line for line in emitted[1].lines)
            assert store.get_audit_cursor(SERVER_ID) == after.entry_id

    asyncio.run(_run())


def test_live_entry_still_being_completed_holds_the_cursor(tmp_path: Path) -> None:
    """A live integration_delete is first completed over REST, which takes a moment.

    A newer live entry handled in that moment must not save the cursor past it: after a
    restart or a failure, catch-up would start after the removal and never report it.
    """

    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        backend.guilds[SERVER_ID] = _make_guild()
        base = 600000000000000000
        raw_removal = SimpleNamespace(
            id=base + 10,
            action=discord.AuditLogAction.integration_delete,
            target=None,
            user=None,
            user_id=None,
            before=SimpleNamespace(),
            guild=SimpleNamespace(id=int(SERVER_ID)),
            created_at=clock.utc,
        )
        newer = AuditEntry(
            entry_id=str(base + 11), action="other", target_id="", created_at=clock.utc
        )

        with Store(tmp_path / "w.db") as store:
            start = str(base + 1)
            store.set_audit_cursor(SERVER_ID, start, clock.utc)
            emitted: list[Alert] = []
            rt = WatcherRuntime(
                config=_make_config(channel_watch=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            client = DiscordPyClient(config=_make_config(channel_watch=False))
            client.runtime = rt
            rest_done = asyncio.Event()

            async def _fetch(server_id: str, **kwargs: Any) -> list[AuditEntry]:
                assert kwargs["actions"] == ("integration_delete",)
                await rest_done.wait()
                return [
                    AuditEntry(
                        entry_id=str(base + 10),
                        action="integration_delete",
                        target_id="",
                        account_id=WICK_ID,
                        created_at=clock.utc,
                    )
                ]

            cast(Any, client).fetch_audit_logs = _fetch
            try:
                live = asyncio.create_task(client.on_audit_log_entry_create(cast(Any, raw_removal)))
                await asyncio.sleep(0)
                await rt.handle_audit_log_entry(SERVER_ID, newer)
                assert store.get_audit_cursor(SERVER_ID) == start

                rest_done.set()
                await live
                assert len(emitted) == 1
                assert "Wick" in emitted[0].title + "".join(emitted[0].lines)
                assert store.get_audit_cursor(SERVER_ID) == newer.entry_id
            finally:
                await client.close()

    asyncio.run(_run())


def test_setup_audit_alert_enqueued_before_hot_reload_and_bypasses_min_severity(
    tmp_path: Path,
) -> None:
    from community_watcher.setup_state import SetupController

    async def _run() -> None:
        order: list[str] = []
        audit_alerts: list[Alert] = []
        with Store(tmp_path / "audit_order.db") as store:
            ctrl = SetupController(store=store, env={"DISCORD_TOKEN": "FAKE_AUDIT_ORDER_TOKEN"})

            async def _on_updated(_cfg: AppConfig) -> None:
                order.append("hot_reload")

            def _on_audit(alert: Alert) -> None:
                order.append("audit_alert")
                audit_alerts.append(alert)

            client = DiscordPyClient(
                config=ctrl.current_config(),
                setup_controller=ctrl,
                on_config_updated=_on_updated,
                enqueue_audit_alert=_on_audit,
            )
            try:
                fake_guild = cast(Any, SimpleNamespace(id=int(SERVER_ID), name="Audit Server"))
                await client.apply_setup_change(
                    guild=fake_guild,
                    actor_id=OPERATOR_ID,
                    new_config=ctrl.current_config(),
                    summary="min_severity(all)=high",
                )
                assert order == ["audit_alert", "hot_reload"]
                assert len(audit_alerts) == 1
                assert audit_alerts[0].bypass_min_severity is True
                assert audit_alerts[0].severity is Severity.LOW
            finally:
                await client.close()

    asyncio.run(_run())


def test_setup_status_view_and_autocomplete_enforce_live_owner_and_trust(
    tmp_path: Path,
) -> None:
    from community_watcher.setup_state import SetupController

    class _Resp:
        def __init__(self) -> None:
            self.msgs: list[str] = []

        async def send_message(self, content: str = "", **_kwargs: Any) -> None:
            self.msgs.append(content)

    async def _run() -> None:
        with Store(tmp_path / "view_trust.db") as store:
            ctrl = SetupController(store=store, env={"DISCORD_TOKEN": "FAKE_VIEW_TRUST_TOKEN"})
            cfg, _ = ctrl.add_bot(SERVER_ID, ref="wick")
            client = DiscordPyClient(config=cfg, setup_controller=ctrl)
            client.operator_ids = frozenset({OPERATOR_ID})
            try:
                view_cls = cast(Any, gateway)._SetupStatusView
                view = view_cls(client, guild_id=int(SERVER_ID))
                stranger_id = 555555555555555555

                # 1. Ownership transferred away: captured old owner must be rejected!
                transferred_guild = SimpleNamespace(id=int(SERVER_ID), owner_id=stranger_id)
                old_owner_inter = cast(
                    Any,
                    SimpleNamespace(
                        user=SimpleNamespace(id=int(OPERATOR_ID)),
                        guild=transferred_guild,
                        response=_Resp(),
                    ),
                )
                assert await view.interaction_check(old_owner_inter) is False

                # 2. New untrusted owner must also be rejected!
                new_owner_inter = cast(
                    Any,
                    SimpleNamespace(
                        user=SimpleNamespace(id=stranger_id),
                        guild=transferred_guild,
                        response=_Resp(),
                    ),
                )
                assert await view.interaction_check(new_owner_inter) is False

                # 3. Mismatched guild_id rejected even for operator!
                other_guild_inter = cast(
                    Any,
                    SimpleNamespace(
                        user=SimpleNamespace(id=int(OPERATOR_ID)),
                        guild=SimpleNamespace(id=999999999999999999, owner_id=int(OPERATOR_ID)),
                        response=_Resp(),
                    ),
                )
                assert await view.interaction_check(other_guild_inter) is False

                # 4. Autocomplete refuses untrusted guild owners!
                grp = cast(Any, client.tree.get_command("setup"))
                assert await grp._preset_autocomplete(new_owner_inter, "wick") == []
                assert await grp._watched_bot_autocomplete(new_owner_inter, "wick") == []

                # 5. Legitimate trusted owner succeeds on both view and autocomplete!
                ok_inter = cast(
                    Any,
                    SimpleNamespace(
                        user=SimpleNamespace(id=int(OPERATOR_ID)),
                        guild=SimpleNamespace(id=int(SERVER_ID), owner_id=int(OPERATOR_ID)),
                        response=_Resp(),
                    ),
                )
                assert await view.interaction_check(ok_inter) is True
                assert await grp._watched_bot_autocomplete(ok_inter, "wick") != []
            finally:
                await client.close()

    asyncio.run(_run())


def test_operator_lookup_excludes_read_only_team_members_and_revokes_removed_members(
    tmp_path: Path,
) -> None:
    from community_watcher.gateway import OPERATOR_REFRESH_INTERVAL_SECONDS

    async def _run() -> None:
        clock = _FakeClock()
        read_only_id = 444444444444444444
        dev_member_id = int(OPERATOR_ID)
        team_owner_id = 333333333333333333
        include_dev = {"yes": True}

        async def _app_info() -> Any:
            members = [
                SimpleNamespace(
                    id=read_only_id,
                    membership_state=discord.TeamMembershipState.accepted,
                    role=discord.TeamMemberRole.read_only,
                ),
            ]
            if include_dev["yes"]:
                members.append(
                    SimpleNamespace(
                        id=dev_member_id,
                        membership_state=discord.TeamMembershipState.accepted,
                        role=discord.TeamMemberRole.developer,
                    )
                )
            return SimpleNamespace(team=SimpleNamespace(members=members, owner_id=team_owner_id))

        with Store(tmp_path / "team_roles.db") as store:
            client, reloaded = _owner_lookup_client(store, clock, _app_info)
            try:
                await client.on_ready()
                assert str(read_only_id) not in client.operator_ids
                assert OPERATOR_ID in client.operator_ids
                assert str(team_owner_id) in client.operator_ids
                # Server owned by dev_member_id is enrolled and trusted.
                assert client.setup_controller is not None
                await client.on_guild_join(client.guilds[0])
                assert any(s.id == SERVER_ID for s in client.current_config.servers)

                # Remove dev_member_id from team and advance past refresh interval.
                include_dev["yes"] = False
                clock.advance(OPERATOR_REFRESH_INTERVAL_SECONDS + 1.0)
                await client.retry_operator_lookup()
                assert OPERATOR_ID not in client.operator_ids
                assert not any(s.id == SERVER_ID for s in client.current_config.servers)
                assert len(reloaded) >= 2
            finally:
                await client.close()

    asyncio.run(_run())


def test_pre_trust_discovery_and_sync_skip_untrusted_guilds_and_ownership_transfer_revokes(
    tmp_path: Path,
) -> None:
    from community_watcher.setup_state import SetupController

    async def _run() -> None:
        stranger_id = 555555555555555555
        fetch_calls: list[int] = []
        sync_calls: list[int] = []
        reloaded: list[AppConfig] = []

        class _UntrustedGuild:
            def __init__(self, gid: int, owner_id: int) -> None:
                self.id = gid
                self.name = "Untrusted"
                self.owner_id = owner_id
                self.unavailable = False
                self.roles: list[Any] = []

            async def fetch_member(self, uid: int) -> Any:
                fetch_calls.append(uid)
                raise AssertionError("must not call fetch_member on untrusted guild")

        with Store(tmp_path / "pretrust.db") as store:
            ctrl = SetupController(store=store, env={"DISCORD_TOKEN": "FAKE_PRETRUST_TOKEN"})

            async def _on_updated(cfg: AppConfig) -> None:
                reloaded.append(cfg)

            client = DiscordPyClient(
                config=ctrl.current_config(),
                setup_controller=ctrl,
                on_config_updated=_on_updated,
            )
            client.operator_ids = frozenset({OPERATOR_ID})

            async def _fake_sync(*, guild: Any = None) -> list[Any]:
                if guild is not None:
                    sync_calls.append(guild.id)
                return []

            cast(Any, client.tree).sync = _fake_sync
            untrusted = _UntrustedGuild(666666666666666666, stranger_id)
            cast(Any, client)._connection._guilds = {untrusted.id: untrusted}
            try:
                discovered = await client.discover_joined_guilds_for_setup()
                assert discovered == []
                await client.on_guild_join(cast(Any, untrusted))
                assert fetch_calls == []
                assert sync_calls == []

                # Trusted guild transferred to stranger loses trust and disables monitoring.
                cfg, _ = ctrl.auto_enroll_guild(
                    SERVER_ID,
                    owner_id=OPERATOR_ID,
                    operator_ids={OPERATOR_ID},
                    detected_presets=("wick",),
                )
                client.update_config(cfg)
                before_g = cast(Any, SimpleNamespace(id=int(SERVER_ID), owner_id=int(OPERATOR_ID)))
                after_g = cast(
                    Any,
                    SimpleNamespace(id=int(SERVER_ID), owner_id=stranger_id, unavailable=False),
                )
                cast(Any, client)._connection._guilds[after_g.id] = after_g

                async def _app_info() -> Any:
                    return SimpleNamespace(team=None, owner=SimpleNamespace(id=int(OPERATOR_ID)))

                cast(Any, client).application_info = _app_info
                await client.on_guild_update(before_g, after_g)
                assert not any(s.id == SERVER_ID for s in client.current_config.servers)
                assert not any(s.id == SERVER_ID for s in ctrl.current_config().servers)
                assert not any(s.id == SERVER_ID for s in reloaded[-1].servers)
            finally:
                await client.close()

    asyncio.run(_run())


def test_guild_remove_rejoin_runs_catchup_and_disconnect_clears_readable_channels(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        backend.guilds[SERVER_ID] = _make_guild()
        emitted: list[Alert] = []
        with Store(tmp_path / "rejoin.db") as store:
            store.set_audit_cursor(SERVER_ID, "500000000000000001", clock.utc)
            rt = WatcherRuntime(
                config=_make_config(channel_watch=True),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            channel_id = "666666666666666666"
            rt_any = cast(Any, rt)
            rt_any._readable_channel_ids[SERVER_ID] = {channel_id}

            # 1. Removal marks catch-up pending and clears readable channels.
            await rt.handle_guild_remove(SERVER_ID, server_name="Test Server")
            assert SERVER_ID in rt_any._catchup_pending
            assert SERVER_ID not in rt_any._readable_channel_ids

            # 2. Malicious bot_add occurred while watcher was out; rejoin triggers catch-up!
            evil_entry = AuditEntry(
                entry_id="500000000000000005",
                action="bot_add",
                target_id="888888888888888888",
                actor_id=OPERATOR_ID,
                actor_name="Attacker",
                created_at=clock.utc,
            )
            backend.guilds[SERVER_ID].audit_log = [evil_entry]
            client = DiscordPyClient(config=_make_config(channel_watch=True))
            client.runtime = rt
            try:
                fake_g = cast(
                    Any,
                    SimpleNamespace(
                        id=int(SERVER_ID),
                        name="Test Server",
                        owner_id=int(OPERATOR_ID),
                        unavailable=False,
                    ),
                )
                await client.on_guild_join(fake_g)
                assert any("Bot added" in a.title for a in emitted)

                # 3. Disconnect, unavailable, and channel overwrite change clear readable cache.
                rt_any._readable_channel_ids[SERVER_ID] = {channel_id}
                await client.on_disconnect()
                assert rt_any._readable_channel_ids == {}

                rt_any._readable_channel_ids[SERVER_ID] = {channel_id}
                await client.on_guild_unavailable(fake_g)
                assert SERVER_ID not in rt_any._readable_channel_ids

                rt_any._readable_channel_ids[SERVER_ID] = {channel_id}
                before_ch = cast(
                    Any,
                    SimpleNamespace(
                        id=int(channel_id),
                        guild=SimpleNamespace(id=int(SERVER_ID)),
                        overwrites={"a": 1},
                    ),
                )
                after_ch = cast(
                    Any,
                    SimpleNamespace(
                        id=int(channel_id),
                        guild=SimpleNamespace(id=int(SERVER_ID)),
                        overwrites={"a": 2},
                    ),
                )
                await client.on_guild_channel_update(before_ch, after_ch)
                assert SERVER_ID not in rt_any._readable_channel_ids
            finally:
                await client.close()

    asyncio.run(_run())


def test_high_incidents_precede_medium_status_fetches_and_status_pages_are_cached(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        status_calls: list[str] = []

        async def _status_fetcher(url: str) -> str | None:
            status_calls.append(url)
            return "Operational"

        srv1_id = SERVER_ID
        srv2_id = "111111111111111112"
        bot_with_status = WatchedBotConfig(
            user_id=WICK_ID,
            name="Wick",
            preset_key="wick",
            status_page="https://status.wickbot.com",
        )
        cfg = AppConfig(
            discord_token_env="DISCORD_TOKEN",
            discord_token=SecretStr("FAKE_STATUS_CACHE_TOKEN"),
            modules=ModulesConfig(
                bot_watch=BotWatchModuleConfig(enabled=True, offline=True),
                bot_added=False,
                channel_watch=False,
            ),
            servers=(
                ServerConfig(id=srv1_id, bots=(bot_with_status,), channels=ChannelWatchConfig()),
                ServerConfig(id=srv2_id, bots=(bot_with_status,), channels=ChannelWatchConfig()),
            ),
            alerts=(),
        )
        emitted: list[Alert] = []
        with Store(tmp_path / "status_cache.db") as store:
            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                status_fetcher=_status_fetcher,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
            )
            from community_watcher.core.incidents import (
                IncidentKey,
                IncidentPost,
                IncidentRecord,
                IncidentState,
                IncidentTracker,
                PollObservation,
                ServerPollObservation,
            )

            offline_post = IncidentPost(
                kind=IncidentKind.BOT_OFFLINE,
                severity=Severity.MEDIUM,
                mention=False,
                resolved=False,
                items=(
                    IncidentRecord(
                        key=IncidentKey(IncidentKind.BOT_OFFLINE, srv1_id, WICK_ID),
                        severity=Severity.MEDIUM,
                        state=IncidentState.OPEN,
                        first_seen=0.0,
                    ),
                    IncidentRecord(
                        key=IncidentKey(IncidentKind.BOT_OFFLINE, srv2_id, WICK_ID),
                        severity=Severity.MEDIUM,
                        state=IncidentState.OPEN,
                        first_seen=0.0,
                    ),
                ),
            )
            removed_post = IncidentPost(
                kind=IncidentKind.BOT_REMOVED,
                severity=Severity.HIGH,
                mention=True,
                resolved=False,
                items=(
                    IncidentRecord(
                        key=IncidentKey(IncidentKind.BOT_REMOVED, srv1_id, WICK_ID),
                        severity=Severity.HIGH,
                        state=IncidentState.OPEN,
                        first_seen=0.0,
                    ),
                ),
            )
            ordered = cast(Any, IncidentTracker)._build_posts(
                {
                    (IncidentKind.BOT_OFFLINE, False): list(offline_post.items),
                    (IncidentKind.BOT_REMOVED, False): list(removed_post.items),
                }
            )
            assert [p.kind for p in ordered] == [IncidentKind.BOT_REMOVED, IncidentKind.BOT_OFFLINE]

            tracker = cast(Any, rt)._tracker
            for item in offline_post.items:
                tracker._active[item.key] = item
                tracker._buffer_open(item, clock.mono)
            bucket = tracker._open_hold[IncidentKind.BOT_OFFLINE]
            bucket.added_this_poll = False
            bucket.first_added_at = clock.mono - 500.0
            observation = PollObservation(
                servers=(
                    ServerPollObservation(server_id=srv1_id, bots_offline=(WICK_ID,)),
                    ServerPollObservation(server_id=srv2_id, bots_offline=(WICK_ID,)),
                )
            )
            discord_status, status_cache = await cast(Any, rt)._prefetch_status_quotes(
                observation, now=clock.mono
            )
            cast(Any, rt)._emit_incident_posts(
                ordered, discord_status=discord_status, status_cache=status_cache
            )
            assert [a.severity for a in emitted] == [Severity.HIGH, Severity.MEDIUM]
            # Shared bot status page URL is fetched once across both servers!
            assert status_calls.count("https://status.wickbot.com") == 1

    asyncio.run(_run())


def test_setup_status_filters_catchup_failing_to_current_guild(tmp_path: Path) -> None:
    from community_watcher.setup_state import SetupController

    class _Resp:
        def __init__(self) -> None:
            self.msgs: list[str] = []

        async def send_message(self, content: str = "", **_kwargs: Any) -> None:
            self.msgs.append(content)

    async def _run() -> None:
        srv2 = "111111111111111112"
        with Store(tmp_path / "status_filter.db") as store:
            ctrl = SetupController(
                store=store,
                env={
                    "DISCORD_TOKEN": "FAKE_STATUS_FILTER_TOKEN",
                    "WATCH_SERVERS": f"{SERVER_ID},{srv2}",
                },
            )
            client = DiscordPyClient(config=ctrl.current_config(), setup_controller=ctrl)
            client.operator_ids = frozenset({OPERATOR_ID})
            since = dt.datetime(2026, 12, 13, 9, 30, tzinfo=dt.UTC)

            client.runtime = WatcherRuntime(
                config=ctrl.current_config(),
                store=store,
                backend=FakeDiscordBackend(),
                enqueue_alert=lambda _alert: None,
            )
            cast(Any, client.runtime).catchup_failing = lambda: ((srv2, since),)
            try:
                grp = cast(Any, client.tree.get_command("setup"))
                resp = _Resp()
                inter = cast(
                    Any,
                    SimpleNamespace(
                        user=SimpleNamespace(id=int(OPERATOR_ID)),
                        guild=SimpleNamespace(
                            id=int(SERVER_ID), name="Server One", owner_id=int(OPERATOR_ID)
                        ),
                        response=resp,
                    ),
                )
                await grp.status.callback(grp, inter)
                assert len(resp.msgs) == 1
                assert srv2 not in resp.msgs[0]
                assert "Audit-log catch-up: ok" in resp.msgs[0]
            finally:
                await client.close()

    asyncio.run(_run())


def test_poll_discarded_on_hot_reload_disables_server_no_watcher_removed_alert(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        srv2 = "111111111111111112"

        class _BlockingSelfBackend(FakeDiscordBackend):
            def __init__(self) -> None:
                super().__init__()
                self.self_started = asyncio.Event()
                self.self_release = asyncio.Event()
                self.block_server = SERVER_ID

            async def fetch_self_member(self, server_id: str) -> SelfMemberSnapshot:
                if server_id == self.block_server:
                    self.self_started.set()
                    await self.self_release.wait()
                return await super().fetch_self_member(server_id)

        backend = _BlockingSelfBackend()
        backend.guilds[SERVER_ID] = _make_guild()
        # srv2 is absent from the backend -> an unguarded poll would report WATCHER_REMOVED!
        cfg1 = replace(
            _make_config(channel_watch=False, offline=False),
            servers=(
                ServerConfig(id=SERVER_ID, bots=(), channels=ChannelWatchConfig(auto=True)),
                ServerConfig(id=srv2, bots=(), channels=ChannelWatchConfig(auto=True)),
            ),
        )
        cfg2 = replace(
            cfg1,
            servers=(ServerConfig(id=SERVER_ID, bots=(), channels=ChannelWatchConfig(auto=True)),),
        )
        emitted: list[Alert] = []
        with Store(tmp_path / "poll_disable.db") as store:
            rt = WatcherRuntime(
                config=cfg1,
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            poll_task = asyncio.create_task(rt.run_poll())
            await asyncio.wait_for(backend.self_started.wait(), timeout=2.0)
            # /setup disables srv2 while the poll is awaiting Discord REST for SERVER_ID.
            rt.update_config(cfg2)
            backend.self_release.set()
            posts = await asyncio.wait_for(poll_task, timeout=2.0)
            assert posts == []
            assert emitted == []
            assert rt.tracker.active_records() == ()

    asyncio.run(_run())


def test_poll_hot_reload_channel_watch_off_mid_first_read_leaves_no_rows_or_alerts(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        ch_id = "500000000000000001"

        class _BlockingHistoryBackend(FakeDiscordBackend):
            def __init__(self) -> None:
                super().__init__()
                self.history_started = asyncio.Event()
                self.history_release = asyncio.Event()

            async def fetch_channel_history_first_read(
                self, server_id: str, channel_id: str, *, now: dt.datetime
            ) -> list[ChannelMessage]:
                self.history_started.set()
                await self.history_release.wait()
                return await super().fetch_channel_history_first_read(
                    server_id, channel_id, now=now
                )

        backend = _BlockingHistoryBackend()
        guild = _make_guild(include_wick=True, wick_online=True)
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
                created_at=clock.utc - dt.timedelta(hours=1),
                kind=MessageKind.DEFAULT,
                author_id="700000000000000001",
            )
        ]
        backend.guilds[SERVER_ID] = guild
        cfg1 = _make_config(bot_watch=False, bot_added=False, channel_watch=True)
        cfg2 = _make_config(bot_watch=False, bot_added=False, channel_watch=False)
        emitted: list[Alert] = []
        with Store(tmp_path / "poll_channel_disable.db") as store:
            rt = WatcherRuntime(
                config=cfg1,
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            poll_task = asyncio.create_task(rt.run_poll())
            await asyncio.wait_for(backend.history_started.wait(), timeout=2.0)
            rt.update_config(cfg2)
            backend.history_release.set()
            posts = await asyncio.wait_for(poll_task, timeout=2.0)
            assert posts == []
            assert emitted == []
            assert store.get_channel(ch_id) is None
            assert store.list_channels() == []
            assert rt.tracker.active_records() == ()

    asyncio.run(_run())


def test_setup_write_commands_defer_before_awaiting_hot_reload(tmp_path: Path) -> None:
    from community_watcher.setup_state import SetupController

    class _Resp:
        def __init__(self) -> None:
            self.deferred = False
            self.messages: list[dict[str, Any]] = []

        def is_done(self) -> bool:
            return self.deferred or bool(self.messages)

        async def send_message(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

        async def defer(self, **kwargs: Any) -> None:
            self.deferred = True

    class _Followup:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []

        async def send(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

    class _Interaction:
        def __init__(self) -> None:
            self.user = SimpleNamespace(id=int(OPERATOR_ID))
            self.guild = SimpleNamespace(
                id=int(SERVER_ID), name="Owner Server", owner_id=int(OPERATOR_ID)
            )
            self.response = _Resp()
            self.followup = _Followup()

    async def _run() -> None:
        with Store(tmp_path / "defer.db") as store:
            ctrl = SetupController(
                store=store,
                env={
                    "DISCORD_TOKEN": "FAKE_DEFER_TOKEN",
                    "SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/T1/B1/Secret",
                },
            )
            started = asyncio.Event()
            gate = asyncio.Event()

            async def _on_updated(_cfg: AppConfig) -> None:
                started.set()
                await gate.wait()

            client = DiscordPyClient(
                config=ctrl.current_config(),
                setup_controller=ctrl,
                on_config_updated=_on_updated,
                enqueue_audit_alert=lambda _alert: None,
            )
            client.operator_ids = frozenset({OPERATOR_ID})
            grp = cast(Any, client.tree.get_command("setup"))
            calls: list[tuple[Any, dict[str, Any]]] = [
                (grp.modules, {"bot_watch": True}),
                (grp.bot_add, {"preset": "wick"}),
                (grp.bot_remove, {"bot": "wick"}),
                (grp.channels, {"auto": True}),
                (grp.alerts, {"slack_mention": "<!here>"}),
            ]
            try:
                for command, kwargs in calls:
                    started.clear()
                    gate.clear()
                    inter = _Interaction()
                    task = asyncio.create_task(command.callback(grp, inter, **kwargs))
                    await asyncio.wait_for(started.wait(), timeout=2.0)
                    # The interaction is already deferred before _on_updated blocks.
                    assert inter.response.deferred is True
                    assert inter.followup.messages == []
                    gate.set()
                    await asyncio.wait_for(task, timeout=2.0)
                    assert len(inter.followup.messages) == 1
                    assert inter.followup.messages[0]["ephemeral"] is True
                    assert inter.followup.messages[0]["allowed_mentions"].to_dict() == {"parse": []}
            finally:
                await client.close()

    asyncio.run(_run())


def test_setup_test_alerts_cooldown_only_when_destinations_actually_enqueued() -> None:
    async def _run() -> None:
        calls = 0
        sample_count = 5

        def _callback() -> tuple[int, int]:
            nonlocal calls
            calls += 1
            # First two triggers enqueue to zero active destinations; third enqueues to 2.
            return sample_count, 0 if calls <= 2 else 2

        client = DiscordPyClient(config=_make_config(), enqueue_test_alerts=_callback)
        try:
            first = client.trigger_setup_test_alerts()
            second = client.trigger_setup_test_alerts()
            assert "No alert destinations are active" in first
            assert "No alert destinations are active" in second
            assert calls == 2  # zero-enqueue attempts do NOT start the 60 s cooldown

            third = client.trigger_setup_test_alerts()
            assert calls == 3
            assert "Queued 5" in third
            assert "2 destination(s)" in third

            fourth = client.trigger_setup_test_alerts()
            assert calls == 3  # now within cooldown
            assert "Try again in" in fourth
        finally:
            await client.close()

    asyncio.run(_run())


def test_run_poll_rolls_back_incident_state_when_enqueue_fails_and_retries(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        backend.guilds[SERVER_ID] = _make_guild(include_wick=False)
        cfg = _make_config(bot_watch=True, offline=True, bot_added=False, channel_watch=False)
        emitted: list[Alert] = []
        fail_first = True

        def _enqueue(alert: Alert) -> None:
            nonlocal fail_first
            if fail_first:
                fail_first = False
                raise RuntimeError("outbox down")
            emitted.append(alert)

        with Store(tmp_path / "poll_rollback.db") as store:
            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            with pytest.raises(RuntimeError, match="outbox down"):
                await rt.run_poll()
            assert store.list_incidents() == []
            assert rt.tracker.active_records() == ()
            assert rt.tracker.carried_over_incidents() == ()

            posts = await rt.run_poll()
            assert [p.kind for p in posts] == [IncidentKind.BOT_REMOVED]
            assert len(emitted) == 1
            assert "Wick" in emitted[0].title
            rows = store.list_incidents()
            assert [row.kind for row in rows] == ["bot_removed"]
            assert rows[0].state == "open"

    asyncio.run(_run())


def test_live_removal_enqueue_failure_restores_tracker_memory_and_retries(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        backend.guilds[SERVER_ID] = _make_guild()
        emitted: list[Alert] = []
        fail_first = True

        def _enqueue(alert: Alert) -> None:
            nonlocal fail_first
            if fail_first:
                fail_first = False
                raise RuntimeError("outbox down")
            emitted.append(alert)

        with Store(tmp_path / "live_rollback.db") as store:
            rt = WatcherRuntime(
                config=_make_config(),
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            with pytest.raises(RuntimeError, match="outbox down"):
                await rt.handle_guild_remove(SERVER_ID)
            assert store.list_incidents() == []
            assert rt.tracker.active_records() == ()
            assert rt.tracker.carried_over_incidents() == ()

            await rt.handle_guild_remove(SERVER_ID)
            assert len(emitted) == 1
            assert "Watcher removed" in emitted[0].title
            assert [row.kind for row in store.list_incidents()] == ["watcher_removed"]
            assert len(rt.tracker.carried_over_incidents()) == 1

    asyncio.run(_run())


def test_unusual_sender_alert_survives_hot_reload_during_member_lookup(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        channel_id = "500000000000000001"
        sender_id = "700000000000000001"
        cfg = _make_config(bot_watch=False, offline=False, bot_added=False, channel_watch=True)

        class _HotReloadBackend(FakeDiscordBackend):
            def __init__(self) -> None:
                super().__init__()
                self.on_reload: Any = None

            async def fetch_member(self, server_id: str, user_id: str) -> Any:
                if user_id == sender_id and self.on_reload is not None:
                    callback = self.on_reload
                    self.on_reload = None
                    callback()
                return await super().fetch_member(server_id, user_id)

        backend = _HotReloadBackend()
        guild = _make_guild()
        guild.channels = [
            ChannelSnapshot(
                channel_id=channel_id,
                server_id=SERVER_ID,
                name="announcements",
                kind=ChannelKind.ANNOUNCEMENT,
                overwrites=(
                    PermissionOverwrite(SERVER_ID, "role", allow=VIEW_CHANNEL_BIT, deny=0),
                ),
            )
        ]
        guild.members[sender_id] = MemberDetails(
            user_id=sender_id,
            username="newbie",
            display_name="Newbie",
            is_bot=False,
            role_ids=(SERVER_ID,),
            role_names=(),
            joined_at=clock.utc,
        )
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        with Store(tmp_path / "hot_sender.db") as store:
            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            store.upsert_channel(
                channel_id,
                SERVER_ID,
                "100000000000000000",
                first_watched_at=clock.utc,
            )
            cast(Any, rt)._readable_channel_ids[SERVER_ID] = {channel_id}
            backend.on_reload = lambda: rt.update_config(cfg)
            msg = ChannelMessage(
                message_id="100000000000000001",
                channel_id=channel_id,
                server_id=SERVER_ID,
                created_at=clock.utc,
                kind=MessageKind.DEFAULT,
                author_id=sender_id,
            )
            await rt.handle_live_message(msg)
            assert len(emitted) == 1
            assert "Unusual sender" in emitted[0].title

    asyncio.run(_run())


def test_audit_seen_eviction_keeps_inflight_entry_ids(tmp_path: Path) -> None:
    with Store(tmp_path / "seen.db") as store:
        rt = cast(
            Any,
            WatcherRuntime(
                config=_make_config(),
                store=store,
                backend=FakeDiscordBackend(),
                enqueue_alert=lambda _: None,
            ),
        )
        rt._inflight_audit_ids[SERVER_ID] = {1}
        assert rt._mark_audit_seen("1") is True
        for entry_id in range(2, gateway.SEEN_AUDIT_IDS_MAX + 100):
            assert rt._mark_audit_seen(str(entry_id)) is True
        assert "1" in rt._seen_audit_ids
        assert len(rt._seen_audit_ids) == gateway.SEEN_AUDIT_IDS_MAX
        assert "2" not in rt._seen_audit_ids
        assert str(gateway.SEEN_AUDIT_IDS_MAX + 99) in rt._seen_audit_ids
        assert rt._mark_audit_seen("1") is False


def test_live_removal_during_status_prefetch_aborts_stale_poll_observation(
    tmp_path: Path,
) -> None:
    from community_watcher.core.incidents import (
        IncidentKey,
        IncidentRecord,
        IncidentState,
    )

    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        backend.guilds[SERVER_ID] = _make_guild(include_wick=True, wick_online=False)
        cfg = _make_config(bot_watch=True, offline=True, bot_added=False, channel_watch=False)
        emitted: list[Alert] = []
        triggered = False
        rt_box: dict[str, WatcherRuntime] = {}

        async def _status(url: str) -> str | None:
            nonlocal triggered
            _ = url
            if not triggered:
                triggered = True
                await rt_box["rt"].handle_guild_remove(SERVER_ID)
            return None

        with Store(tmp_path / "prefetch_live.db") as store:
            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                status_fetcher=_status,
                settle_delay_seconds=0.0,
            )
            rt_box["rt"] = rt
            tracker = cast(Any, rt)._tracker
            key = IncidentKey(IncidentKind.BOT_OFFLINE, SERVER_ID, WICK_ID)
            rec = IncidentRecord(
                key=key,
                severity=Severity.MEDIUM,
                state=IncidentState.OPEN,
                first_seen=clock.mono - 300,
                opened_at_utc=clock.utc - dt.timedelta(seconds=300),
                posted=False,
            )
            tracker._active[key] = rec
            tracker._buffer_open(rec, clock.mono - 300)
            bucket = tracker._open_hold[IncidentKind.BOT_OFFLINE]
            bucket.added_this_poll = False
            bucket.first_added_at = clock.mono - 300

            posts = await rt.run_poll()
            assert triggered is True
            assert posts == []
            assert len(emitted) == 1
            assert "Watcher removed" in emitted[0].title
            assert emitted[0].severity is Severity.HIGH
            assert emitted[0].is_resolved is False
            wr = [
                r for r in rt.tracker.active_records() if r.key.kind is IncidentKind.WATCHER_REMOVED
            ]
            assert len(wr) == 1
            assert wr[0].state is IncidentState.OPEN
            assert all("is back" not in alert.title for alert in emitted)

    asyncio.run(_run())


def test_status_prefetch_skipped_when_hold_will_not_flush_this_poll(
    tmp_path: Path,
) -> None:
    from community_watcher.core.incidents import (
        IncidentKey,
        IncidentRecord,
        IncidentState,
    )

    async def _run() -> None:
        clock = _FakeClock()
        second_id = "536991182035746817"
        bot1 = WatchedBotConfig(
            user_id=WICK_ID, name="Wick", status_page="https://status.wickbot.com"
        )
        bot2 = WatchedBotConfig(
            user_id=second_id, name="Second", status_page="https://status.second.example"
        )
        cfg = _make_config(
            bot_watch=True,
            offline=True,
            bot_added=False,
            channel_watch=False,
            bots=(bot1, bot2),
        )
        backend = FakeDiscordBackend()
        guild = _make_guild(include_wick=True, wick_online=False)
        guild.members[second_id] = MemberDetails(
            user_id=second_id,
            username="second",
            display_name="Second",
            is_bot=True,
            role_ids=(SERVER_ID,),
            role_names=(),
            joined_at=dt.datetime(2025, 1, 1, tzinfo=UTC),
        )
        guild.presences[second_id] = PresenceState.OFFLINE
        backend.guilds[SERVER_ID] = guild
        status_calls: list[str] = []

        async def _status(url: str) -> str | None:
            status_calls.append(url)
            return "Operational"

        with Store(tmp_path / "prefetch_skip.db") as store:
            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=backend,
                enqueue_alert=lambda _alert: None,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                status_fetcher=_status,
                settle_delay_seconds=0.0,
            )
            tracker = cast(Any, rt)._tracker
            a_key = IncidentKey(IncidentKind.BOT_OFFLINE, SERVER_ID, WICK_ID)
            a_rec = IncidentRecord(
                key=a_key,
                severity=Severity.MEDIUM,
                state=IncidentState.OPEN,
                first_seen=clock.mono - 400,
                opened_at_utc=clock.utc - dt.timedelta(seconds=400),
                posted=False,
            )
            tracker._active[a_key] = a_rec
            tracker._buffer_open(a_rec, clock.mono - 120)
            tracker._open_hold[IncidentKind.BOT_OFFLINE].added_this_poll = False
            b_key = IncidentKey(IncidentKind.BOT_OFFLINE, SERVER_ID, second_id)
            tracker._active[b_key] = IncidentRecord(
                key=b_key,
                severity=Severity.MEDIUM,
                state=IncidentState.PENDING,
                first_seen=clock.mono - 300,
            )

            posts = await rt.run_poll()
            assert status_calls == []
            assert posts == []
            active = {rec.key: rec.state for rec in rt.tracker.active_records()}
            assert active[a_key] is IncidentState.OPEN
            assert active[b_key] is IncidentState.OPEN

    asyncio.run(_run())


def test_max_hold_flush_prefetches_status_for_bot_opening_in_same_poll(
    tmp_path: Path,
) -> None:
    from community_watcher.core.incidents import (
        IncidentKey,
        IncidentRecord,
        IncidentState,
    )

    async def _run() -> None:
        clock = _FakeClock()
        second_id = "536991182035746817"
        bot1 = WatchedBotConfig(
            user_id=WICK_ID, name="Wick", status_page="https://status.wickbot.com"
        )
        bot2 = WatchedBotConfig(
            user_id=second_id, name="Second", status_page="https://status.second.example"
        )
        cfg = _make_config(
            bot_watch=True,
            offline=True,
            bot_added=False,
            channel_watch=False,
            bots=(bot1, bot2),
        )
        backend = FakeDiscordBackend()
        guild = _make_guild(include_wick=True, wick_online=False)
        guild.members[second_id] = MemberDetails(
            user_id=second_id,
            username="second",
            display_name="Second",
            is_bot=True,
            role_ids=(SERVER_ID,),
            role_names=(),
            joined_at=dt.datetime(2025, 1, 1, tzinfo=UTC),
        )
        guild.presences[second_id] = PresenceState.OFFLINE
        backend.guilds[SERVER_ID] = guild
        quotes = {
            DISCORD_STATUS_URL: "Discord ok",
            "https://status.wickbot.com": "Wick ok",
            "https://status.second.example": "Second ok",
        }
        status_calls: list[str] = []

        async def _status(url: str) -> str | None:
            status_calls.append(url)
            return quotes.get(url, "Operational")

        emitted: list[Alert] = []
        with Store(tmp_path / "prefetch_max_hold.db") as store:
            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                status_fetcher=_status,
                settle_delay_seconds=0.0,
            )
            tracker = cast(Any, rt)._tracker
            a_key = IncidentKey(IncidentKind.BOT_OFFLINE, SERVER_ID, WICK_ID)
            a_rec = IncidentRecord(
                key=a_key,
                severity=Severity.MEDIUM,
                state=IncidentState.OPEN,
                first_seen=clock.mono - 500,
                opened_at_utc=clock.utc - dt.timedelta(seconds=500),
                posted=False,
            )
            tracker._active[a_key] = a_rec
            tracker._buffer_open(a_rec, clock.mono - 300)
            tracker._open_hold[IncidentKind.BOT_OFFLINE].added_this_poll = False
            b_key = IncidentKey(IncidentKind.BOT_OFFLINE, SERVER_ID, second_id)
            tracker._active[b_key] = IncidentRecord(
                key=b_key,
                severity=Severity.MEDIUM,
                state=IncidentState.PENDING,
                first_seen=clock.mono - 300,
            )

            posts = await rt.run_poll()
            assert len(posts) == 1
            assert posts[0].kind is IncidentKind.BOT_OFFLINE
            assert posts[0].resolved is False
            assert {item.key.target_id for item in posts[0].items} == {WICK_ID, second_id}
            assert status_calls.count(DISCORD_STATUS_URL) == 1
            assert status_calls.count("https://status.wickbot.com") == 1
            assert status_calls.count("https://status.second.example") == 1
            assert len(emitted) == 1
            rendered = "\n".join(emitted[0].lines)
            assert "Wick status: Wick ok" in rendered
            assert "Second status: Second ok" in rendered

    asyncio.run(_run())


def test_status_prefetch_handles_flapping_pending_forget_reset(tmp_path: Path) -> None:
    from community_watcher.core.incidents import (
        IncidentKey,
        IncidentRecord,
        IncidentState,
    )

    async def _run() -> None:
        clock = _FakeClock()
        second_id = "536991182035746817"
        bot1 = WatchedBotConfig(
            user_id=WICK_ID, name="Wick", status_page="https://status.wickbot.com"
        )
        bot2 = WatchedBotConfig(
            user_id=second_id, name="Second", status_page="https://status.second.example"
        )
        cfg = _make_config(
            bot_watch=True,
            offline=True,
            bot_added=False,
            channel_watch=False,
            bots=(bot1, bot2),
        )
        backend = FakeDiscordBackend()
        guild = _make_guild(include_wick=True, wick_online=False)
        guild.members[second_id] = MemberDetails(
            user_id=second_id,
            username="second",
            display_name="Second",
            is_bot=True,
            role_ids=(SERVER_ID,),
            role_names=(),
            joined_at=dt.datetime(2025, 1, 1, tzinfo=UTC),
        )
        guild.presences[second_id] = PresenceState.OFFLINE
        backend.guilds[SERVER_ID] = guild
        status_calls: list[str] = []

        async def _status(url: str) -> str | None:
            status_calls.append(url)
            return "Operational"

        emitted: list[Alert] = []
        with Store(tmp_path / "prefetch_flap.db") as store:
            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                status_fetcher=_status,
                settle_delay_seconds=0.0,
            )
            tracker = cast(Any, rt)._tracker
            a_key = IncidentKey(IncidentKind.BOT_OFFLINE, SERVER_ID, WICK_ID)
            a_rec = IncidentRecord(
                key=a_key,
                severity=Severity.MEDIUM,
                state=IncidentState.OPEN,
                first_seen=clock.mono - 400,
                opened_at_utc=clock.utc - dt.timedelta(seconds=400),
                posted=False,
            )
            tracker._active[a_key] = a_rec
            tracker._buffer_open(a_rec, clock.mono - 120)
            tracker._open_hold[IncidentKind.BOT_OFFLINE].added_this_poll = False
            b_key = IncidentKey(IncidentKind.BOT_OFFLINE, SERVER_ID, second_id)
            tracker._active[b_key] = IncidentRecord(
                key=b_key,
                severity=Severity.MEDIUM,
                state=IncidentState.PENDING,
                first_seen=clock.mono - 400,
                absent_since=clock.mono - 400,
            )

            posts = await rt.run_poll()
            assert status_calls.count(DISCORD_STATUS_URL) == 1
            assert status_calls.count("https://status.wickbot.com") == 1
            assert status_calls.count("https://status.second.example") == 0
            assert [p.kind for p in posts] == [IncidentKind.BOT_OFFLINE]
            assert {item.key.target_id for item in posts[0].items} == {WICK_ID}
            assert len(emitted) == 1
            rendered = "\n".join(emitted[0].lines)
            assert "Discord status: Operational" in rendered
            assert "Wick status: Operational" in rendered

    asyncio.run(_run())


def test_gateway_state_change_during_prefetch_aborts_stale_poll(tmp_path: Path) -> None:
    from community_watcher.core.incidents import (
        IncidentKey,
        IncidentRecord,
        IncidentState,
    )

    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        backend.guilds[SERVER_ID] = _make_guild(include_wick=True, wick_online=False)
        cfg = _make_config(bot_watch=True, offline=True, bot_added=False, channel_watch=False)
        emitted: list[Alert] = []
        triggered = False
        rt_box: dict[str, Any] = {}

        async def _status(url: str) -> str | None:
            nonlocal triggered
            _ = url
            if not triggered:
                triggered = True
                client = rt_box["client"]
                await DiscordPyClient.on_disconnect(client)
            return None

        with Store(tmp_path / "prefetch_disconnect.db") as store:
            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                status_fetcher=_status,
                settle_delay_seconds=0.0,
            )
            client = DiscordPyClient(config=cfg)
            client.runtime = rt
            rt_box["client"] = client
            try:
                tracker = cast(Any, rt)._tracker
                key = IncidentKey(IncidentKind.BOT_OFFLINE, SERVER_ID, WICK_ID)
                rec = IncidentRecord(
                    key=key,
                    severity=Severity.MEDIUM,
                    state=IncidentState.OPEN,
                    first_seen=clock.mono - 300,
                    opened_at_utc=clock.utc - dt.timedelta(seconds=300),
                    posted=False,
                )
                tracker._active[key] = rec
                tracker._buffer_open(rec, clock.mono - 300)
                bucket = tracker._open_hold[IncidentKind.BOT_OFFLINE]
                bucket.added_this_poll = False
                bucket.first_added_at = clock.mono - 300

                posts = await rt.run_poll()
                assert triggered is True
                assert posts == []
                assert emitted == []
                assert cast(Any, rt)._poll_wake.is_set()
                active = rt.tracker.active_records()
                assert [r.key for r in active] == [key]
            finally:
                await client.close()

    asyncio.run(_run())


def test_live_removal_intent_is_marked_before_actor_lookup_await(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        started = asyncio.Event()
        release = asyncio.Event()

        class _BlockingBackend(FakeDiscordBackend):
            async def fetch_member(self, server_id: str, user_id: str) -> Any:
                if user_id == "777":
                    started.set()
                    await release.wait()
                return await super().fetch_member(server_id, user_id)

        backend = _BlockingBackend()
        backend.guilds[SERVER_ID] = _make_guild()
        cfg = _make_config(bot_watch=True, offline=False, bot_added=False, channel_watch=False)
        with Store(tmp_path / "removal_intent.db") as store:
            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=backend,
                enqueue_alert=lambda _alert: None,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            entry = AuditEntry(
                entry_id=str(utc_to_snowflake(clock.utc)),
                action="kick",
                target_id=WICK_ID,
                created_at=clock.utc,
                actor_id="777",
            )
            task = asyncio.create_task(rt.handle_audit_log_entry(SERVER_ID, entry))
            await asyncio.wait_for(started.wait(), timeout=2.0)
            assert cast(Any, rt)._live_removal_intents.get(SERVER_ID) == 1
            release.set()
            await asyncio.wait_for(task, timeout=2.0)
            assert any(r.key.kind is IncidentKind.BOT_REMOVED for r in rt.tracker.active_records())

    asyncio.run(_run())


def test_pending_quote_targets_ignores_clearing_held_item_left_untouched() -> None:
    from community_watcher.core.incidents import (
        IncidentKey,
        IncidentRecord,
        IncidentState,
        IncidentTracker,
        PollObservation,
        ServerPollObservation,
    )

    tracker = cast(Any, IncidentTracker(offline_after_seconds=240))
    key = IncidentKey(IncidentKind.BOT_OFFLINE, "111", "222")
    rec = IncidentRecord(
        key=key,
        severity=Severity.MEDIUM,
        state=IncidentState.CLEARING,
        first_seen=0.0,
        clearing_since=100.0,
        posted=False,
    )
    tracker._active[key] = rec
    tracker._buffer_open(rec, 0.0)
    bucket = tracker._open_hold[IncidentKind.BOT_OFFLINE]
    bucket.added_this_poll = False
    bucket.first_added_at = 0.0
    observation = PollObservation(
        servers=(ServerPollObservation(server_id="111", bots_online=(), bots_offline=()),)
    )
    needs, keys = tracker.pending_quote_targets(observation, now=1000.0)
    assert needs is False
    assert keys == ()


def test_status_prefetch_runs_unique_urls_concurrently(tmp_path: Path) -> None:
    from community_watcher.core.incidents import (
        IncidentKey,
        IncidentRecord,
        IncidentState,
        PollObservation,
        ServerPollObservation,
    )

    async def _run() -> None:
        clock = _FakeClock()
        cfg = _make_config(
            bot_watch=True,
            offline=True,
            bot_added=False,
            channel_watch=False,
            bots=(
                WatchedBotConfig(
                    user_id=WICK_ID, name="Wick", status_page="https://status.wickbot.com"
                ),
            ),
        )
        started: list[str] = []
        both_started = asyncio.Event()

        async def _status(url: str) -> str | None:
            started.append(url)
            if len(started) >= 2:
                both_started.set()
            await asyncio.wait_for(both_started.wait(), timeout=0.5)
            return "Operational"

        with Store(tmp_path / "prefetch_parallel.db") as store:
            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=FakeDiscordBackend(),
                enqueue_alert=lambda _alert: None,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                status_fetcher=_status,
                settle_delay_seconds=0.0,
            )
            tracker = cast(Any, rt)._tracker
            key = IncidentKey(IncidentKind.BOT_OFFLINE, SERVER_ID, WICK_ID)
            rec = IncidentRecord(
                key=key,
                severity=Severity.MEDIUM,
                state=IncidentState.OPEN,
                first_seen=clock.mono - 300,
                opened_at_utc=clock.utc - dt.timedelta(seconds=300),
                posted=False,
            )
            tracker._active[key] = rec
            tracker._buffer_open(rec, clock.mono - 300)
            tracker._open_hold[IncidentKind.BOT_OFFLINE].added_this_poll = False
            observation = PollObservation(
                servers=(ServerPollObservation(server_id=SERVER_ID, bots_offline=(WICK_ID,)),)
            )
            discord_status, cache = await cast(Any, rt)._prefetch_status_quotes(
                observation, now=clock.mono
            )
            assert discord_status == "Operational"
            assert cache == {"https://status.wickbot.com": "Operational"}

    asyncio.run(_run())


def _announcement(
    channel_id: str,
    *,
    server_id: str = SERVER_ID,
    name: str = "announcements",
    last_message_id: str | None = None,
) -> ChannelSnapshot:
    return ChannelSnapshot(
        channel_id=channel_id,
        server_id=server_id,
        name=name,
        kind=ChannelKind.ANNOUNCEMENT,
        overwrites=(PermissionOverwrite(server_id, "role", allow=VIEW_CHANNEL_BIT, deny=0),),
        last_message_id=last_message_id,
    )


def _channel_message(
    message_id: str,
    *,
    channel_id: str,
    server_id: str = SERVER_ID,
    created_at: dt.datetime,
    author_id: str,
    author_name: str = "",
) -> ChannelMessage:
    return ChannelMessage(
        message_id=message_id,
        channel_id=channel_id,
        server_id=server_id,
        created_at=created_at,
        kind=MessageKind.DEFAULT,
        author_id=author_id,
        author_name=author_name,
    )


def _outbox_payloads(store: Store, destination: str = "test") -> list[str]:
    rows = (
        cast(Any, store)
        ._conn.execute(
            "SELECT payload_json FROM outbox WHERE destination = ? ORDER BY id ASC",
            (destination,),
        )
        .fetchall()
    )
    return [str(row[0]) for row in rows]


def _usual_senders(store: Store, channel_id: str, *, now: dt.datetime | None = None) -> set[str]:
    from community_watcher.store import USUAL_SENDER_RETENTION, format_utc

    query = "SELECT sender_key FROM usual_senders WHERE channel_id = ?"
    params: tuple[object, ...] = (channel_id,)
    if now is not None:
        query += " AND last_post_at > ?"
        params = (channel_id, format_utc(now - USUAL_SENDER_RETENTION))
    rows = cast(Any, store)._conn.execute(query, params).fetchall()
    return {str(row[0]) for row in rows}


def test_first_read_enqueue_failure_rolls_back_state_and_retries_once(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        ch_id = "500000000000000011"
        old_id = "100000000000000010"
        new_id = "100000000000000020"

        class _NoTxLookupBackend(FakeDiscordBackend):
            def __init__(self, store: Store) -> None:
                super().__init__(watcher_user_id=WATCHER_ID)
                self._store = store

            async def fetch_member(self, server_id: str, user_id: str) -> Any:
                assert cast(Any, self._store)._conn.in_transaction is False
                return await super().fetch_member(server_id, user_id)

        guild = _make_guild(include_wick=False)
        guild.channels = [_announcement(ch_id, last_message_id=new_id)]
        guild.channel_history[ch_id] = [
            _channel_message(
                old_id,
                channel_id=ch_id,
                created_at=clock.utc - dt.timedelta(days=2),
                author_id="55",
            ),
            _channel_message(
                new_id,
                channel_id=ch_id,
                created_at=clock.utc - dt.timedelta(hours=1),
                author_id="66",
            ),
        ]
        emitted: list[Alert] = []
        fail = True
        with Store(tmp_path / "first_read_atomic.db") as store:
            backend = _NoTxLookupBackend(store)
            backend.guilds[SERVER_ID] = guild

            def _enqueue(alert: Alert) -> None:
                nonlocal fail
                store.enqueue_outbox("test", alert.title, created_at=clock.utc)
                if fail:
                    fail = False
                    raise RuntimeError("outbox down")
                emitted.append(alert)

            rt = WatcherRuntime(
                config=_make_config(
                    bot_watch=False, offline=False, bot_added=False, channel_watch=True
                ),
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            await rt.run_poll()
            assert fail is False
            assert store.get_channel(ch_id) is None
            assert _usual_senders(store, ch_id) == set()
            assert _outbox_payloads(store) == []
            assert emitted == []

            await rt.run_poll()
            assert len(emitted) == 1
            alert = emitted[0]
            assert alert.severity is Severity.HIGH
            assert alert.mention is True
            assert alert.title == "Unusual sender in #announcements (Test Server)"
            assert alert.lines[0] == "Found when the watcher started watching this channel."
            assert alert.lines[-1] == gateway.UNUSUAL_SENDER_NOTE
            assert (
                alert.links[0].url == f"https://discord.com/channels/{SERVER_ID}/{ch_id}/{new_id}"
            )
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == new_id
            assert _usual_senders(store, ch_id) == {"user:55", "user:66"}
            assert len(_outbox_payloads(store)) == 1

            await rt.run_poll()
            assert len(emitted) == 1
            assert len(_outbox_payloads(store)) == 1

    asyncio.run(_run())


def test_sweep_enqueue_failure_rolls_back_state_and_retries_once(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        ch_id = "500000000000000012"
        old_id = "100000000000000100"
        usual_msg_id = "100000000000000200"
        unusual_msg_id = "100000000000000201"
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(include_wick=False)
        guild.channels = [_announcement(ch_id, last_message_id=unusual_msg_id)]
        guild.channel_history[ch_id] = [
            _channel_message(usual_msg_id, channel_id=ch_id, created_at=clock.utc, author_id="111"),
            _channel_message(
                unusual_msg_id, channel_id=ch_id, created_at=clock.utc, author_id="222"
            ),
        ]
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        fail = True
        with Store(tmp_path / "sweep_atomic.db") as store:
            store.upsert_channel(
                ch_id, SERVER_ID, old_id, first_watched_at=clock.utc - dt.timedelta(days=1)
            )
            store.upsert_usual_sender(ch_id, "user:111", clock.utc - dt.timedelta(days=182))

            def _enqueue(alert: Alert) -> None:
                nonlocal fail
                store.enqueue_outbox("test", alert.title, created_at=clock.utc)
                if fail:
                    fail = False
                    raise RuntimeError("outbox down")
                emitted.append(alert)

            rt = WatcherRuntime(
                config=_make_config(
                    bot_watch=False, offline=False, bot_added=False, channel_watch=True
                ),
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            await rt.run_poll()
            assert fail is False
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == old_id
            assert _usual_senders(store, ch_id, now=clock.utc) == {"user:111"}
            assert _usual_senders(store, ch_id, now=clock.utc + dt.timedelta(days=2)) == set()
            assert _outbox_payloads(store) == []
            assert emitted == []

            await rt.run_poll()
            assert len(emitted) == 1
            assert emitted[0].links[0].url.endswith(f"/{ch_id}/{unusual_msg_id}")
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == unusual_msg_id
            assert _usual_senders(store, ch_id, now=clock.utc) == {"user:111", "user:222"}
            assert _usual_senders(store, ch_id, now=clock.utc + dt.timedelta(days=2)) == {
                "user:111",
                "user:222",
            }
            assert len(_outbox_payloads(store)) == 1

            await rt.run_poll()
            assert len(emitted) == 1
            assert len(_outbox_payloads(store)) == 1

    asyncio.run(_run())


def test_live_enqueue_failure_rolls_back_state_and_next_poll_retries_once(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        ch_id = "500000000000000013"
        old_id = "100000000000000300"
        msg_id = "100000000000000301"
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(include_wick=False)
        guild.channels = [_announcement(ch_id, last_message_id=msg_id)]
        guild.channel_history[ch_id] = [
            _channel_message(msg_id, channel_id=ch_id, created_at=clock.utc, author_id="333")
        ]
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        fail = True
        with Store(tmp_path / "live_atomic.db") as store:
            store.upsert_channel(
                ch_id, SERVER_ID, old_id, first_watched_at=clock.utc - dt.timedelta(days=1)
            )

            def _enqueue(alert: Alert) -> None:
                nonlocal fail
                store.enqueue_outbox("test", alert.title, created_at=clock.utc)
                if fail:
                    fail = False
                    raise RuntimeError("outbox down")
                emitted.append(alert)

            rt = WatcherRuntime(
                config=_make_config(
                    bot_watch=False, offline=False, bot_added=False, channel_watch=True
                ),
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            cast(Any, rt)._readable_channel_ids[SERVER_ID] = {ch_id}
            msg = _channel_message(msg_id, channel_id=ch_id, created_at=clock.utc, author_id="333")
            with pytest.raises(RuntimeError, match="outbox down"):
                await rt.handle_live_message(msg)
            assert fail is False
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == old_id
            assert _usual_senders(store, ch_id) == set()
            assert _outbox_payloads(store) == []
            assert emitted == []

            await rt.run_poll()
            assert len(emitted) == 1
            assert emitted[0].links[0].url.endswith(f"/{ch_id}/{msg_id}")
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == msg_id
            assert _usual_senders(store, ch_id) == {"user:333"}
            assert len(_outbox_payloads(store)) == 1

            await rt.run_poll()
            assert len(emitted) == 1
            assert len(_outbox_payloads(store)) == 1

    asyncio.run(_run())


def test_cancellation_during_member_lookup_leaves_state_unchanged_and_retries_once(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        ch_id = "500000000000000014"
        msg_id = "100000000000000400"
        sender_id = "66"

        class _BlockingLookupBackend(FakeDiscordBackend):
            def __init__(self) -> None:
                super().__init__(watcher_user_id=WATCHER_ID)
                self.lookup_started = asyncio.Event()
                self.release_lookup = asyncio.Event()
                self.blocked_uid: str | None = sender_id

            async def fetch_member(self, server_id: str, user_id: str) -> Any:
                if user_id == self.blocked_uid:
                    self.lookup_started.set()
                    await self.release_lookup.wait()
                return await super().fetch_member(server_id, user_id)

        backend = _BlockingLookupBackend()
        guild = _make_guild(include_wick=False)
        guild.channels = [_announcement(ch_id, last_message_id=msg_id)]
        guild.channel_history[ch_id] = [
            _channel_message(
                msg_id,
                channel_id=ch_id,
                created_at=clock.utc - dt.timedelta(hours=1),
                author_id=sender_id,
            )
        ]
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        with Store(tmp_path / "cancel_lookup.db") as store:

            def _enqueue(alert: Alert) -> None:
                store.enqueue_outbox("test", alert.title, created_at=clock.utc)
                emitted.append(alert)

            rt = WatcherRuntime(
                config=_make_config(
                    bot_watch=False, offline=False, bot_added=False, channel_watch=True
                ),
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            task = asyncio.create_task(rt.run_poll())
            await asyncio.wait_for(backend.lookup_started.wait(), timeout=2.0)
            task.cancel()
            results = await asyncio.gather(task, return_exceptions=True)
            assert isinstance(results[0], asyncio.CancelledError)
            assert store.get_channel(ch_id) is None
            assert _usual_senders(store, ch_id) == set()
            assert _outbox_payloads(store) == []
            assert emitted == []

            backend.blocked_uid = None
            backend.release_lookup.set()
            await rt.run_poll()
            assert len(emitted) == 1
            assert emitted[0].links[0].url.endswith(f"/{ch_id}/{msg_id}")
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == msg_id
            assert _usual_senders(store, ch_id) == {"user:66"}
            assert len(_outbox_payloads(store)) == 1

            await rt.run_poll()
            assert len(emitted) == 1
            assert len(_outbox_payloads(store)) == 1

    asyncio.run(_run())


def test_live_cancellation_during_member_lookup_requires_sweep(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        ch_id = "500000000000000015"
        old_id = "100000000000000500"
        msg_id = "100000000000000501"
        sender_id = "444"

        class _BlockingLookupBackend(FakeDiscordBackend):
            def __init__(self) -> None:
                super().__init__(watcher_user_id=WATCHER_ID)
                self.lookup_started = asyncio.Event()
                self.release_lookup = asyncio.Event()
                self.blocked_uid: str | None = sender_id

            async def fetch_member(self, server_id: str, user_id: str) -> Any:
                if user_id == self.blocked_uid:
                    self.lookup_started.set()
                    await self.release_lookup.wait()
                return await super().fetch_member(server_id, user_id)

        backend = _BlockingLookupBackend()
        guild = _make_guild(include_wick=False)
        guild.channels = [_announcement(ch_id, last_message_id=msg_id)]
        msg = _channel_message(msg_id, channel_id=ch_id, created_at=clock.utc, author_id=sender_id)
        guild.channel_history[ch_id] = [msg]
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        with Store(tmp_path / "live_cancel_lookup.db") as store:
            store.upsert_channel(
                ch_id, SERVER_ID, old_id, first_watched_at=clock.utc - dt.timedelta(days=1)
            )

            def _enqueue(alert: Alert) -> None:
                store.enqueue_outbox("test", alert.title, created_at=clock.utc)
                emitted.append(alert)

            rt = WatcherRuntime(
                config=_make_config(
                    bot_watch=False, offline=False, bot_added=False, channel_watch=True
                ),
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            cast(Any, rt)._readable_channel_ids[SERVER_ID] = {ch_id}
            task = asyncio.create_task(rt.handle_live_message(msg))
            await asyncio.wait_for(backend.lookup_started.wait(), timeout=2.0)
            task.cancel()
            results = await asyncio.gather(task, return_exceptions=True)
            assert isinstance(results[0], asyncio.CancelledError)
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == old_id
            assert _usual_senders(store, ch_id) == set()
            assert _outbox_payloads(store) == []
            assert emitted == []

            backend.blocked_uid = None
            backend.release_lookup.set()
            # A resend while the channel still needs a sweep must not advance the watermark.
            await rt.handle_live_message(msg)
            assert emitted == []
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == old_id

            await rt.run_poll()
            assert len(emitted) == 1
            assert emitted[0].links[0].url.endswith(f"/{ch_id}/{msg_id}")
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == msg_id
            assert _usual_senders(store, ch_id) == {"user:444"}
            assert len(_outbox_payloads(store)) == 1

    asyncio.run(_run())


def test_live_failure_then_later_live_message_retries_on_sweep(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        ch_id = "500000000000000016"
        old_id = "100000000000000600"
        m1_id = "100000000000000601"
        m2_id = "100000000000000602"
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(include_wick=False)
        guild.channels = [_announcement(ch_id, last_message_id=m2_id)]
        m1 = _channel_message(m1_id, channel_id=ch_id, created_at=clock.utc, author_id="555")
        m2 = _channel_message(m2_id, channel_id=ch_id, created_at=clock.utc, author_id="666")
        guild.channel_history[ch_id] = [m1, m2]
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        fail = True
        with Store(tmp_path / "live_pending.db") as store:
            store.upsert_channel(
                ch_id, SERVER_ID, old_id, first_watched_at=clock.utc - dt.timedelta(days=1)
            )

            def _enqueue(alert: Alert) -> None:
                nonlocal fail
                store.enqueue_outbox("test", alert.title, created_at=clock.utc)
                if fail:
                    fail = False
                    raise RuntimeError("outbox down")
                emitted.append(alert)

            rt = WatcherRuntime(
                config=_make_config(
                    bot_watch=False, offline=False, bot_added=False, channel_watch=True
                ),
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            cast(Any, rt)._readable_channel_ids[SERVER_ID] = {ch_id}
            with pytest.raises(RuntimeError, match="outbox down"):
                await rt.handle_live_message(m1)
            assert cast(Any, rt)._poll_wake.is_set()
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == old_id
            assert _usual_senders(store, ch_id) == set()
            assert _outbox_payloads(store) == []
            assert emitted == []

            await rt.handle_live_message(m2)
            assert emitted == []
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == old_id

            await rt.run_poll()
            assert len(emitted) == 2
            urls = {alert.links[0].url for alert in emitted}
            assert any(url.endswith(f"/{ch_id}/{m1_id}") for url in urls)
            assert any(url.endswith(f"/{ch_id}/{m2_id}") for url in urls)
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == m2_id
            assert _usual_senders(store, ch_id) == {"user:555", "user:666"}
            assert len(_outbox_payloads(store)) == 2

            await rt.run_poll()
            assert len(emitted) == 2
            assert len(_outbox_payloads(store)) == 2

    asyncio.run(_run())


def test_live_failure_with_lock_waiter_retries_both_on_sweep(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        ch_id = "500000000000000017"
        old_id = "100000000000000700"
        m1_id = "100000000000000701"
        m2_id = "100000000000000702"
        sender1 = "555"
        sender2 = "666"

        class _BlockingLookupBackend(FakeDiscordBackend):
            def __init__(self) -> None:
                super().__init__(watcher_user_id=WATCHER_ID)
                self.lookup_started = asyncio.Event()
                self.release_lookup = asyncio.Event()
                self.blocked_uid: str | None = sender1

            async def fetch_member(self, server_id: str, user_id: str) -> Any:
                if user_id == self.blocked_uid:
                    self.lookup_started.set()
                    await self.release_lookup.wait()
                return await super().fetch_member(server_id, user_id)

        backend = _BlockingLookupBackend()
        guild = _make_guild(include_wick=False)
        guild.channels = [_announcement(ch_id, last_message_id=m2_id)]
        m1 = _channel_message(m1_id, channel_id=ch_id, created_at=clock.utc, author_id=sender1)
        m2 = _channel_message(m2_id, channel_id=ch_id, created_at=clock.utc, author_id=sender2)
        guild.channel_history[ch_id] = [m1, m2]
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        failed_m1 = False
        with Store(tmp_path / "live_lock_waiter.db") as store:
            store.upsert_channel(
                ch_id, SERVER_ID, old_id, first_watched_at=clock.utc - dt.timedelta(days=1)
            )

            def _enqueue(alert: Alert) -> None:
                nonlocal failed_m1
                store.enqueue_outbox("test", alert.title, created_at=clock.utc)
                url = alert.links[0].url
                if url.endswith(f"/{ch_id}/{m1_id}") and not failed_m1:
                    failed_m1 = True
                    raise RuntimeError("outbox down")
                emitted.append(alert)

            rt = WatcherRuntime(
                config=_make_config(
                    bot_watch=False, offline=False, bot_added=False, channel_watch=True
                ),
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            cast(Any, rt)._readable_channel_ids[SERVER_ID] = {ch_id}
            task1 = asyncio.create_task(rt.handle_live_message(m1))
            await asyncio.wait_for(backend.lookup_started.wait(), timeout=2.0)
            task2 = asyncio.create_task(rt.handle_live_message(m2))
            await asyncio.sleep(0.02)
            backend.blocked_uid = None
            backend.release_lookup.set()
            results = await asyncio.gather(task1, task2, return_exceptions=True)
            assert isinstance(results[0], RuntimeError)
            assert results[1] is None
            assert emitted == []
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == old_id

            await rt.run_poll()
            assert len(emitted) == 2
            urls = {alert.links[0].url for alert in emitted}
            assert any(url.endswith(f"/{ch_id}/{m1_id}") for url in urls)
            assert any(url.endswith(f"/{ch_id}/{m2_id}") for url in urls)
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == m2_id
            assert _usual_senders(store, ch_id) == {"user:555", "user:666"}

    asyncio.run(_run())


def test_failed_member_lookup_still_alerts_after_atomic_retry(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        ch_id = "500000000000000018"
        msg_id = "100000000000000800"
        sender_id = "66"
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(include_wick=False)
        guild.rest_member_raise = True
        guild.channels = [_announcement(ch_id, last_message_id=msg_id)]
        guild.channel_history[ch_id] = [
            _channel_message(
                msg_id,
                channel_id=ch_id,
                created_at=clock.utc - dt.timedelta(hours=1),
                author_id=sender_id,
            )
        ]
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        fail = True
        with Store(tmp_path / "failed_lookup_retry.db") as store:

            def _enqueue(alert: Alert) -> None:
                nonlocal fail
                store.enqueue_outbox("test", alert.title, created_at=clock.utc)
                if fail:
                    fail = False
                    raise RuntimeError("outbox down")
                emitted.append(alert)

            rt = WatcherRuntime(
                config=_make_config(
                    bot_watch=False, offline=False, bot_added=False, channel_watch=True
                ),
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            await rt.run_poll()
            assert fail is False
            assert store.get_channel(ch_id) is None
            assert _usual_senders(store, ch_id) == set()
            assert _outbox_payloads(store) == []
            assert emitted == []

            await rt.run_poll()
            assert len(emitted) == 1
            assert any("member details unavailable" in line for line in emitted[0].lines)
            assert backend.rest_member_calls.count((SERVER_ID, sender_id)) >= 2
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == msg_id
            assert _usual_senders(store, ch_id) == {"user:66"}
            assert len(_outbox_payloads(store)) == 1

            await rt.run_poll()
            assert len(emitted) == 1
            assert len(_outbox_payloads(store)) == 1

    asyncio.run(_run())


def test_channel_alert_enqueue_failure_spares_other_channels_servers_and_heartbeat(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    async def _run() -> None:
        caplog.set_level("WARNING", logger="community_watcher")
        clock = _FakeClock()
        other_id = "222000000000000011"
        ch1 = "500000000000000021"
        ch2 = "500000000000000022"
        ch3 = "500000000000000023"
        msg1 = "100000000000000901"
        msg2 = "100000000000000902"
        msg3 = "100000000000000903"
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)

        guild1 = _make_guild(include_wick=False)
        guild1.channels = [
            _announcement(ch1, name="fail-ch", last_message_id=msg1),
            _announcement(ch2, name="ok-ch", last_message_id=msg2),
        ]
        guild1.channel_history[ch1] = [
            _channel_message(
                msg1,
                channel_id=ch1,
                created_at=clock.utc - dt.timedelta(hours=1),
                author_id="701",
            )
        ]
        guild1.channel_history[ch2] = [
            _channel_message(
                msg2,
                channel_id=ch2,
                created_at=clock.utc - dt.timedelta(hours=1),
                author_id="702",
            )
        ]
        backend.guilds[SERVER_ID] = guild1

        guild2 = _make_guild(include_wick=False)
        watcher_role = guild2.self_member.role_ids[0]
        guild2.guild_id = other_id
        guild2.name = "Other Server"
        guild2.everyone_role_id = other_id
        guild2.role_permissions = {
            other_id: VIEW_CHANNEL_BIT | SEND_MESSAGES_BIT | READ_MESSAGE_HISTORY_BIT,
            watcher_role: VIEW_AUDIT_LOG_BIT | VIEW_CHANNEL_BIT | READ_MESSAGE_HISTORY_BIT,
        }
        guild2.channels = [
            _announcement(ch3, server_id=other_id, name="other-ch", last_message_id=msg3)
        ]
        guild2.channel_history[ch3] = [
            _channel_message(
                msg3,
                channel_id=ch3,
                server_id=other_id,
                created_at=clock.utc - dt.timedelta(hours=1),
                author_id="703",
            )
        ]
        backend.guilds[other_id] = guild2

        base_cfg = _make_config(bot_watch=False, offline=False, bot_added=False, channel_watch=True)
        cfg = replace(
            base_cfg,
            servers=(base_cfg.servers[0], replace(base_cfg.servers[0], id=other_id)),
        )
        emitted: list[Alert] = []
        failed_ch1 = False
        heartbeats: list[None] = []

        async def _heartbeat() -> None:
            heartbeats.append(None)

        with Store(tmp_path / "channel_isolation.db") as store:

            def _enqueue(alert: Alert) -> None:
                nonlocal failed_ch1
                url = alert.links[0].url
                store.enqueue_outbox("test", alert.title, created_at=clock.utc)
                if f"/{SERVER_ID}/{ch1}/" in url and not failed_ch1:
                    failed_ch1 = True
                    raise RuntimeError("outbox down")
                emitted.append(alert)

            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                on_poll_complete=_heartbeat,
                settle_delay_seconds=0.0,
            )
            await rt.run_poll()
            assert failed_ch1 is True
            assert len(heartbeats) == 1
            assert len(emitted) == 2
            urls = [alert.links[0].url for alert in emitted]
            assert all(ch1 not in url for url in urls)
            assert any(f"/{SERVER_ID}/{ch2}/" in url for url in urls)
            assert any(f"/{other_id}/{ch3}/" in url for url in urls)
            assert len(_outbox_payloads(store)) == 2
            assert store.get_channel(ch1) is None
            assert store.get_channel(ch2) is not None
            assert store.get_channel(ch3) is not None
            assert [
                rec
                for rec in rt.tracker.active_records()
                if rec.key.kind is IncidentKind.CHANNEL_UNWATCHABLE
            ] == []
            messages = [rec.getMessage() for rec in caplog.records]
            assert not any("Channel read error" in message for message in messages)
            assert not any(message.startswith("channel_read") for message in messages)
            assert any(
                f"channel_alert_enqueue server={SERVER_ID} channel={ch1}" in message
                for message in messages
            )

            await rt.run_poll()
            assert len(heartbeats) == 2
            assert len(emitted) == 3
            assert any(f"/{SERVER_ID}/{ch1}/" in alert.links[0].url for alert in emitted)
            row = store.get_channel(ch1)
            assert row is not None and row.watermark == msg1
            assert store.get_channel(ch2) is not None
            assert store.get_channel(ch3) is not None
            assert len(_outbox_payloads(store)) == 3

    asyncio.run(_run())


def test_failed_sweep_blocks_live_until_poll_retries(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        ch_id = "500000000000000024"
        old_id = "100000000000001000"
        missed_id = "100000000000001001"
        live_id = "100000000000001002"
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(include_wick=False)
        guild.channels = [_announcement(ch_id, last_message_id=missed_id)]
        missed = _channel_message(
            missed_id, channel_id=ch_id, created_at=clock.utc, author_id="222"
        )
        live = _channel_message(
            live_id,
            channel_id=ch_id,
            created_at=clock.utc + dt.timedelta(seconds=1),
            author_id="333",
        )
        guild.channel_history[ch_id] = [missed]
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        fail = True
        with Store(tmp_path / "failed_sweep_live.db") as store:
            store.upsert_channel(
                ch_id, SERVER_ID, old_id, first_watched_at=clock.utc - dt.timedelta(days=1)
            )

            def _enqueue(alert: Alert) -> None:
                nonlocal fail
                store.enqueue_outbox("test", alert.title, created_at=clock.utc)
                if fail:
                    fail = False
                    raise RuntimeError("outbox down")
                emitted.append(alert)

            rt = WatcherRuntime(
                config=_make_config(
                    bot_watch=False, offline=False, bot_added=False, channel_watch=True
                ),
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            await rt.run_poll()
            assert fail is False
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == old_id
            assert _usual_senders(store, ch_id) == set()
            assert _outbox_payloads(store) == []
            assert emitted == []
            # No special readable-cache exclusion: needs-sweep blocks live instead.
            assert ch_id in cast(Any, rt)._readable_channel_ids.get(SERVER_ID, set())
            assert [
                rec
                for rec in rt.tracker.active_records()
                if rec.key.kind is IncidentKind.CHANNEL_UNWATCHABLE and rec.key.target_id == ch_id
            ] == []

            guild.channel_history[ch_id].append(live)
            await rt.handle_live_message(live)
            assert emitted == []
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == old_id

            await rt.run_poll()
            assert len(emitted) == 2
            message_ids = [alert.links[0].url.rsplit("/", 1)[-1] for alert in emitted]
            assert sorted(message_ids) == [missed_id, live_id]
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == live_id
            assert _usual_senders(store, ch_id) == {"user:222", "user:333"}
            assert len(_outbox_payloads(store)) == 2

            await rt.run_poll()
            assert len(emitted) == 2
            assert len(_outbox_payloads(store)) == 2

            # The successful sweep lets live alerts through again, without another poll.
            later = _channel_message(
                "100000000000001003", channel_id=ch_id, created_at=clock.utc, author_id="444"
            )
            await rt.handle_live_message(later)
            assert len(emitted) == 3
            assert emitted[2].links[0].url.endswith("/100000000000001003")

    asyncio.run(_run())


def test_stale_poll_does_not_repopulate_readables_after_disconnect(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        ch_id = "500000000000000025"
        old_id = "100000000000001100"
        missed_id = "100000000000001101"
        live_id = "100000000000001102"

        class _BlockingSweepBackend(FakeDiscordBackend):
            def __init__(self) -> None:
                super().__init__(watcher_user_id=WATCHER_ID)
                self.fetch_started = asyncio.Event()
                self.release_fetch = asyncio.Event()
                self.block_once = True

            async def fetch_channel_messages_after(
                self,
                server_id: str,
                channel_id: str,
                *,
                after_id: str,
            ) -> list[ChannelMessage]:
                if self.block_once:
                    self.block_once = False
                    self.fetch_started.set()
                    await self.release_fetch.wait()
                return await super().fetch_channel_messages_after(
                    server_id, channel_id, after_id=after_id
                )

        backend = _BlockingSweepBackend()
        guild = _make_guild(include_wick=False)
        guild.channels = [_announcement(ch_id, last_message_id=missed_id)]
        guild.channel_history[ch_id] = []
        backend.guilds[SERVER_ID] = guild
        cfg = _make_config(bot_watch=False, offline=False, bot_added=False, channel_watch=True)
        emitted: list[Alert] = []
        with Store(tmp_path / "stale_readables.db") as store:
            store.upsert_channel(
                ch_id, SERVER_ID, old_id, first_watched_at=clock.utc - dt.timedelta(days=1)
            )

            def _enqueue(alert: Alert) -> None:
                store.enqueue_outbox("test", alert.title, created_at=clock.utc)
                emitted.append(alert)

            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            client = DiscordPyClient(config=cfg)
            client.runtime = rt
            try:
                poll_task = asyncio.create_task(rt.run_poll())
                await asyncio.wait_for(backend.fetch_started.wait(), timeout=2.0)
                await DiscordPyClient.on_disconnect(client)
                backend.release_fetch.set()
                posts = await asyncio.wait_for(poll_task, timeout=2.0)
                assert posts == []
                assert ch_id not in cast(Any, rt)._readable_channel_ids.get(SERVER_ID, set())
            finally:
                await client.close()

            rt.note_gateway_state_change()
            missed = _channel_message(
                missed_id, channel_id=ch_id, created_at=clock.utc, author_id="222"
            )
            live = _channel_message(
                live_id,
                channel_id=ch_id,
                created_at=clock.utc + dt.timedelta(seconds=1),
                author_id="333",
            )
            guild.channel_history[ch_id] = [missed, live]
            await rt.handle_live_message(live)
            assert emitted == []
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == old_id

            await rt.run_poll()
            assert len(emitted) == 2
            message_ids = [alert.links[0].url.rsplit("/", 1)[-1] for alert in emitted]
            assert sorted(message_ids) == [missed_id, live_id]
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == live_id
            assert _usual_senders(store, ch_id) == {"user:222", "user:333"}
            assert len(_outbox_payloads(store)) == 2

    asyncio.run(_run())


@pytest.mark.parametrize("when", ["waiting_on_lock", "later_channel"])
def test_live_during_failed_sweep_waits_for_poll_retry(tmp_path: Path, when: str) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        ch_a = "500000000000000026"
        ch_b = "500000000000000027"
        old_id = "100000000000001200"
        m0_id = "100000000000001201"
        m1_id = "100000000000001202"
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(include_wick=False)
        guild.channels = [
            _announcement(ch_a, last_message_id=m0_id),
            _announcement(ch_b, name="second", last_message_id=old_id),
        ]
        m0 = _channel_message(m0_id, channel_id=ch_a, created_at=clock.utc, author_id="222")
        m1 = _channel_message(
            m1_id,
            channel_id=ch_a,
            created_at=clock.utc + dt.timedelta(seconds=1),
            author_id="333",
        )
        guild.channel_history[ch_a] = [m0]
        guild.channel_history[ch_b] = []
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        fail = True
        live_tasks: list[asyncio.Task[None]] = []
        rt_box: dict[str, WatcherRuntime] = {}
        orig_fetch_member = backend.fetch_member
        orig_fetch_after = backend.fetch_channel_messages_after

        async def _fetch_member(server_id: str, user_id: str) -> Any:
            if when == "waiting_on_lock" and not live_tasks:
                live_tasks.append(asyncio.create_task(rt_box["rt"].handle_live_message(m1)))
                await asyncio.sleep(0.01)
            return await orig_fetch_member(server_id, user_id)

        async def _fetch_after(
            server_id: str, channel_id: str, *, after_id: str
        ) -> list[ChannelMessage]:
            if when == "later_channel" and channel_id == ch_b and not live_tasks:
                live_tasks.append(asyncio.create_task(rt_box["rt"].handle_live_message(m1)))
                await asyncio.sleep(0.01)
            return await orig_fetch_after(server_id, channel_id, after_id=after_id)

        with Store(tmp_path / f"failed_sweep_{when}.db") as store:
            for ch_id in (ch_a, ch_b):
                store.upsert_channel(
                    ch_id, SERVER_ID, old_id, first_watched_at=clock.utc - dt.timedelta(days=1)
                )

            def _enqueue(alert: Alert) -> None:
                nonlocal fail
                if fail:
                    fail = False
                    raise RuntimeError("outbox down")
                emitted.append(alert)

            rt = WatcherRuntime(
                config=_make_config(
                    bot_watch=False, offline=False, bot_added=False, channel_watch=True
                ),
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            rt_box["rt"] = rt
            cast(Any, backend).fetch_member = _fetch_member
            cast(Any, backend).fetch_channel_messages_after = _fetch_after
            cast(Any, rt)._readable_channel_ids[SERVER_ID] = {ch_a, ch_b}
            await rt.run_poll()
            assert fail is False
            assert len(live_tasks) == 1
            await live_tasks[0]
            assert emitted == []
            row = store.get_channel(ch_a)
            assert row is not None and row.watermark == old_id

            guild.channel_history[ch_a] = [m0, m1]
            await rt.run_poll()
            assert len(emitted) == 2
            message_ids = [alert.links[0].url.rsplit("/", 1)[-1] for alert in emitted]
            assert sorted(message_ids) == [m0_id, m1_id]
            row = store.get_channel(ch_a)
            assert row is not None and row.watermark == m1_id
            assert _usual_senders(store, ch_a) == {"user:222", "user:333"}

            await rt.run_poll()
            assert len(emitted) == 2

    asyncio.run(_run())


def test_config_aborted_sweep_blocks_live_until_poll_retries(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        ch_id = "500000000000000028"
        old_id = "100000000000001300"
        missed_id = "100000000000001301"
        live_id = "100000000000001302"

        class _BlockingSweepBackend(FakeDiscordBackend):
            def __init__(self) -> None:
                super().__init__(watcher_user_id=WATCHER_ID)
                self.fetch_started = asyncio.Event()
                self.release_fetch = asyncio.Event()
                self.block_once = True

            async def fetch_channel_messages_after(
                self,
                server_id: str,
                channel_id: str,
                *,
                after_id: str,
            ) -> list[ChannelMessage]:
                if self.block_once:
                    self.block_once = False
                    self.fetch_started.set()
                    await self.release_fetch.wait()
                return await super().fetch_channel_messages_after(
                    server_id, channel_id, after_id=after_id
                )

        backend = _BlockingSweepBackend()
        guild = _make_guild(include_wick=False)
        guild.channels = [_announcement(ch_id, last_message_id=missed_id)]
        guild.channel_history[ch_id] = []
        backend.guilds[SERVER_ID] = guild
        cfg = _make_config(bot_watch=False, offline=False, bot_added=False, channel_watch=True)
        emitted: list[Alert] = []
        with Store(tmp_path / "config_aborted_sweep.db") as store:
            store.upsert_channel(
                ch_id, SERVER_ID, old_id, first_watched_at=clock.utc - dt.timedelta(days=1)
            )

            def _enqueue(alert: Alert) -> None:
                store.enqueue_outbox("test", alert.title, created_at=clock.utc)
                emitted.append(alert)

            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            cast(Any, rt)._readable_channel_ids[SERVER_ID] = {ch_id}
            poll_task = asyncio.create_task(rt.run_poll())
            await asyncio.wait_for(backend.fetch_started.wait(), timeout=2.0)
            rt.update_config(cfg)
            backend.release_fetch.set()
            posts = await asyncio.wait_for(poll_task, timeout=2.0)
            assert posts == []
            assert ch_id in cast(Any, rt)._readable_channel_ids.get(SERVER_ID, set())

            missed = _channel_message(
                missed_id, channel_id=ch_id, created_at=clock.utc, author_id="222"
            )
            live = _channel_message(
                live_id,
                channel_id=ch_id,
                created_at=clock.utc + dt.timedelta(seconds=1),
                author_id="333",
            )
            guild.channel_history[ch_id] = [missed, live]
            await rt.handle_live_message(live)
            assert emitted == []
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == old_id

            await rt.run_poll()
            assert len(emitted) == 2
            message_ids = [alert.links[0].url.rsplit("/", 1)[-1] for alert in emitted]
            assert sorted(message_ids) == [missed_id, live_id]
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == live_id
            assert _usual_senders(store, ch_id) == {"user:222", "user:333"}
            assert len(_outbox_payloads(store)) == 2

    asyncio.run(_run())


def test_live_cancellation_while_waiting_for_lock_forces_sweep(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        ch_id = "500000000000000029"
        old_id = "100000000000001400"
        m1_id = "100000000000001401"
        m2_id = "100000000000001402"
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(include_wick=False)
        guild.channels = [_announcement(ch_id, last_message_id=m2_id)]
        m1 = _channel_message(m1_id, channel_id=ch_id, created_at=clock.utc, author_id="444")
        m2 = _channel_message(
            m2_id,
            channel_id=ch_id,
            created_at=clock.utc + dt.timedelta(seconds=1),
            author_id="555",
        )
        guild.channel_history[ch_id] = [m1, m2]
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        with Store(tmp_path / "cancel_lock_wait.db") as store:
            store.upsert_channel(
                ch_id, SERVER_ID, old_id, first_watched_at=clock.utc - dt.timedelta(days=1)
            )

            def _enqueue(alert: Alert) -> None:
                store.enqueue_outbox("test", alert.title, created_at=clock.utc)
                emitted.append(alert)

            rt = WatcherRuntime(
                config=_make_config(
                    bot_watch=False, offline=False, bot_added=False, channel_watch=True
                ),
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            cast(Any, rt)._readable_channel_ids[SERVER_ID] = {ch_id}
            lock = cast(Any, rt)._channel_watcher.lock_for(ch_id)
            await lock.acquire()
            try:
                task = asyncio.create_task(rt.handle_live_message(m1))
                await asyncio.sleep(0.01)
                assert not task.done()
                task.cancel()
                results = await asyncio.gather(task, return_exceptions=True)
                assert isinstance(results[0], asyncio.CancelledError)
            finally:
                lock.release()
            assert emitted == []
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == old_id

            await rt.handle_live_message(m2)
            assert emitted == []
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == old_id

            await rt.run_poll()
            assert len(emitted) == 2
            message_ids = [alert.links[0].url.rsplit("/", 1)[-1] for alert in emitted]
            assert sorted(message_ids) == [m1_id, m2_id]
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == m2_id
            assert _usual_senders(store, ch_id) == {"user:444", "user:555"}
            assert len(_outbox_payloads(store)) == 2

    asyncio.run(_run())


def test_member_lookup_timeout_falls_back_and_does_not_block_poll_or_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _run() -> None:
        monkeypatch.setattr(gateway, "MEMBER_LOOKUP_TIMEOUT_SECONDS", 0.05, raising=False)
        clock = _FakeClock()
        ch_id = "500000000000000030"
        old_id = "100000000000001500"
        msg1_id = "100000000000001501"
        msg2_id = "100000000000001502"
        sender1 = "777"
        sender2 = "778"

        class _HungLookupBackend(FakeDiscordBackend):
            def __init__(self) -> None:
                super().__init__(watcher_user_id=WATCHER_ID)
                self.never = asyncio.Event()
                self.blocked = {sender1, sender2}

            async def fetch_member(self, server_id: str, user_id: str) -> Any:
                if user_id in self.blocked:
                    await self.never.wait()
                return await super().fetch_member(server_id, user_id)

        backend = _HungLookupBackend()
        guild = _make_guild(include_wick=False)
        guild.channels = [_announcement(ch_id, last_message_id=msg2_id)]
        msg1 = _channel_message(msg1_id, channel_id=ch_id, created_at=clock.utc, author_id=sender1)
        msg2 = _channel_message(
            msg2_id,
            channel_id=ch_id,
            created_at=clock.utc + dt.timedelta(seconds=1),
            author_id=sender2,
        )
        guild.channel_history[ch_id] = [msg1]
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        heartbeats: list[None] = []

        async def _heartbeat() -> None:
            heartbeats.append(None)

        with Store(tmp_path / "lookup_timeout.db") as store:
            store.upsert_channel(
                ch_id, SERVER_ID, old_id, first_watched_at=clock.utc - dt.timedelta(days=1)
            )

            def _enqueue(alert: Alert) -> None:
                store.enqueue_outbox("test", alert.title, created_at=clock.utc)
                emitted.append(alert)

            rt = WatcherRuntime(
                config=_make_config(
                    bot_watch=False, offline=False, bot_added=False, channel_watch=True
                ),
                store=store,
                backend=backend,
                enqueue_alert=_enqueue,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                on_poll_complete=_heartbeat,
                settle_delay_seconds=0.0,
            )
            cast(Any, rt)._readable_channel_ids[SERVER_ID] = {ch_id}
            await asyncio.wait_for(rt.run_poll(), timeout=1.5)
            assert len(heartbeats) == 1
            assert len(emitted) == 1
            assert any("member details unavailable" in line for line in emitted[0].lines)
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == msg1_id
            assert len(_outbox_payloads(store)) == 1

            await asyncio.wait_for(rt.handle_live_message(msg2), timeout=1.5)
            assert len(emitted) == 2
            assert any("member details unavailable" in line for line in emitted[1].lines)
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == msg2_id
            assert len(_outbox_payloads(store)) == 2

    asyncio.run(_run())


def test_catchup_inside_poll_does_not_drop_another_bot_removal_found_same_poll(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend()
        guild = _make_guild(include_wick=False)
        entry_ts = clock.utc - dt.timedelta(minutes=1)
        guild.audit_log = [
            AuditEntry(
                entry_id=utc_to_snowflake(entry_ts),
                action="kick",
                target_id=WICK_ID,
                target_name="Wick",
                actor_id="777000000000000001",
                actor_name="Mod",
                created_at=entry_ts,
            )
        ]
        backend.guilds[SERVER_ID] = guild
        cfg = _make_config(
            bot_watch=True,
            offline=False,
            bot_added=False,
            channel_watch=False,
            bots=(
                WatchedBotConfig(user_id=WICK_ID, name="Wick", preset_key="wick"),
                WatchedBotConfig(user_id=BEEMO_ID, name="Beemo", preset_key="beemo"),
            ),
        )
        emitted: list[Alert] = []
        with Store(tmp_path / "catchup_in_poll.db") as store:
            rt = WatcherRuntime(
                config=cfg,
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            rt.mark_catchup_pending((SERVER_ID,))
            await rt.run_poll()
            titles = [alert.title for alert in emitted]
            assert any("Wick" in title for title in titles)
            assert any("Beemo" in title for title in titles)

    asyncio.run(_run())


@pytest.mark.parametrize("change", ["none", "restart", "channel", "role", "own_roles"])
def test_message_left_unread_during_a_poll_is_checked_once_by_a_later_sweep(
    tmp_path: Path, change: str
) -> None:
    """A poll sweeps channel after channel, and all go live when it ends. A message posted in
    an already swept channel meanwhile was skipped if a later one moved the watermark first.
    The same happened when a permission change kept the message from reaching the watcher.
    """

    async def _run() -> None:
        clock = _FakeClock()
        swept, other = "500000000000000001", "500000000000000002"
        usual_uid = "333333333333333333"

        def _message(message_id: str, channel_id: str, author_id: str) -> ChannelMessage:
            return _channel_message(
                message_id, channel_id=channel_id, created_at=clock.utc, author_id=author_id
            )

        unread = _message("101", swept, "444444444444444444")
        later = _message("102", swept, usual_uid)
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(include_wick=False)
        guild.channels = [_announcement(swept), _announcement(other)]
        backend.guilds[SERVER_ID] = guild
        cfg = _make_config(bot_watch=False, offline=False, bot_added=False, channel_watch=True)
        client = DiscordPyClient(config=cfg)
        emitted: list[Alert] = []
        reads: list[str] = []

        with Store(tmp_path / "unread.db") as store:
            for channel_id in (swept, other):
                store.upsert_channel(channel_id, SERVER_ID, "100", first_watched_at=clock.utc)
                store.upsert_usual_sender(channel_id, f"user:{usual_uid}", clock.utc)

            def _runtime() -> WatcherRuntime:
                return WatcherRuntime(
                    config=cfg,
                    store=store,
                    backend=backend,
                    enqueue_alert=emitted.append,
                    mono_clock=lambda: clock.mono,
                    utc_clock=lambda: clock.utc,
                    settle_delay_seconds=0.0,
                )

            async def _post_after_the_sweep(channel_id: str) -> None:
                reads.append(channel_id)
                if channel_id != other or swept in guild.channel_history:
                    return
                guild.channel_history[swept] = [unread]
                discord_guild = SimpleNamespace(id=int(SERVER_ID))
                before, after = (
                    cast(
                        Any,
                        SimpleNamespace(
                            id=int(swept),
                            guild=discord_guild,
                            overwrites=value,
                            permissions=value,
                            roles=value,
                        ),
                    )
                    for value in (1, 2)
                )
                if change == "channel":
                    await client.on_guild_channel_update(before, after)
                elif change == "role":
                    await client.on_guild_role_update(before, after)
                elif change == "own_roles":
                    await client.on_member_update(before, after)
                else:
                    await rt.handle_live_message(unread)

            guild.on_channel_read = _post_after_the_sweep
            rt = client.runtime = _runtime()
            try:
                await rt.run_poll()
                if change == "restart":
                    rt = client.runtime = _runtime()
                guild.channel_history[swept].append(later)
                await rt.handle_live_message(later)
                assert emitted == []
                assert cast(Any, store.get_channel(swept)).watermark == "100"

                await rt.run_poll()
                assert [a.links[0].url.rsplit("/", 1)[-1] for a in emitted] == ["101"]
                assert cast(Any, store.get_channel(swept)).watermark == "102"

                # Nothing is read or alerted twice, and live messages alert at once again.
                reads.clear()
                await rt.run_poll()
                assert reads == [swept, other]
                assert len(emitted) == 1
                await rt.handle_live_message(_message("103", swept, "555555555555555555"))
                assert len(emitted) == 2
            finally:
                await client.close()

    asyncio.run(_run())


@pytest.mark.parametrize("cause", ["new_client", "role_deleted"])
def test_message_the_watcher_was_never_sent_is_checked_before_later_live_ones(
    tmp_path: Path, cause: str
) -> None:
    """Between two polls. A client that crashes doesn't always report a disconnect."""

    async def _run() -> None:
        clock = _FakeClock()
        ch_id = "500000000000000001"
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(include_wick=False)
        guild.channels = [_announcement(ch_id)]
        backend.guilds[SERVER_ID] = guild
        cfg = _make_config(bot_watch=False, offline=False, bot_added=False, channel_watch=True)
        client = DiscordPyClient(config=cfg)
        emitted: list[Alert] = []
        with Store(tmp_path / "gap.db") as store:
            store.upsert_channel(ch_id, SERVER_ID, "100", first_watched_at=clock.utc)
            rt = client.runtime = WatcherRuntime(
                config=cfg,
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            try:
                await rt.run_poll()
                if cause == "new_client":
                    rt.set_backend(backend)
                else:
                    role = SimpleNamespace(guild=SimpleNamespace(id=int(SERVER_ID)))
                    await client.on_guild_role_delete(cast(Any, role))
                missed, later = (
                    _channel_message(
                        message_id, channel_id=ch_id, created_at=clock.utc, author_id=author_id
                    )
                    for message_id, author_id in (("101", "444"), ("102", "555"))
                )
                guild.channel_history[ch_id] = [missed, later]
                await rt.handle_live_message(later)
                assert emitted == []
                await rt.run_poll()
                assert [a.links[0].url.rsplit("/", 1)[-1] for a in emitted] == ["101", "102"]
            finally:
                await client.close()

    asyncio.run(_run())


def test_sweep_cap_does_not_lose_attacker_message_after_live_message(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        ch_id = "500000000000000099"
        old_id = "100"
        usual_uid = "333333333333333333"
        attacker_uid = "444444444444444444"
        history = [
            _channel_message(
                str(msg_id),
                channel_id=ch_id,
                created_at=clock.utc - dt.timedelta(minutes=5),
                author_id=(attacker_uid if msg_id == 101 + SWEEP_MAX_MESSAGES + 2 else usual_uid),
            )
            for msg_id in range(101, 101 + SWEEP_MAX_MESSAGES + 5)
        ]
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(include_wick=False)
        guild.channels = [_announcement(ch_id, last_message_id=history[-1].message_id)]
        guild.channel_history[ch_id] = history
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        with Store(tmp_path / "sweep_cap_live.db") as store:
            store.upsert_channel(
                ch_id, SERVER_ID, old_id, first_watched_at=clock.utc - dt.timedelta(days=10)
            )
            store.upsert_usual_sender(ch_id, f"user:{usual_uid}", clock.utc - dt.timedelta(days=1))
            rt = WatcherRuntime(
                config=_make_config(
                    bot_watch=False, offline=False, bot_added=False, channel_watch=True
                ),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            await rt.run_poll()
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == str(101 + SWEEP_MAX_MESSAGES - 1)
            assert emitted == []

            live = _channel_message(
                str(101 + SWEEP_MAX_MESSAGES + 5),
                channel_id=ch_id,
                created_at=clock.utc,
                author_id=usual_uid,
            )
            history.append(live)
            await rt.handle_live_message(live)
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == str(101 + SWEEP_MAX_MESSAGES - 1)

            await rt.run_poll()
            message_ids = [alert.links[0].url.rsplit("/", 1)[-1] for alert in emitted]
            assert str(101 + SWEEP_MAX_MESSAGES + 2) in message_ids
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == live.message_id

    asyncio.run(_run())


def test_slow_watched_bot_lookup_does_not_stop_channel_sweeps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _run() -> None:
        monkeypatch.setattr(gateway, "MEMBER_LOOKUP_TIMEOUT_SECONDS", 0.01)
        clock = _FakeClock()
        ch_id = "500000000000000031"
        msg_id = "100000000000001601"

        class _SlowBotLookupBackend(FakeDiscordBackend):
            async def fetch_member(self, server_id: str, user_id: str) -> Any:
                if user_id == WICK_ID:
                    await asyncio.sleep(0.1)
                return await super().fetch_member(server_id, user_id)

        backend = _SlowBotLookupBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild()
        guild.channels = [_announcement(ch_id, last_message_id=msg_id)]
        guild.channel_history[ch_id] = [
            _channel_message(msg_id, channel_id=ch_id, created_at=clock.utc, author_id="222")
        ]
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        with Store(tmp_path / "slow_bot_lookup.db") as store:
            store.upsert_channel(
                ch_id,
                SERVER_ID,
                "100000000000001600",
                first_watched_at=clock.utc - dt.timedelta(days=1),
            )
            rt = WatcherRuntime(
                config=_make_config(offline=False, bot_added=False),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )
            await rt.run_poll()
            urls = [alert.links[0].url for alert in emitted if alert.links]
            assert [url for url in urls if url.endswith(f"/{ch_id}/{msg_id}")]

    asyncio.run(_run())


def test_setup_alerts_rolls_back_dm_change_when_a_later_option_is_invalid(tmp_path: Path) -> None:
    from community_watcher.setup_state import SetupController

    class _Resp:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []
            self.deferred = False

        async def send_message(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

        async def defer(self, **kwargs: Any) -> None:
            self.deferred = True

    class _Followup:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []

        async def send(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

    class _Inter:
        def __init__(self) -> None:
            self.user = SimpleNamespace(id=int(OPERATOR_ID))
            self.guild = SimpleNamespace(
                id=int(SERVER_ID), name="Owner Server", owner_id=int(OPERATOR_ID)
            )
            self.response = _Resp()
            self.followup = _Followup()

    async def _run() -> None:
        env = {
            "DISCORD_TOKEN": "FAKE_ATOMIC_TOKEN",
            "WATCH_SERVERS": SERVER_ID,
            "SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/T1/B1/tok",
        }
        with Store(tmp_path / "alert_atomic.db") as store:
            ctrl = SetupController(store=store, env=env)
            reloaded: list[AppConfig] = []
            audit: list[Alert] = []

            async def _on_updated(cfg: AppConfig) -> None:
                reloaded.append(cfg)

            client = DiscordPyClient(
                config=ctrl.current_config(),
                setup_controller=ctrl,
                on_config_updated=_on_updated,
                enqueue_audit_alert=audit.append,
            )
            try:
                grp = cast(Any, client.tree.get_command("setup"))
                dm_user = SimpleNamespace(id=444444444444444444)
                bad_inter = _Inter()
                await grp.alerts.callback(
                    grp, bad_inter, dm_add=dm_user, slack_mention="<https://evil.example|click>"
                )
                assert bad_inter.response.deferred is True
                assert len(bad_inter.followup.messages) == 1
                assert "Invalid alert option" in bad_inter.followup.messages[0]["content"]
                assert bad_inter.followup.messages[0]["ephemeral"] is True
                assert not any(
                    isinstance(d, DiscordDmAlertConfig) for d in ctrl.current_config().alerts
                )
                assert reloaded == []
                assert audit == []

                ok_inter = _Inter()
                await grp.alerts.callback(grp, ok_inter, dm_add=dm_user, slack_mention="<!here>")
                assert len(ok_inter.followup.messages) == 1
                cfg = ctrl.current_config()
                dm_dest = next(d for d in cfg.alerts if isinstance(d, DiscordDmAlertConfig))
                assert "444444444444444444" in dm_dest.users
                slack_dest = next(d for d in cfg.alerts if isinstance(d, SlackAlertConfig))
                assert slack_dest.mention == "<!here>"
                assert len(audit) == 1
                assert len(reloaded) == 1
            finally:
                await client.close()

    asyncio.run(_run())


def test_apply_setup_change_reloads_latest_config_after_concurrent_write(tmp_path: Path) -> None:
    from community_watcher.setup_state import SetupController

    async def _run() -> None:
        env = {"DISCORD_TOKEN": "FAKE_STALE_TOKEN", "WATCH_SERVERS": SERVER_ID}
        with Store(tmp_path / "stale_cfg.db") as store:
            ctrl = SetupController(store=store, env=env)
            stale = ctrl.current_config()
            ctrl.add_dm_user("444444444444444444")
            applied: list[AppConfig] = []
            audit: list[Alert] = []

            async def _on_updated(cfg: AppConfig) -> None:
                applied.append(cfg)

            client = DiscordPyClient(
                config=stale,
                setup_controller=ctrl,
                on_config_updated=_on_updated,
                enqueue_audit_alert=audit.append,
            )
            try:
                await client.apply_setup_change(
                    guild=cast(Any, SimpleNamespace(id=int(SERVER_ID), name="Owner Server")),
                    actor_id=OPERATOR_ID,
                    new_config=stale,
                    summary="stale snapshot",
                )
                assert len(applied) == 1
                dm_dest = next(d for d in applied[0].alerts if isinstance(d, DiscordDmAlertConfig))
                assert "444444444444444444" in dm_dest.users
                assert client.current_config == applied[0]
                assert len(audit) == 1
            finally:
                await client.close()

    asyncio.run(_run())


def test_setup_modules_defers_enabling_modules_until_restart_when_intents_missing(
    tmp_path: Path,
) -> None:
    from community_watcher.setup_state import SetupController

    class _Resp:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []
            self.deferred = False

        async def send_message(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

        async def defer(self, **kwargs: Any) -> None:
            self.deferred = True

    class _Followup:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []

        async def send(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

    class _Inter:
        def __init__(self) -> None:
            self.user = SimpleNamespace(id=int(OPERATOR_ID))
            self.guild = SimpleNamespace(
                id=int(SERVER_ID), name="Owner Server", owner_id=int(OPERATOR_ID)
            )
            self.response = _Resp()
            self.followup = _Followup()

    async def _run() -> None:
        env = {
            "DISCORD_TOKEN": "FAKE_INTENT_TOKEN",
            "WATCH_SERVERS": SERVER_ID,
            "WATCH_OFFLINE": "false",
        }
        with Store(tmp_path / "intent_guard.db") as store:
            ctrl = SetupController(store=store, env=env)
            cfg = ctrl.current_config()
            reloaded: list[AppConfig] = []
            audit: list[Alert] = []

            async def _on_updated(new_cfg: AppConfig) -> None:
                reloaded.append(new_cfg)

            client = DiscordPyClient(
                config=cfg,
                setup_controller=ctrl,
                on_config_updated=_on_updated,
                enqueue_audit_alert=audit.append,
            )
            try:
                assert client.intents.presences is False
                grp = cast(Any, client.tree.get_command("setup"))
                saved = _Inter()
                await grp.modules.callback(grp, saved, offline=True)
                assert saved.response.deferred is True
                assert len(saved.followup.messages) == 1
                message = saved.followup.messages[0]["content"]
                assert "Restart the watcher" in message
                assert "stays off until restart" in message
                assert saved.followup.messages[0]["ephemeral"] is True
                # Saved for the next start; the running client stays masked until restart.
                assert ctrl.current_config().modules.bot_watch.offline is True
                assert client.current_config.modules.bot_watch.offline is False
                assert reloaded[-1].modules.bot_watch.offline is False
                assert len(audit) == 1

                restarted = DiscordPyClient(config=ctrl.current_config(), setup_controller=ctrl)
                try:
                    assert restarted.intents.presences is True
                    assert restarted.current_config.modules.bot_watch.offline is True
                finally:
                    await restarted.close()

                # /setup status marks saved-but-masked modules as restart pending.
                status_inter = _Inter()
                await grp.status.callback(grp, status_inter)
                assert len(status_inter.response.messages) == 1
                status_text = status_inter.response.messages[0]["content"]
                assert "restart pending; off now" in status_text

                # A later unrelated command still warns while the saved module is masked off.
                allowed = _Inter()
                await grp.modules.callback(grp, allowed, this_server=False)
                assert allowed.response.deferred is True
                assert len(allowed.followup.messages) == 1
                assert "Restart the watcher" in allowed.followup.messages[0]["content"]
                assert len(audit) == 2
                assert len(reloaded) == 2
                assert ctrl.current_config().servers == ()
                assert reloaded[-1].modules.bot_watch.offline is False
                assert client.current_config.modules.bot_watch.offline is False
            finally:
                await client.close()

    asyncio.run(_run())


def test_setup_discord_defer_failure_leaves_no_changes_for_every_write_command(
    tmp_path: Path,
) -> None:
    from community_watcher.setup_state import SetupController

    class _FailDeferResp:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []

        def is_done(self) -> bool:
            return bool(self.messages)

        async def send_message(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

        async def defer(self, **kwargs: Any) -> None:
            raise RuntimeError("Unknown Interaction")

    class _Followup:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []

        async def send(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

    class _Inter:
        def __init__(self, guild: Any) -> None:
            self.user = SimpleNamespace(id=int(OPERATOR_ID))
            self.guild = guild
            self.response = _FailDeferResp()
            self.followup = _Followup()

    class _FakeGuild:
        id = int(SERVER_ID)
        name = "Owner Server"
        owner_id = int(OPERATOR_ID)
        unavailable = False
        roles: tuple[Any, ...] = ()

        async def fetch_member(self, uid: int) -> Any:
            raise discord.NotFound(
                SimpleNamespace(status=404, reason="Not Found"),  # type: ignore[arg-type]
                "not found",
            )

    async def _run() -> None:
        env = {"DISCORD_TOKEN": "FAKE_DEFER_SETUP_TOKEN", "WATCH_SERVERS": SERVER_ID}
        cases: list[tuple[str, str, dict[str, Any], str]] = [
            ("modules", "modules", {"bot_watch": False, "this_server": False}, ""),
            ("bot-add", "bot_add", {"preset": "wick"}, ""),
            ("bot-remove", "bot_remove", {"bot": "wick"}, "seed-wick"),
            ("channels", "channels", {"auto": False}, ""),
            (
                "alerts",
                "alerts",
                {"dm_add": SimpleNamespace(id=444444444444444444)},
                "",
            ),
            ("bot-detect", "bot_detect", {"include_other_bots": False}, ""),
        ]
        for name, attr, kwargs, seed in cases:
            with Store(tmp_path / f"defer_{name}.db") as store:
                ctrl = SetupController(store=store, env=env)
                if seed == "seed-wick":
                    ctrl.add_bot(SERVER_ID, ref="wick")
                reloaded: list[AppConfig] = []
                audit: list[Alert] = []

                async def _on_updated(
                    new_cfg: AppConfig, _reloaded: list[AppConfig] = reloaded
                ) -> None:
                    _reloaded.append(new_cfg)

                client = DiscordPyClient(
                    config=ctrl.current_config(),
                    setup_controller=ctrl,
                    on_config_updated=_on_updated,
                    enqueue_audit_alert=audit.append,
                )
                try:
                    grp = cast(Any, client.tree.get_command("setup"))
                    guild = _FakeGuild()
                    inter = _Inter(guild)
                    before_global = store.get_setup_global()
                    before_guilds = store.list_guild_setups()
                    before_cfg = ctrl.current_config()
                    before_running = client.current_config
                    with pytest.raises(RuntimeError, match="Unknown Interaction"):
                        await getattr(grp, attr).callback(grp, inter, **kwargs)
                    assert inter.response.messages == []
                    assert store.get_setup_global() == before_global, name
                    assert store.list_guild_setups() == before_guilds, name
                    assert ctrl.current_config() == before_cfg, name
                    assert client.current_config == before_running, name
                    assert reloaded == [], name
                    assert audit == [], name
                finally:
                    await client.close()

    asyncio.run(_run())


@pytest.mark.parametrize("failure", ["first_write", "second_write", "audit"])
def test_setup_modules_database_failure_at_each_step_rolls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    from community_watcher.setup_state import SetupController

    class _Resp:
        def __init__(self) -> None:
            self.deferred = False
            self.messages: list[dict[str, Any]] = []

        def is_done(self) -> bool:
            return self.deferred or bool(self.messages)

        async def send_message(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

        async def defer(self, **kwargs: Any) -> None:
            self.deferred = True

    class _Followup:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []

        async def send(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

    class _Inter:
        def __init__(self) -> None:
            self.user = SimpleNamespace(id=int(OPERATOR_ID))
            self.guild = SimpleNamespace(
                id=int(SERVER_ID), name="Owner Server", owner_id=int(OPERATOR_ID)
            )
            self.response = _Resp()
            self.followup = _Followup()

    async def _run() -> None:
        env = {"DISCORD_TOKEN": "FAKE_SETUP_DB_TOKEN", "WATCH_SERVERS": SERVER_ID}
        with Store(tmp_path / f"modules_{failure}.db") as store:
            ctrl = SetupController(store=store, env=env)
            reloaded: list[AppConfig] = []
            notified: list[str] = []

            async def _on_updated(new_cfg: AppConfig) -> None:
                reloaded.append(new_cfg)

            def _enqueue_audit(alert: Alert) -> None:
                store.enqueue_outbox(
                    "test",
                    alert.title,
                    created_at=dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC),
                )
                if failure == "audit":
                    raise RuntimeError("outbox write failed")
                notified.append(alert.title)

            client = DiscordPyClient(
                config=ctrl.current_config(),
                setup_controller=ctrl,
                on_config_updated=_on_updated,
                enqueue_audit_alert=_enqueue_audit,
            )
            try:
                if failure == "first_write":

                    def _fail_first(_payload: str) -> None:
                        raise RuntimeError("db down")

                    monkeypatch.setattr(store, "set_setup_global", _fail_first)
                elif failure == "second_write":

                    def _fail_second(_sid: str, _payload: str) -> None:
                        raise RuntimeError("db down")

                    monkeypatch.setattr(store, "set_guild_setup", _fail_second)

                grp = cast(Any, client.tree.get_command("setup"))
                inter = _Inter()
                before_global = store.get_setup_global()
                before_guilds = store.list_guild_setups()
                before_cfg = ctrl.current_config()
                before_running = client.current_config
                expected_error = "outbox write failed" if failure == "audit" else "db down"
                with pytest.raises(RuntimeError, match=expected_error):
                    await grp.modules.callback(grp, inter, bot_watch=False, this_server=False)
                assert inter.response.deferred is True
                assert store.get_setup_global() == before_global
                assert store.list_guild_setups() == before_guilds
                assert ctrl.current_config() == before_cfg
                assert client.current_config == before_running
                assert reloaded == []
                assert notified == []
                assert _outbox_payloads(store) == []
            finally:
                await client.close()

    asyncio.run(_run())


@pytest.mark.parametrize("failure", ["second_write", "audit"])
def test_setup_bot_detect_database_and_audit_failures_roll_back_all_added_bots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    from community_watcher.setup_state import SetupController

    custom_bot_id = 444444444444444444

    class _Resp:
        def __init__(self) -> None:
            self.deferred = False
            self.messages: list[dict[str, Any]] = []

        def is_done(self) -> bool:
            return self.deferred or bool(self.messages)

        async def send_message(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

        async def defer(self, **kwargs: Any) -> None:
            self.deferred = True

    class _Followup:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []

        async def send(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

    class _Inter:
        def __init__(self, guild: Any) -> None:
            self.user = SimpleNamespace(id=int(OPERATOR_ID))
            self.guild = guild
            self.response = _Resp()
            self.followup = _Followup()

    class _DetectGuild:
        id = int(SERVER_ID)
        name = "Owner Server"
        owner_id = int(OPERATOR_ID)
        unavailable = False
        roles: tuple[Any, ...] = (
            SimpleNamespace(id=777, tags=SimpleNamespace(bot_id=custom_bot_id)),
        )

        async def fetch_member(self, uid: int) -> Any:
            if uid == int(WICK_ID):
                return SimpleNamespace(id=uid, bot=True, name="Wick", display_name="Wick")
            if uid == int(BEEMO_ID):
                return SimpleNamespace(id=uid, bot=True, name="Beemo", display_name="Beemo")
            if uid == custom_bot_id:
                return SimpleNamespace(id=uid, bot=True, name="HouseBot", display_name="HouseBot")
            raise discord.NotFound(
                SimpleNamespace(status=404, reason="Not Found"),  # type: ignore[arg-type]
                "not found",
            )

    async def _run() -> None:
        env = {"DISCORD_TOKEN": "FAKE_DETECT_DB_TOKEN", "WATCH_SERVERS": SERVER_ID}
        with Store(tmp_path / f"detect_{failure}.db") as store:
            ctrl = SetupController(store=store, env=env)
            reloaded: list[AppConfig] = []
            notified: list[str] = []

            async def _on_updated(new_cfg: AppConfig) -> None:
                reloaded.append(new_cfg)

            def _enqueue_audit(alert: Alert) -> None:
                store.enqueue_outbox(
                    "test",
                    alert.title,
                    created_at=dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC),
                )
                if failure == "audit":
                    raise RuntimeError("outbox write failed")
                notified.append(alert.title)

            client = DiscordPyClient(
                config=ctrl.current_config(),
                setup_controller=ctrl,
                on_config_updated=_on_updated,
                enqueue_audit_alert=_enqueue_audit,
            )
            try:
                if failure == "second_write":
                    original = store.set_guild_setup
                    calls = {"n": 0}

                    def _flaky(sid: str, payload: str) -> None:
                        calls["n"] += 1
                        if calls["n"] == 2:
                            raise RuntimeError("db down")
                        original(sid, payload)

                    monkeypatch.setattr(store, "set_guild_setup", _flaky)

                grp = cast(Any, client.tree.get_command("setup"))
                inter = _Inter(_DetectGuild())
                before_global = store.get_setup_global()
                before_guilds = store.list_guild_setups()
                before_cfg = ctrl.current_config()
                before_running = client.current_config
                expected_error = "outbox write failed" if failure == "audit" else "db down"
                with pytest.raises(RuntimeError, match=expected_error):
                    await grp.bot_detect.callback(grp, inter, include_other_bots=False)
                assert inter.response.deferred is True
                assert store.get_setup_global() == before_global
                assert store.list_guild_setups() == before_guilds
                assert ctrl.current_config() == before_cfg
                assert client.current_config == before_running
                assert reloaded == []
                assert notified == []
                assert _outbox_payloads(store) == []
            finally:
                await client.close()

    asyncio.run(_run())


def test_setup_failed_hot_reload_restores_saved_state_and_removes_audit_alert(
    tmp_path: Path,
) -> None:
    from community_watcher.setup_state import SetupController

    class _Resp:
        def __init__(self) -> None:
            self.deferred = False
            self.messages: list[dict[str, Any]] = []

        def is_done(self) -> bool:
            return self.deferred or bool(self.messages)

        async def send_message(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

        async def defer(self, **kwargs: Any) -> None:
            self.deferred = True

    class _Followup:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []

        async def send(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

    class _Inter:
        def __init__(self) -> None:
            self.user = SimpleNamespace(id=int(OPERATOR_ID))
            self.guild = SimpleNamespace(
                id=int(SERVER_ID), name="Owner Server", owner_id=int(OPERATOR_ID)
            )
            self.response = _Resp()
            self.followup = _Followup()

    async def _run() -> None:
        env = {"DISCORD_TOKEN": "FAKE_APPLY_ROLLBACK_TOKEN", "WATCH_SERVERS": SERVER_ID}
        with Store(tmp_path / "apply_rollback.db") as store:
            ctrl = SetupController(store=store, env=env)
            seen: list[AppConfig] = []

            async def _on_updated(new_cfg: AppConfig) -> None:
                seen.append(new_cfg)
                if len(seen) == 1:
                    raise RuntimeError("hot reload failed")

            def _enqueue_audit(alert: Alert) -> None:
                store.enqueue_outbox(
                    "test",
                    alert.title,
                    created_at=dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC),
                )

            client = DiscordPyClient(
                config=ctrl.current_config(),
                setup_controller=ctrl,
                on_config_updated=_on_updated,
                enqueue_audit_alert=_enqueue_audit,
            )
            try:
                grp = cast(Any, client.tree.get_command("setup"))
                inter = _Inter()
                before_global = store.get_setup_global()
                before_guilds = store.list_guild_setups()
                before_cfg = ctrl.current_config()
                with pytest.raises(RuntimeError, match="hot reload failed"):
                    await grp.modules.callback(grp, inter, bot_watch=False, this_server=False)
                assert inter.response.deferred is True
                assert store.get_setup_global() == before_global
                assert store.list_guild_setups() == before_guilds
                assert ctrl.current_config() == before_cfg
                assert client.current_config == before_cfg
                assert _outbox_payloads(store) == []
                assert seen[-1] == before_cfg
            finally:
                await client.close()

    asyncio.run(_run())


def test_setup_channels_remove_deleted_override_suggested_removed_saved_and_running(
    tmp_path: Path,
) -> None:
    from community_watcher.setup_state import SetupController

    existing_ch = "600000000000000001"
    deleted_inc = "600000000000000002"
    deleted_exc = "600000000000000003"

    class _Resp:
        def __init__(self) -> None:
            self.deferred = False
            self.messages: list[dict[str, Any]] = []

        def is_done(self) -> bool:
            return self.deferred or bool(self.messages)

        async def send_message(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

        async def defer(self, **kwargs: Any) -> None:
            self.deferred = True

    class _Followup:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []

        async def send(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

    class _Inter:
        def __init__(self, guild: Any) -> None:
            self.user = SimpleNamespace(id=int(OPERATOR_ID))
            self.guild = guild
            self.response = _Resp()
            self.followup = _Followup()

    class _Guild:
        id = int(SERVER_ID)
        name = "Owner Server"
        owner_id = int(OPERATOR_ID)
        unavailable = False
        roles = (SimpleNamespace(id=int(SERVER_ID), name="@everyone"),)
        channels = (SimpleNamespace(id=int(existing_ch), name="announcements"),)

        def get_channel(self, channel_id: int) -> Any:
            return next((ch for ch in self.channels if int(ch.id) == channel_id), None)

        def get_role(self, role_id: int) -> Any:
            return next((role for role in self.roles if int(role.id) == role_id), None)

    async def _run() -> None:
        env = {
            "DISCORD_TOKEN": "FAKE_CHANNEL_OVERRIDE_TOKEN",
            "WATCH_SERVERS": SERVER_ID,
        }
        with Store(tmp_path / "channel_override.db") as store:
            ctrl = SetupController(store=store, env=env)
            ctrl.update_channels(SERVER_ID, auto=False, include_add=existing_ch)
            ctrl.update_channels(SERVER_ID, auto=False, include_add=deleted_inc)
            ctrl.update_channels(SERVER_ID, auto=False, exclude_add=deleted_exc)
            reloaded: list[AppConfig] = []
            audit: list[Alert] = []

            async def _on_updated(new_cfg: AppConfig) -> None:
                reloaded.append(new_cfg)

            client = DiscordPyClient(
                config=ctrl.current_config(),
                setup_controller=ctrl,
                on_config_updated=_on_updated,
                enqueue_audit_alert=audit.append,
            )
            try:
                grp = cast(Any, client.tree.get_command("setup"))
                guild = _Guild()
                owner_inter = _Inter(guild)
                choices = await grp._channel_override_autocomplete(owner_inter, "")
                by_value = {choice.value: choice.name for choice in choices}
                assert set(by_value) == {existing_ch, deleted_inc, deleted_exc}
                assert "announcements" in by_value[existing_ch]
                assert existing_ch in by_value[existing_ch]
                assert "deleted" in by_value[deleted_inc].lower()
                assert deleted_inc in by_value[deleted_inc]
                assert "deleted" in by_value[deleted_exc].lower()
                assert deleted_exc in by_value[deleted_exc]

                filtered = await grp._channel_override_autocomplete(owner_inter, "deleted")
                assert {choice.value for choice in filtered} == {deleted_inc, deleted_exc}

                for removed_id in (deleted_inc, deleted_exc):
                    inter = _Inter(guild)
                    await grp.channels.callback(grp, inter, remove_override=removed_id)
                    assert inter.response.deferred is True
                    assert len(inter.followup.messages) == 1
                    message = inter.followup.messages[0]
                    assert inter.followup.messages[0]["ephemeral"] is True
                    assert message["allowed_mentions"].to_dict() == {"parse": []}
                    assert removed_id in message["content"]
                    assert "deleted" in message["content"].lower()

                    saved = ctrl.current_config()
                    srv = next(s for s in saved.servers if s.id == SERVER_ID)
                    assert removed_id not in srv.channels.include
                    assert removed_id not in srv.channels.exclude
                    running = client.current_config
                    run_srv = next(s for s in running.servers if s.id == SERVER_ID)
                    assert removed_id not in run_srv.channels.include
                    assert removed_id not in run_srv.channels.exclude
                    assert reloaded[-1] == running

                assert len(audit) == 2
                after = await grp._channel_override_autocomplete(owner_inter, "")
                assert {choice.value for choice in after} == {existing_ch}
            finally:
                await client.close()

    asyncio.run(_run())


def test_setup_removing_deleted_channel_override_clears_channel_missing_incident(
    tmp_path: Path,
) -> None:
    from community_watcher.core.incidents import IncidentState
    from community_watcher.setup_state import SetupController

    deleted_id = "600000000000000011"

    class _Resp:
        def __init__(self) -> None:
            self.deferred = False
            self.messages: list[dict[str, Any]] = []

        def is_done(self) -> bool:
            return self.deferred or bool(self.messages)

        async def send_message(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

        async def defer(self, **kwargs: Any) -> None:
            self.deferred = True

    class _Followup:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []

        async def send(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

    class _Inter:
        def __init__(self, guild: Any) -> None:
            self.user = SimpleNamespace(id=int(OPERATOR_ID))
            self.guild = guild
            self.response = _Resp()
            self.followup = _Followup()

    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(include_wick=False)
        backend.guilds[SERVER_ID] = guild
        env = {
            "DISCORD_TOKEN": "FAKE_CHANNEL_INCIDENT_TOKEN",
            "WATCH_SERVERS": SERVER_ID,
            "WATCH_BOT_WATCH": "false",
            "WATCH_BOT_ADDED": "false",
            "WATCH_CHANNEL_WATCH": "true",
        }
        with Store(tmp_path / "channel_incident.db") as store:
            ctrl = SetupController(store=store, env=env)
            ctrl.update_channels(SERVER_ID, auto=False, include_add=deleted_id)
            emitted: list[Alert] = []
            audit: list[Alert] = []
            applied: list[AppConfig] = []
            runtime = WatcherRuntime(
                config=ctrl.current_config(),
                store=store,
                backend=backend,
                enqueue_alert=emitted.append,
                mono_clock=lambda: clock.mono,
                utc_clock=lambda: clock.utc,
                settle_delay_seconds=0.0,
            )

            async def _on_updated(new_cfg: AppConfig) -> None:
                applied.append(new_cfg)
                runtime.update_config(new_cfg)

            client = DiscordPyClient(
                config=ctrl.current_config(),
                setup_controller=ctrl,
                on_config_updated=_on_updated,
                enqueue_audit_alert=audit.append,
            )
            try:
                await runtime.run_poll()
                clock.advance(300)
                await runtime.run_poll()
                clock.advance(120)
                await runtime.run_poll()
                open_records = [
                    rec
                    for rec in runtime.tracker.active_records()
                    if rec.key.kind is IncidentKind.CHANNEL_UNWATCHABLE
                    and rec.key.target_id == deleted_id
                ]
                assert len(open_records) == 1
                assert open_records[0].state is IncidentState.OPEN
                assert open_records[0].posted is True

                grp = cast(Any, client.tree.get_command("setup"))

                def _no_channel(_channel_id: int) -> None:
                    return None

                def _no_role(_role_id: int) -> None:
                    return None

                command_guild = SimpleNamespace(
                    id=int(SERVER_ID),
                    name="Owner Server",
                    owner_id=int(OPERATOR_ID),
                    unavailable=False,
                    roles=(),
                    channels=(),
                    get_channel=_no_channel,
                    get_role=_no_role,
                )
                inter = _Inter(command_guild)
                await grp.channels.callback(grp, inter, remove_override=deleted_id)
                assert inter.response.deferred is True
                saved_srv = next(s for s in ctrl.current_config().servers if s.id == SERVER_ID)
                assert deleted_id not in saved_srv.channels.include
                assert applied and deleted_id not in (
                    next(s for s in applied[-1].servers if s.id == SERVER_ID).channels.include
                )

                # Next poll observes the removed override as okay and starts clearing the incident.
                clock.advance(120)
                await runtime.run_poll()
                clearing = [
                    rec
                    for rec in runtime.tracker.active_records()
                    if rec.key.kind is IncidentKind.CHANNEL_UNWATCHABLE
                    and rec.key.target_id == deleted_id
                ]
                assert len(clearing) == 1
                assert clearing[0].state is IncidentState.CLEARING

                # After the clear grace and a quiet poll the resolved alert goes out and stays gone.
                clock.advance(300)
                await runtime.run_poll()
                clock.advance(120)
                await runtime.run_poll()
                assert not [
                    rec
                    for rec in runtime.tracker.active_records()
                    if rec.key.kind is IncidentKind.CHANNEL_UNWATCHABLE
                    and rec.key.target_id == deleted_id
                ]
                resolved = [
                    alert
                    for alert in emitted
                    if alert.is_resolved and any(deleted_id in line for line in alert.lines)
                ]
                assert len(resolved) == 1

                clock.advance(300)
                await runtime.run_poll()
                clock.advance(120)
                await runtime.run_poll()
                assert not [
                    rec
                    for rec in runtime.tracker.active_records()
                    if rec.key.kind is IncidentKind.CHANNEL_UNWATCHABLE
                    and rec.key.target_id == deleted_id
                ]
                assert (
                    len(
                        [
                            alert
                            for alert in emitted
                            if alert.is_resolved and any(deleted_id in line for line in alert.lines)
                        ]
                    )
                    == 1
                )
            finally:
                await client.close()

    asyncio.run(_run())


def test_setup_remove_override_not_saved_errors_without_write_or_audit(
    tmp_path: Path,
) -> None:
    from community_watcher.setup_state import SetupController

    class _Resp:
        def __init__(self) -> None:
            self.deferred = False
            self.messages: list[dict[str, Any]] = []

        def is_done(self) -> bool:
            return self.deferred or bool(self.messages)

        async def send_message(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

        async def defer(self, **kwargs: Any) -> None:
            self.deferred = True

    class _Followup:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []

        async def send(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

    class _Inter:
        def __init__(self, guild: Any) -> None:
            self.user = SimpleNamespace(id=int(OPERATOR_ID))
            self.guild = guild
            self.response = _Resp()
            self.followup = _Followup()

    async def _run() -> None:
        env = {"DISCORD_TOKEN": "FAKE_REMOVE_OVERRIDE_TOKEN", "WATCH_SERVERS": SERVER_ID}
        with Store(tmp_path / "remove_override_error.db") as store:
            ctrl = SetupController(store=store, env=env)
            reloaded: list[AppConfig] = []
            audit: list[Alert] = []

            async def _on_updated(cfg: AppConfig) -> None:
                reloaded.append(cfg)

            client = DiscordPyClient(
                config=ctrl.current_config(),
                setup_controller=ctrl,
                on_config_updated=_on_updated,
                enqueue_audit_alert=audit.append,
            )
            try:
                grp = cast(Any, client.tree.get_command("setup"))

                def _no_channel(_channel_id: int) -> None:
                    return None

                def _no_role(_role_id: int) -> None:
                    return None

                guild = SimpleNamespace(
                    id=int(SERVER_ID),
                    name="Owner Server",
                    owner_id=int(OPERATOR_ID),
                    unavailable=False,
                    roles=(),
                    channels=(),
                    get_channel=_no_channel,
                    get_role=_no_role,
                )
                before_global = store.get_setup_global()
                before_guilds = store.list_guild_setups()
                before_cfg = ctrl.current_config()
                before_running = client.current_config

                for bad_id in ("600000000000000099", "not-a-channel"):
                    inter = _Inter(guild)
                    await grp.channels.callback(grp, inter, remove_override=bad_id)
                    assert inter.response.deferred is True
                    assert len(inter.followup.messages) == 1
                    message = inter.followup.messages[0]
                    assert message["ephemeral"] is True
                    assert message["allowed_mentions"].to_dict() == {"parse": []}
                    assert "Invalid channel option" in message["content"]
                    if bad_id.isdigit():
                        assert bad_id in message["content"]
                        assert "not in" in message["content"]
                    assert store.get_setup_global() == before_global
                    assert store.list_guild_setups() == before_guilds
                    assert ctrl.current_config() == before_cfg
                    assert client.current_config == before_running
                    assert audit == []
                    assert reloaded == []
            finally:
                await client.close()

    asyncio.run(_run())


def test_setup_alerts_external_role_saved_rendered_and_bad_inputs_refused(
    tmp_path: Path,
) -> None:
    from community_watcher.alerts.render import render_discord_webhook
    from community_watcher.setup_state import SetupController

    external_role = "222222222222222222"
    local_role = "555555555555555555"
    local_role_name = "Staff\n<@&222222222222222222> [click](https://evil.example) " + "R" * 120

    class _Resp:
        def __init__(self) -> None:
            self.deferred = False
            self.messages: list[dict[str, Any]] = []

        def is_done(self) -> bool:
            return self.deferred or bool(self.messages)

        async def send_message(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

        async def defer(self, **kwargs: Any) -> None:
            self.deferred = True

    class _Followup:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []

        async def send(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

    class _Inter:
        def __init__(self, guild: Any) -> None:
            self.user = SimpleNamespace(id=int(OPERATOR_ID))
            self.guild = guild
            self.response = _Resp()
            self.followup = _Followup()

    class _Guild:
        id = int(SERVER_ID)
        name = "Owner Server"
        owner_id = int(OPERATOR_ID)
        unavailable = False
        roles = (
            SimpleNamespace(id=int(SERVER_ID), name="@everyone"),
            SimpleNamespace(id=int(local_role), name=local_role_name),
        )
        channels = ()

        def get_channel(self, _channel_id: int) -> None:
            return None

        def get_role(self, role_id: int) -> Any:
            return next((role for role in self.roles if int(role.id) == role_id), None)

    async def _run() -> None:
        env = {
            "DISCORD_TOKEN": "FAKE_ALERT_ROLE_TOKEN",
            "WATCH_SERVERS": SERVER_ID,
            "DISCORD_ALERT_WEBHOOK": (
                "https://discord.com/api/webhooks/111111111111111111/SECRET_ALERT_HOOK"
            ),
        }
        with Store(tmp_path / "alert_role.db") as store:
            ctrl = SetupController(store=store, env=env)
            reloaded: list[AppConfig] = []
            audit: list[Alert] = []

            async def _on_updated(new_cfg: AppConfig) -> None:
                reloaded.append(new_cfg)

            client = DiscordPyClient(
                config=ctrl.current_config(),
                setup_controller=ctrl,
                on_config_updated=_on_updated,
                enqueue_audit_alert=audit.append,
            )
            try:
                grp = cast(Any, client.tree.get_command("setup"))
                guild = _Guild()
                inter = _Inter(guild)
                await grp.alerts.callback(grp, inter, webhook_mention_role=external_role)
                assert inter.response.deferred is True
                assert len(inter.followup.messages) == 1
                first_reply = inter.followup.messages[0]
                assert first_reply["ephemeral"] is True
                assert first_reply["allowed_mentions"].to_dict() == {"parse": []}
                reply_text = first_reply["content"]
                assert "can't be checked from here" in reply_text
                assert "/setup test-alerts" in reply_text
                assert "without mentions" in reply_text

                def _webhook_dest(cfg: AppConfig) -> DiscordWebhookAlertConfig:
                    return next(d for d in cfg.alerts if isinstance(d, DiscordWebhookAlertConfig))

                assert _webhook_dest(ctrl.current_config()).mention_role == external_role
                assert _webhook_dest(client.current_config).mention_role == external_role
                assert _webhook_dest(reloaded[-1]).mention_role == external_role
                assert len(audit) == 1

                payload = render_discord_webhook(
                    Alert(
                        severity=Severity.HIGH,
                        title="Real alert",
                        lines=("Details",),
                        mention=True,
                    ),
                    _webhook_dest(client.current_config),
                )
                assert f"<@&{external_role}>" in payload.content
                assert payload.allowed_mentions["roles"] == [external_role]

                before_global = store.get_setup_global()
                before_cfg = ctrl.current_config()
                before_running = client.current_config
                for bad_role in (
                    "letters",
                    "12345",
                    f"<@&{external_role}>",
                    "@everyone",
                    SERVER_ID,
                ):
                    bad_inter = _Inter(guild)
                    await grp.alerts.callback(grp, bad_inter, webhook_mention_role=bad_role)
                    assert bad_inter.response.deferred is True
                    assert len(bad_inter.followup.messages) == 1
                    bad_reply = bad_inter.followup.messages[0]
                    assert bad_reply["ephemeral"] is True
                    assert bad_reply["allowed_mentions"].to_dict() == {"parse": []}
                    assert "Invalid alert option" in bad_reply["content"]
                    assert store.get_setup_global() == before_global
                    assert ctrl.current_config() == before_cfg
                    assert client.current_config == before_running
                    assert len(audit) == 1
                    assert len(reloaded) == 1

                local_inter = _Inter(guild)
                await grp.alerts.callback(grp, local_inter, webhook_mention_role=local_role)
                assert local_inter.response.deferred is True
                local_reply = local_inter.followup.messages[0]["content"]
                assert local_role in local_reply
                assert "\n" not in local_reply
                assert "\r" not in local_reply
                assert f"<@&{external_role}>" not in local_reply
                assert "https://evil.example" not in local_reply
                assert _webhook_dest(ctrl.current_config()).mention_role == local_role
                assert "SECRET_ALERT_HOOK" not in local_reply
            finally:
                await client.close()

    asyncio.run(_run())


def test_setup_text_autocompletes_check_owner_trust_limits_and_long_names(
    tmp_path: Path,
) -> None:
    from community_watcher.setup_state import SetupController

    channel_ids = [str(600000000000001000 + idx) for idx in range(30)]
    role_ids = [str(700000000000001000 + idx) for idx in range(30)]

    class _Guild:
        id = int(SERVER_ID)
        name = "Owner Server"
        owner_id = int(OPERATOR_ID)
        unavailable = False
        channels = tuple(
            SimpleNamespace(
                id=int(cid),
                name=(
                    "Long\nChannel <@123456789012345678> [x](https://evil.example) " + "C" * 140
                    if idx == 0
                    else f"chan-{idx}"
                ),
            )
            for idx, cid in enumerate(channel_ids)
        )
        roles = (
            SimpleNamespace(id=int(SERVER_ID), name="@everyone"),
            *(
                SimpleNamespace(
                    id=int(rid),
                    name=(
                        "Long\nRole <@123456789012345678> [x](https://evil.example) " + "R" * 140
                        if idx == 0
                        else f"role-{idx}"
                    ),
                )
                for idx, rid in enumerate(role_ids)
            ),
        )

        def get_channel(self, channel_id: int) -> Any:
            return next((ch for ch in self.channels if int(ch.id) == channel_id), None)

        def get_role(self, role_id: int) -> Any:
            return next((role for role in self.roles if int(role.id) == role_id), None)

    async def _run() -> None:
        env = {"DISCORD_TOKEN": "FAKE_AUTOCOMPLETE_TOKEN", "WATCH_SERVERS": SERVER_ID}
        with Store(tmp_path / "text_autocomplete.db") as store:
            ctrl = SetupController(store=store, env=env)
            for idx, cid in enumerate(channel_ids):
                if idx < 15:
                    ctrl.update_channels(SERVER_ID, auto=False, include_add=cid)
                else:
                    ctrl.update_channels(SERVER_ID, auto=False, exclude_add=cid)
            client = DiscordPyClient(config=ctrl.current_config(), setup_controller=ctrl)
            try:
                grp = cast(Any, client.tree.get_command("setup"))
                guild = _Guild()
                owner_inter = SimpleNamespace(
                    user=SimpleNamespace(id=int(OPERATOR_ID)), guild=guild
                )
                channel_choices = await grp._channel_override_autocomplete(owner_inter, "")
                assert len(channel_choices) == 25
                assert all(len(choice.name) <= 100 for choice in channel_choices)
                assert all("\n" not in choice.name for choice in channel_choices)
                assert all(choice.value in channel_ids for choice in channel_choices)
                assert "Long Channel" in channel_choices[0].name

                role_choices = await grp._webhook_mention_role_autocomplete(owner_inter, "")
                assert len(role_choices) == 25
                assert all(len(choice.name) <= 100 for choice in role_choices)
                assert all("\n" not in choice.name for choice in role_choices)
                assert all(choice.value in role_ids for choice in role_choices)
                assert SERVER_ID not in {choice.value for choice in role_choices}
                assert "Long Role" in role_choices[0].name

                non_owner = SimpleNamespace(
                    user=SimpleNamespace(id=444444444444444444), guild=guild
                )
                assert await grp._channel_override_autocomplete(non_owner, "") == []
                assert await grp._webhook_mention_role_autocomplete(non_owner, "") == []

                untrusted_guild = SimpleNamespace(
                    id=999999999999999999,
                    name="Untrusted Server",
                    owner_id=int(OPERATOR_ID),
                    unavailable=False,
                    channels=guild.channels,
                    roles=guild.roles,
                )
                untrusted_owner = SimpleNamespace(
                    user=SimpleNamespace(id=int(OPERATOR_ID)), guild=untrusted_guild
                )
                assert await grp._channel_override_autocomplete(untrusted_owner, "") == []
                assert await grp._webhook_mention_role_autocomplete(untrusted_owner, "") == []
            finally:
                await client.close()

    asyncio.run(_run())


def test_setup_text_autocomplete_reads_real_discord_guild_sequence_proxies() -> None:
    from unittest import mock

    guild_id = 222222222222222222
    role_anti_scam = 333333333333333331
    role_mods = 333333333333333332
    channel_mod_log = "444444444444444441"
    channel_deleted = "555555555555555555"

    def _role_payload(role_id: int, name: str, position: int) -> dict[str, object]:
        return {
            "id": str(role_id),
            "name": name,
            "color": 0,
            "hoist": False,
            "position": position,
            "permissions": "0",
            "managed": False,
            "mentionable": False,
            "colors": {"primary_color": 0, "secondary_color": None, "tertiary_color": None},
            "flags": 0,
        }

    data: dict[str, object] = {
        "id": str(guild_id),
        "name": "Real",
        "owner_id": "1",
        "roles": [
            _role_payload(guild_id, "@everyone", 0),
            _role_payload(role_anti_scam, "anti_scam team", 1),
            _role_payload(role_mods, "Mods", 2),
        ],
        "channels": [
            {
                "id": channel_mod_log,
                "type": 0,
                "name": "mod_log",
                "position": 0,
                "permission_overwrites": [],
                "parent_id": None,
            }
        ],
        "emojis": [],
        "features": [],
        "members": [],
        "member_count": 3,
        "verification_level": 0,
        "default_message_notifications": 0,
        "explicit_content_filter": 0,
        "mfa_level": 0,
        "premium_tier": 0,
        "nsfw_level": 0,
        "system_channel_flags": 0,
        "stickers": [],
        "threads": [],
        "presences": [],
        "voice_states": [],
        "stage_instances": [],
        "guild_scheduled_events": [],
        "soundboard_sounds": [],
        "preferred_locale": "en-US",
        "premium_subscription_count": 0,
        "premium_progress_bar_enabled": False,
    }

    class _State:
        shard_count = None
        member_cache_flags = discord.MemberCacheFlags.none()
        self_id = 9
        user = None

        def __getattr__(self, _name: str) -> Any:
            return mock.MagicMock()

    guild = discord.Guild(data=cast(Any, data), state=cast(Any, _State()))
    assert not isinstance(guild.roles, (list, tuple))
    assert not isinstance(guild.channels, (list, tuple))

    saved_channels = SimpleNamespace(
        include=(channel_mod_log, channel_deleted),
        exclude=(),
    )

    def _trusted(*_args: object) -> bool:
        return True

    group_cls = cast(Any, gateway)._SetupGroup
    group = group_cls.__new__(group_cls)
    group._client = SimpleNamespace(
        is_trusted_guild=_trusted,
        current_config=SimpleNamespace(
            servers=[SimpleNamespace(id=str(guild_id), channels=saved_channels)]
        ),
    )
    interaction = SimpleNamespace(guild=guild, user=SimpleNamespace(id=1))

    async def _run() -> None:
        roles = await group._webhook_mention_role_autocomplete(interaction, "")
        assert {choice.value for choice in roles} == {
            str(role_anti_scam),
            str(role_mods),
        }
        by_name = {choice.value: choice.name for choice in roles}
        assert "anti_scam team" in by_name[str(role_anti_scam)]
        assert "Mods" in by_name[str(role_mods)]

        role_search = await group._webhook_mention_role_autocomplete(interaction, "anti_scam")
        assert [choice.value for choice in role_search] == [str(role_anti_scam)]
        assert "anti_scam" in role_search[0].name.lower()

        channels = await group._channel_override_autocomplete(interaction, "")
        by_value = {choice.value: choice.name for choice in channels}
        assert set(by_value) == {channel_mod_log, channel_deleted}
        assert "mod_log" in by_value[channel_mod_log]
        assert "\\" not in by_value[channel_mod_log]
        assert "deleted" in by_value[channel_deleted].lower()
        assert channel_deleted in by_value[channel_deleted]

        channel_search = await group._channel_override_autocomplete(interaction, "mod_log")
        assert [choice.value for choice in channel_search] == [channel_mod_log]
        assert "mod_log" in channel_search[0].name

    asyncio.run(_run())


def test_fetch_statuspage_summary_validates_url_bounds_response_and_sanitizes() -> None:
    import aiohttp

    async def _run() -> None:
        calls: list[tuple[str, dict[str, object]]] = []
        bytes_read = 0

        class _Content:
            def __init__(self, data: bytes) -> None:
                self._data = data
                self._pos = 0

            async def read(self, n: int) -> bytes:
                nonlocal bytes_read
                chunk = self._data[self._pos : self._pos + n]
                self._pos += len(chunk)
                bytes_read += len(chunk)
                return chunk

        class _Resp:
            def __init__(self, status: int, data: bytes) -> None:
                self.status = status
                self.content = _Content(data)

            async def __aenter__(self) -> _Resp:
                return self

            async def __aexit__(self, *_exc: object) -> None:
                return None

        class _Session:
            def __init__(
                self, status: int = 200, data: bytes = b"", exc: BaseException | None = None
            ) -> None:
                self.status = status
                self.data = data
                self.exc = exc

            def get(self, url: str, **kwargs: object) -> _Resp:
                calls.append((url, kwargs))
                if self.exc is not None:
                    raise self.exc
                return _Resp(self.status, self.data)

        for bad in (
            "",
            "http://status.example.com",
            "https://",
            "https://user:pw@status.example.com",
            "https://status.example.com\n/x",
            "https://status.example.com\\@evil.com",
            "https://status.example.com:99999/x",
        ):
            assert (
                await gateway.fetch_statuspage_summary(bad, session=cast(Any, _Session())) is None
            )
        assert calls == []

        ok_data = json_dumps_status("  All\nsystems operational  ")
        ok = _Session(200, ok_data)
        out = await gateway.fetch_statuspage_summary(
            "https://status.example.com/ignored/path?q=1", session=cast(Any, ok)
        )
        assert out == "All systems operational"
        assert len(calls) == 1
        url, kwargs = calls[0]
        assert url == "https://status.example.com/api/v2/status.json"
        assert kwargs.get("allow_redirects") is False
        timeout = kwargs.get("timeout")
        assert isinstance(timeout, aiohttp.ClientTimeout)
        assert timeout.total == gateway.HTTP_TIMEOUT_SECONDS

        long_desc = "x" * 300
        trunc = await gateway.fetch_statuspage_summary(
            "https://status.example.com",
            session=cast(Any, _Session(200, json_dumps_status(long_desc))),
        )
        assert trunc == "x" * 200

        for status, body in (
            (302, ok_data),
            (404, ok_data),
            (500, ok_data),
            (200, b"not json"),
            (200, b"[]"),
            (200, b"{}"),
            (200, b'{"status":"ok"}'),
            (200, b'{"status":{}}'),
            (200, b'{"status":{"description":5}}'),
            (200, b'{"status":{"description":"   "}}'),
        ):
            assert (
                await gateway.fetch_statuspage_summary(
                    "https://status.example.com", session=cast(Any, _Session(status, body))
                )
                is None
            )

        for exc in (TimeoutError(), aiohttp.ClientError(), OSError()):
            assert (
                await gateway.fetch_statuspage_summary(
                    "https://status.example.com", session=cast(Any, _Session(exc=exc))
                )
                is None
            )

        huge = b'{"status":{"description":"' + b"A" * (gateway.MAX_RESPONSE_BYTES + 1000) + b'"}}'
        bytes_read = 0
        assert (
            await gateway.fetch_statuspage_summary(
                "https://status.example.com", session=cast(Any, _Session(200, huge))
            )
            is None
        )
        assert bytes_read == gateway.MAX_RESPONSE_BYTES

    asyncio.run(_run())


def json_dumps_status(description: str) -> bytes:
    import json

    return json.dumps({"status": {"description": description}}).encode()


def test_bom_crlf_secrets_never_reach_logs_replies_rendered_payloads_or_any_sqlite_table(
    tmp_path: Path,
) -> None:
    import io
    import logging as logging_mod
    import sqlite3

    from community_watcher.cli import (
        build_test_alert_samples,
        configure_logging,
        enqueue_test_alert_batch,
    )
    from community_watcher.setup_state import SetupController, zero_yaml_env_secrets

    raw_discord = "\ufeffMTIzNDU2Nzg5MDEyMzQ1Njc4.DiscordBomSecret123\r\n"
    raw_slack = "\ufeffhttps://hooks.slack.com/services/T1/B1/SlackBomSecret123\r\n"
    raw_telegram = "\ufeff123456789:TelegramBomSecret0123456789abcdef\r\n"
    raw_webhook = (
        "\ufeffhttps://discord.com/api/webhooks/111111111111111111/WebhookBomSecret123\r\n"
    )
    raw_heartbeat = "\ufeffhttps://hc-ping.com/HeartbeatBomSecret123\r\n"
    raw_by_key = {
        "DISCORD_TOKEN": raw_discord,
        "SLACK_WEBHOOK_URL": raw_slack,
        "TELEGRAM_BOT_TOKEN": raw_telegram,
        "DISCORD_ALERT_WEBHOOK": raw_webhook,
        "HEARTBEAT_URL": raw_heartbeat,
    }
    env = {
        **raw_by_key,
        "WATCH_SERVERS": SERVER_ID,
    }
    secret_variants = {
        value for raw in raw_by_key.values() for value in (raw, raw.strip(" \t\r\n\ufeff"))
    }

    def _assert_clean(text: str) -> None:
        for secret in secret_variants:
            assert secret not in text
        assert "BomSecret" not in text

    class _Resp:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []
            self.deferred = False

        def is_done(self) -> bool:
            return self.deferred or bool(self.messages)

        async def send_message(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

        async def defer(self, **kwargs: Any) -> None:
            self.deferred = True

    class _Followup:
        def __init__(self) -> None:
            self.messages: list[dict[str, Any]] = []

        async def send(self, content: str = "", **kwargs: Any) -> None:
            self.messages.append({"content": content, **kwargs})

    class _Inter:
        def __init__(self) -> None:
            self.user = SimpleNamespace(id=int(OPERATOR_ID))
            self.guild = SimpleNamespace(
                id=int(SERVER_ID), name="Owner Server", owner_id=int(OPERATOR_ID)
            )
            self.response = _Resp()
            self.followup = _Followup()

    async def _run() -> None:
        db_path = tmp_path / "bom_secrets.db"
        root_logger = logging_mod.getLogger()
        old_level = root_logger.level
        stream = io.StringIO()
        try:
            with Store(db_path) as store:
                ctrl = SetupController(store=store, env=env)
                texts: list[str] = []
                cfg, enrolled = ctrl.auto_enroll_guild(
                    SERVER_ID,
                    owner_id=OPERATOR_ID,
                    operator_ids=frozenset({OPERATOR_ID}),
                    detected_presets=("wick",),
                )
                assert enrolled is True
                cfg, summary = ctrl.add_bot(
                    SERVER_ID, ref="444444444444444444", custom_name="Custom BOM Bot"
                )
                texts.append(summary)
                texts.append(
                    ctrl.format_status_summary(
                        SERVER_ID, guild_name="Owner Server", watched_channel_count=2
                    )
                )
                cfg = ctrl.current_config()
                env_only_telegram = zero_yaml_env_secrets(env)
                assert raw_telegram in env_only_telegram
                assert raw_telegram.strip(" \t\r\n\ufeff") in env_only_telegram
                assert raw_telegram not in cfg.secret_values()
                assert raw_telegram.strip(" \t\r\n\ufeff") not in cfg.secret_values()
                handler = configure_logging(
                    secrets=(*cfg.secret_values(), *env_only_telegram),
                    stream=stream,
                )
                try:
                    manager = DeliveryManager(store=store, destinations=cfg.alerts)

                    async def _on_updated(new_cfg: AppConfig) -> None:
                        await manager.update_destinations(
                            new_cfg.alerts, allowed_status_urls={gateway.DISCORD_STATUS_URL}
                        )

                    def _enqueue_tests() -> tuple[int, int]:
                        return enqueue_test_alert_batch(manager, build_test_alert_samples())

                    client = DiscordPyClient(
                        config=cfg,
                        setup_controller=ctrl,
                        on_config_updated=_on_updated,
                        enqueue_test_alerts=_enqueue_tests,
                        enqueue_audit_alert=manager.enqueue,
                    )
                    try:
                        grp = cast(Any, client.tree.get_command("setup"))
                        alert_inter = _Inter()
                        await grp.alerts.callback(
                            grp,
                            alert_inter,
                            dm_add=SimpleNamespace(id=444444444444444444),
                            telegram_chat_id="-1009999999999",
                            slack_mention="<!here>",
                        )
                        assert alert_inter.response.deferred is True
                        assert len(alert_inter.followup.messages) == 1
                        texts.append(alert_inter.followup.messages[0]["content"])
                        test_inter = _Inter()
                        await grp.test_alerts.callback(grp, test_inter)
                        assert len(test_inter.response.messages) == 1
                        reply = test_inter.response.messages[0]["content"]
                        assert "Queued 5" in reply
                        assert "4 destination(s)" in reply
                        texts.append(reply)
                        logging_mod.getLogger("community_watcher.test").warning(
                            "accidental %s %s %s",
                            raw_discord,
                            raw_slack.strip(" \t\r\n\ufeff"),
                            raw_telegram,
                        )
                    finally:
                        await client.close()
                finally:
                    root_logger.removeHandler(handler)
                    root_logger.setLevel(old_level)
                for text in texts:
                    _assert_clean(text)
        finally:
            root_logger.setLevel(old_level)

        log_text = stream.getvalue()
        assert "[REDACTED]" in log_text
        _assert_clean(log_text)

        conn = sqlite3.connect(db_path)
        try:
            tables = [
                str(row[0])
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                )
            ]
            assert "outbox" in tables
            outbox_rows = 0
            for table in tables:
                rows = conn.execute(f"SELECT * FROM {table}").fetchall()  # noqa: S608
                if table == "outbox":
                    outbox_rows = len(rows)
                for row in rows:
                    _assert_clean(repr(row))
            assert outbox_rows >= 20
        finally:
            conn.close()

    asyncio.run(_run())


def test_login_rest_client_maps_token_auth_and_api_errors_safely(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _run() -> None:
        closed: list[object] = []

        async def _fake_close(self: discord.Client) -> None:
            closed.append(self)

        monkeypatch.setattr(discord.Client, "close", _fake_close)
        cases: tuple[tuple[BaseException, type[Exception]], ...] = (
            (discord.LoginFailure("bad"), gateway.DiscordAuthError),
            (
                discord.HTTPException(
                    cast(Any, SimpleNamespace(status=401, reason="Unauthorized")), "x"
                ),
                gateway.DiscordAuthError,
            ),
            (
                discord.HTTPException(
                    cast(Any, SimpleNamespace(status=500, reason="Server Error")), "x"
                ),
                RuntimeError,
            ),
            (RuntimeError("boom"), RuntimeError),
        )
        for exc, expected in cases:

            async def _login(self: discord.Client, token: str, _exc: BaseException = exc) -> None:
                raise _exc

            monkeypatch.setattr(discord.Client, "login", _login)
            closed.clear()
            with pytest.raises(expected) as exc_info:
                await cast(Any, gateway)._login_rest_client("secret-token-value")
            assert "secret-token-value" not in str(exc_info.value)
            assert closed
            assert type(exc_info.value) is expected

        login_calls: list[tuple[object, str]] = []

        async def _login_ok(self: discord.Client, token: str) -> None:
            login_calls.append((self, token))

        monkeypatch.setattr(discord.Client, "login", _login_ok)
        closed.clear()
        ok_client = await cast(Any, gateway)._login_rest_client("secret-token-value")
        assert isinstance(ok_client, discord.Client)
        assert login_calls == [(ok_client, "secret-token-value")]
        assert closed == []
        await ok_client.close()
        assert closed == [ok_client]

    asyncio.run(_run())


def test_inspect_for_discover_and_live_check_build_reports_from_rest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _run() -> None:
        class _FakeClient:
            fetch_guild: Any = None

            def __init__(self, mode: str) -> None:
                self.mode = mode
                self.user = SimpleNamespace(id=int(WATCHER_ID))
                self.closed = False

            async def close(self) -> None:
                self.closed = True

            async def application_info(self) -> Any:
                if self.mode == "discover":
                    return SimpleNamespace(
                        id=999, team=None, owner=SimpleNamespace(id=int(OPERATOR_ID))
                    )
                return SimpleNamespace(
                    id=999,
                    flags=SimpleNamespace(gateway_presence=True, gateway_presence_limited=False),
                )

            def fetch_guilds(self, limit: int | None = None) -> Any:
                _ = limit

                async def _gen() -> Any:
                    yield SimpleNamespace(id=int(SERVER_ID), name="Server One")

                return _gen()

            async def fetch_user(self, user_id: int) -> Any:
                return SimpleNamespace(id=user_id, bot=True, name="Wick")

        async def _empty_channels() -> list[Any]:
            return []

        async def _discover_channels() -> list[Any]:
            return [SimpleNamespace(id=777777777777777777, name="announcements")]

        def _convert_discover_channels(
            guild_id: str, raw_channels: Any
        ) -> tuple[ChannelSnapshot, ...]:
            assert len(raw_channels) == 1
            return (
                ChannelSnapshot(
                    channel_id="777777777777777777",
                    server_id=guild_id,
                    name="announcements",
                    kind=ChannelKind.ANNOUNCEMENT,
                ),
            )

        other_bot_id = "900000000000000002"

        async def _discover_member(uid: int) -> Any:
            if uid == int(WICK_ID):
                return SimpleNamespace(id=uid, bot=True, name="wick", display_name="Wick")
            if uid == int(other_bot_id):
                return SimpleNamespace(id=uid, bot=True, name="OtherBot", display_name="OtherBot")
            raise discord.NotFound(
                cast(Any, SimpleNamespace(status=404, reason="Not Found")), "not found"
            )

        discover_client = _FakeClient("discover")

        async def _fetch_discover_guild(guild_id: int) -> Any:
            return SimpleNamespace(
                id=guild_id,
                name="Server One",
                owner_id=int(OPERATOR_ID),
                roles=(
                    SimpleNamespace(
                        id=SERVER_ID,
                        tags=None,
                        permissions=SimpleNamespace(value=VIEW_CHANNEL_BIT),
                    ),
                    SimpleNamespace(
                        id="300000000000000002",
                        tags=SimpleNamespace(bot_id=other_bot_id),
                        permissions=SimpleNamespace(value=0),
                    ),
                ),
                fetch_channels=_discover_channels,
                fetch_member=_discover_member,
            )

        discover_client.fetch_guild = _fetch_discover_guild
        monkeypatch.setattr(
            cast(Any, gateway), "_convert_channel_snapshots", _convert_discover_channels
        )

        async def _login_discover(token: str) -> Any:
            assert token == "secret-token-value"
            return discover_client

        monkeypatch.setattr(gateway, "_login_rest_client", _login_discover)
        report = await gateway.inspect_for_discover("secret-token-value")
        assert report.application_id == "999"
        assert report.owner_id == str(OPERATOR_ID)
        assert len(report.guilds) == 1
        assert report.guilds[0].guild_id == SERVER_ID
        assert report.guilds[0].name == "Server One"
        assert [b.preset_key for b in report.guilds[0].preset_bots] == ["wick"]
        assert [(b.user_id, b.name) for b in report.guilds[0].other_bots] == [
            (other_bot_id, "OtherBot")
        ]
        assert report.guilds[0].auto_channels == (("777777777777777777", "announcements"),)
        assert discover_client.closed is True

        live_client = _FakeClient("live")
        watcher_role = "300000000000000001"

        async def _fetch_live_guild(guild_id: int) -> Any:
            async def _fetch_member(uid: int) -> Any:
                return SimpleNamespace(id=uid, _roles=(watcher_role,))

            return SimpleNamespace(
                id=guild_id,
                name="Server One",
                owner_id=int(OPERATOR_ID),
                roles=(
                    SimpleNamespace(
                        id=SERVER_ID, permissions=SimpleNamespace(value=VIEW_AUDIT_LOG_BIT)
                    ),
                    SimpleNamespace(
                        id=watcher_role, permissions=SimpleNamespace(value=VIEW_AUDIT_LOG_BIT)
                    ),
                ),
                fetch_channels=_empty_channels,
                fetch_member=_fetch_member,
            )

        live_client.fetch_guild = _fetch_live_guild

        async def _login_live(token: str) -> Any:
            assert token == "fake-token"
            return live_client

        monkeypatch.setattr(gateway, "_login_rest_client", _login_live)
        cfg = _make_config(bot_watch=True, offline=False, bot_added=False, channel_watch=False)
        live = await gateway.inspect_live_check(cfg)
        assert live.application_id == "999"
        assert live.presence_intent_enabled is True
        assert len(live.guilds) == 1
        assert live.guilds[0].present is True
        assert live.guilds[0].has_audit_log is True
        assert live.watched_bots[0].found is True
        assert live.watched_bots[0].is_bot is True
        assert live.watched_bots[0].username == "Wick"
        assert live_client.closed is True

        live_client_no_audit = _FakeClient("live")

        async def _fetch_no_audit_guild(guild_id: int) -> Any:
            async def _fetch_member(uid: int) -> Any:
                return SimpleNamespace(id=uid, _roles=(watcher_role,))

            return SimpleNamespace(
                id=guild_id,
                name="Server One",
                owner_id=int(OPERATOR_ID),
                roles=(
                    SimpleNamespace(
                        id=SERVER_ID, permissions=SimpleNamespace(value=VIEW_CHANNEL_BIT)
                    ),
                    SimpleNamespace(
                        id=watcher_role, permissions=SimpleNamespace(value=VIEW_CHANNEL_BIT)
                    ),
                ),
                fetch_channels=_empty_channels,
                fetch_member=_fetch_member,
            )

        live_client_no_audit.fetch_guild = _fetch_no_audit_guild

        async def _login_no_audit(token: str) -> Any:
            assert token == "fake-token"
            return live_client_no_audit

        monkeypatch.setattr(gateway, "_login_rest_client", _login_no_audit)
        missing = await gateway.inspect_live_check(cfg)
        assert missing.guilds[0].present is True
        assert missing.guilds[0].has_audit_log is False
        assert live_client_no_audit.closed is True

        error_client = _FakeClient("live")

        async def _fail_guild(guild_id: int) -> Any:
            _ = guild_id
            raise discord.HTTPException(
                cast(Any, SimpleNamespace(status=403, reason="Forbidden")), "forbidden"
            )

        error_client.fetch_guild = _fail_guild

        async def _login_error(token: str) -> Any:
            assert token == "fake-token"
            return error_client

        monkeypatch.setattr(gateway, "_login_rest_client", _login_error)
        failed = await gateway.inspect_live_check(cfg)
        assert failed.guilds[0].present is False
        assert "HTTP 403" in failed.guilds[0].error
        assert error_client.closed is True

    asyncio.run(_run())


def test_rest_dm_transport_disables_mentions_and_reports_closed_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _run() -> None:
        sent: list[dict[str, Any]] = []

        class _User:
            async def send(self, *, content: str, allowed_mentions: Any) -> None:
                sent.append({"content": content, "allowed_mentions": allowed_mentions})

        class _Client:
            def __init__(self) -> None:
                self.closed = False
                self.user: object = object()

            def is_closed(self) -> bool:
                return self.closed

            async def close(self) -> None:
                self.closed = True

            async def fetch_user(self, user_id: int) -> Any:
                _ = user_id
                return _User()

        client = _Client()

        async def _login(token: str) -> Any:
            assert token == "secret-token-value"
            return client

        monkeypatch.setattr(gateway, "_login_rest_client", _login)
        transport = gateway.RestDmTransport("secret-token-value")
        permissive = {"parse": ["everyone"], "roles": ["222"], "users": ["333"]}
        async with transport as dm:
            await dm.send_dm("333333333333333333", "hello", permissive)
        assert client.closed is True
        assert len(sent) == 1
        assert sent[0]["content"] == "hello"
        allowed = sent[0]["allowed_mentions"]
        assert allowed.to_dict() == {"parse": []}
        with pytest.raises(DmSendError) as exc_info:
            await transport.send_dm("333333333333333333", "hello", {"parse": []})
        assert exc_info.value.status == 0

    asyncio.run(_run())

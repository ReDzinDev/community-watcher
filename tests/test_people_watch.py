"""Tests for the people_watch module: alerts, poll/live dedupe, /setup, and real audit objects."""

from __future__ import annotations

import asyncio
import datetime as dt
import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest import mock

import discord
import pytest

from community_watcher.alerts.model import Alert
from community_watcher.alerts.render import (
    render_discord_webhook,
    render_slack,
    render_telegram_html,
    render_telegram_plain,
)
from community_watcher.config import (
    AppConfig,
    BotWatchModuleConfig,
    ChannelWatchConfig,
    DiscordWebhookAlertConfig,
    ModulesConfig,
    SecretStr,
    ServerConfig,
    Severity,
    SlackAlertConfig,
    TelegramAlertConfig,
    WatchedBotConfig,
)
from community_watcher.core.channels import VIEW_AUDIT_LOG_BIT
from community_watcher.core.grading import (
    ADMINISTRATOR_BIT,
    KICK_MEMBERS_BIT,
    MANAGE_ROLES_BIT,
)
from community_watcher.core.incidents import IncidentKind, IncidentTracker
from community_watcher.gateway import (
    AuditEntry,
    AuditRoleChange,
    DiscordPyClient,
    MemberDetails,
    SelfMemberSnapshot,
    WatcherRuntime,
    convert_audit_entry,
    mask_config_for_intents,
    utc_to_snowflake,
)
from community_watcher.setup_state import SetupController
from community_watcher.store import IncidentRow, Store
from tests.fake_gateway import FakeDiscordBackend, FakeGuildState

UTC = dt.UTC
SERVER_ID = "111111111111111111"
WATCHER_ID = "999000000000000001"
PERSON_ID = "700000000000000001"
PERSON2_ID = "700000000000000002"
ACTOR_ID = "777000000000000001"
ACTOR2_ID = "777000000000000002"
WATCHER_ROLE = "300000000000000001"
ADMIN_ROLE = "400000000000000001"
COLOR_ROLE = "400000000000000002"
DELETED_ROLE = "400000000000000003"
MANAGE_ROLE = "400000000000000004"


class _FakeClock:
    def __init__(self) -> None:
        self.mono = 1000.0
        self.utc = dt.datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)

    def advance(self, seconds: float) -> None:
        self.mono += seconds
        self.utc += dt.timedelta(seconds=seconds)


def _member(user_id: str, display_name: str) -> MemberDetails:
    return MemberDetails(
        user_id=user_id,
        username=display_name.lower().replace(" ", "_"),
        display_name=display_name,
        is_bot=False,
        role_ids=(SERVER_ID,),
        role_names=(),
        joined_at=dt.datetime(2025, 1, 1, tzinfo=UTC),
    )


def _make_config(
    *,
    people: tuple[str, ...] = (PERSON_ID,),
    people_watch: bool = True,
    bot_watch: bool = False,
    offline: bool = False,
    bot_added: bool = False,
    channel_watch: bool = False,
    bots: tuple[WatchedBotConfig, ...] = (),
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
            people_watch=people_watch,
        ),
        servers=(
            ServerConfig(
                id=SERVER_ID,
                bots=bots,
                channels=ChannelWatchConfig(auto=True),
                people=people,
            ),
        ),
        alerts=(),
    )


def _make_guild(
    *,
    present: tuple[str, ...] = (),
    role_permissions: dict[str, int] | None = None,
) -> FakeGuildState:
    perms = {
        SERVER_ID: 0,
        WATCHER_ROLE: VIEW_AUDIT_LOG_BIT,
        ADMIN_ROLE: ADMINISTRATOR_BIT,
        COLOR_ROLE: 0,
        MANAGE_ROLE: MANAGE_ROLES_BIT | KICK_MEMBERS_BIT,
    }
    if role_permissions is not None:
        perms.update(role_permissions)
    members = {uid: _member(uid, f"User {uid[-1]}") for uid in present}
    return FakeGuildState(
        guild_id=SERVER_ID,
        name="Test Server",
        everyone_role_id=SERVER_ID,
        role_permissions=perms,
        self_member=SelfMemberSnapshot(user_id=WATCHER_ID, role_ids=(WATCHER_ROLE,)),
        members=members,
    )


def _runtime(
    *,
    config: AppConfig,
    store: Store,
    backend: FakeDiscordBackend,
    emitted: list[Alert],
    clock: _FakeClock,
) -> WatcherRuntime:
    return WatcherRuntime(
        config=config,
        store=store,
        backend=backend,
        enqueue_alert=emitted.append,
        mono_clock=lambda: clock.mono,
        utc_clock=lambda: clock.utc,
    )


def test_person_kick_and_ban_live_are_high_with_mention_and_actor(tmp_path: Path) -> None:
    async def _run() -> None:
        for action, verb in (("kick", "kicked"), ("ban", "banned")):
            clock = _FakeClock()
            backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
            backend.guilds[SERVER_ID] = _make_guild(present=())
            backend.user_names[PERSON_ID] = "TargetPerson"
            backend.user_names[ACTOR_ID] = "ModActor"
            emitted: list[Alert] = []
            with Store(tmp_path / f"{action}.db") as store:
                rt = _runtime(
                    config=_make_config(),
                    store=store,
                    backend=backend,
                    emitted=emitted,
                    clock=clock,
                )
                await rt.handle_audit_log_entry(
                    SERVER_ID,
                    AuditEntry(
                        entry_id="500000000000000100",
                        action=action,
                        target_id=PERSON_ID,
                        actor_id=ACTOR_ID,
                        created_at=clock.utc,
                    ),
                )
                assert len(emitted) == 1
                alert = emitted[0]
                assert alert.severity is Severity.HIGH
                assert alert.mention is True
                assert alert.is_resolved is False
                text = " ".join((alert.title, *alert.lines))
                assert verb in text
                assert "by ModActor" in text
                assert PERSON_ID in text and ACTOR_ID in text
                assert "Found on catch-up" not in text
                assert PERSON_ID in backend.user_name_calls, (
                    "the absent member should be looked up by ID over REST"
                )
                assert ACTOR_ID in backend.user_name_calls

        # Catch-up kick marks the alert as found on catch-up.
        clock = _FakeClock()
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        backend.guilds[SERVER_ID] = _make_guild(present=())
        backend.user_names[PERSON_ID] = "CatchupPerson"
        backend.user_names[ACTOR_ID] = "CatchupActor"
        emitted = []
        with Store(tmp_path / "catchup.db") as store:
            rt = _runtime(
                config=_make_config(),
                store=store,
                backend=backend,
                emitted=emitted,
                clock=clock,
            )
            await rt.handle_audit_log_entry(
                SERVER_ID,
                AuditEntry(
                    entry_id="500000000000000101",
                    action="kick",
                    target_id=PERSON_ID,
                    actor_id=ACTOR_ID,
                    created_at=clock.utc,
                ),
                catchup=True,
            )
            assert len(emitted) == 1
            assert "Found on catch-up." in " ".join(emitted[0].lines)

    asyncio.run(_run())


def test_person_left_poll_is_medium_no_mention_and_falls_back_to_id(tmp_path: Path) -> None:
    async def _run() -> None:
        for lookup_error in (False, True):
            clock = _FakeClock()
            backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
            backend.guilds[SERVER_ID] = _make_guild(present=())
            backend.user_name_lookup_error = lookup_error
            if not lookup_error:
                backend.user_names[PERSON_ID] = "Leaver"
            emitted: list[Alert] = []
            with Store(tmp_path / f"left-{lookup_error}.db") as store:
                rt = _runtime(
                    config=_make_config(),
                    store=store,
                    backend=backend,
                    emitted=emitted,
                    clock=clock,
                )
                await rt.run_poll()
                assert emitted == []  # MEDIUM waits for a quiet poll.
                clock.advance(120)
                await rt.run_poll()
                assert len(emitted) == 1
                alert = emitted[0]
                assert alert.severity is Severity.MEDIUM
                assert alert.mention is False
                assert alert.is_resolved is False
                text = " ".join((alert.title, *alert.lines))
                assert "left, or was removed by a prune" in text
                assert PERSON_ID in text
                if lookup_error:
                    assert "Leaver" not in text
                else:
                    assert "Leaver" in text
                assert backend.query_calls == []
                assert any(call[1] == ("kick",) for call in backend.audit_log_calls)

    asyncio.run(_run())


def test_person_removed_poll_dedupe_restart_and_resolution(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(present=())
        backend.guilds[SERVER_ID] = guild
        backend.user_names[PERSON_ID] = "TargetPerson"
        backend.user_names[ACTOR_ID] = "ModActor"
        emitted: list[Alert] = []
        db_path = tmp_path / "person-restart.db"
        entry = AuditEntry(
            entry_id="500000000000000100",
            action="kick",
            target_id=PERSON_ID,
            actor_id=ACTOR_ID,
            created_at=clock.utc,
        )
        guild.audit_log = [entry]
        with Store(db_path) as store:
            rt = _runtime(
                config=_make_config(),
                store=store,
                backend=backend,
                emitted=emitted,
                clock=clock,
            )
            await rt.handle_audit_log_entry(SERVER_ID, entry)
            assert len(emitted) == 1
            # A poll seeing the same removal must not post a second alert.
            clock.advance(120)
            await rt.run_poll()
            assert len(emitted) == 1
            stored_rows = store.list_incidents()
            assert stored_rows[0].kind == IncidentKind.PERSON_REMOVED.value
            assert stored_rows[0].payload_json == (
                f'{{"detail": "kick|{ACTOR_ID}|", "on_and_off": false}}'
            )
            assert "TargetPerson" not in stored_rows[0].payload_json
            assert "ModActor" not in stored_rows[0].payload_json
            assert "kick|" in stored_rows[0].payload_json

        # Restart while the person is still gone: loaded incident prevents a duplicate.
        with Store(db_path) as store2:
            rt2 = _runtime(
                config=_make_config(),
                store=store2,
                backend=backend,
                emitted=emitted,
                clock=clock,
            )
            carried = rt2.load_persisted_state()
            assert any("person_removed" in line for line in carried)
            assert {r.key.kind for r in rt2.tracker.active_records()} == {
                IncidentKind.PERSON_REMOVED
            }
            clock.advance(120)
            await rt2.run_poll()
            assert len(emitted) == 1
            assert store2.list_incidents()[0].kind == "person_removed"

            # Back in the server: usual [RESOLVED] post after the quiet poll.
            guild.members[PERSON_ID] = _member(PERSON_ID, "TargetPerson")
            clock.advance(120)
            await rt2.run_poll()
            assert len(emitted) == 1
            clock.advance(120)
            await rt2.run_poll()
            assert len(emitted) == 2
            resolved = emitted[1]
            assert resolved.is_resolved is True
            assert resolved.severity is Severity.HIGH
            assert resolved.mention is False
            assert "back in Test Server" in resolved.title
            assert PERSON_ID in " ".join(resolved.lines)
            assert store2.list_incidents() == []

    asyncio.run(_run())


def test_watched_people_are_never_put_in_presence_query(tmp_path: Path) -> None:
    async def _run() -> None:
        from community_watcher.gateway import PresenceState

        clock = _FakeClock()
        bot_id = "555555555555555555"
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(present=(bot_id, PERSON_ID))
        backend.guilds[SERVER_ID] = guild
        backend.guilds[SERVER_ID].presences[bot_id] = PresenceState.ONLINE
        emitted: list[Alert] = []
        cfg = _make_config(
            people=(PERSON_ID,),
            people_watch=True,
            bot_watch=True,
            offline=True,
            bots=(WatchedBotConfig(user_id=bot_id, name="SecurityBot"),),
        )
        with Store(tmp_path / "presence.db") as store:
            rt = _runtime(
                config=cfg,
                store=store,
                backend=backend,
                emitted=emitted,
                clock=clock,
            )
            await rt.run_poll()
            assert emitted == []
            assert backend.query_calls == [(SERVER_ID, (bot_id,))]
            assert PERSON_ID not in backend.query_calls[0][1]

    asyncio.run(_run())


def test_live_person_kick_during_poll_aborts_stale_poll_no_duplicate(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()

        class _BlockingBackend(FakeDiscordBackend):
            def __init__(self) -> None:
                super().__init__(watcher_user_id=WATCHER_ID)
                self.started = asyncio.Event()
                self.release = asyncio.Event()

            async def fetch_member(self, server_id: str, user_id: str) -> Any:
                if user_id == PERSON2_ID and not self.started.is_set():
                    self.started.set()
                    await self.release.wait()
                return await super().fetch_member(server_id, user_id)

        backend = _BlockingBackend()
        guild = _make_guild(present=(PERSON_ID, PERSON2_ID))
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        with Store(tmp_path / "person-race.db") as store:
            rt = _runtime(
                config=_make_config(people=(PERSON_ID, PERSON2_ID)),
                store=store,
                backend=backend,
                emitted=emitted,
                clock=clock,
            )
            # The poll has already seen PERSON_ID present and is waiting on PERSON2_ID.
            poll_task = asyncio.create_task(rt.run_poll())
            await asyncio.wait_for(backend.started.wait(), timeout=2.0)
            guild.members.pop(PERSON_ID)
            await rt.handle_audit_log_entry(
                SERVER_ID,
                AuditEntry(
                    entry_id="500000000000000100",
                    action="kick",
                    target_id=PERSON_ID,
                    target_name="TargetPerson",
                    actor_id=ACTOR_ID,
                    actor_name="ModActor",
                    created_at=clock.utc,
                ),
            )
            assert len(emitted) == 1
            backend.release.set()
            await asyncio.wait_for(poll_task, timeout=2.0)
            assert len(emitted) == 1
            # The stale "online" snapshot must not have resolved the live kick incident.
            active = rt.tracker.active_records()
            assert len(active) == 1
            assert active[0].key.kind is IncidentKind.PERSON_REMOVED
            assert active[0].state.value == "open"
            clock.advance(120)
            await rt.run_poll()
            assert len(emitted) == 1

    asyncio.run(_run())


def test_old_kick_not_blamed_for_new_leave_and_recent_kick_attributed_once(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        # 1. Old kick last year not blamed for a new departure.
        clock = _FakeClock()
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(present=(PERSON_ID,))
        backend.guilds[SERVER_ID] = guild
        backend.user_names[PERSON_ID] = "Leaver"
        emitted: list[Alert] = []
        with Store(tmp_path / "old-kick.db") as store:
            rt = _runtime(
                config=_make_config(),
                store=store,
                backend=backend,
                emitted=emitted,
                clock=clock,
            )
            await rt.run_poll()  # present, last seen now
            old_time = clock.utc - dt.timedelta(days=365)
            guild.audit_log.append(
                AuditEntry(
                    entry_id=str(utc_to_snowflake(old_time)),
                    action="kick",
                    target_id=PERSON_ID,
                    actor_id=ACTOR_ID,
                    actor_name="OldKicker",
                    created_at=old_time,
                )
            )
            del guild.members[PERSON_ID]
            clock.advance(120)
            await rt.run_poll()
            assert emitted == []
            clock.advance(120)
            await rt.run_poll()
            assert len(emitted) == 1
            alert = emitted[0]
            assert alert.severity is Severity.MEDIUM
            text = " ".join((alert.title, *alert.lines))
            assert "left, or was removed by a prune" in text
            assert "kicked" not in text.lower()
            assert "OldKicker" not in text
            assert any(call[1] == ("kick",) for call in backend.audit_log_calls)

        # 2. A recent kick missed live is found by the poll with actor attribution.
        clock2 = _FakeClock()
        backend2 = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild2 = _make_guild(present=(PERSON_ID,))
        backend2.guilds[SERVER_ID] = guild2
        backend2.user_names[PERSON_ID] = "KickedPerson"
        backend2.user_names[ACTOR_ID] = "ModKicker"
        emitted2: list[Alert] = []
        with Store(tmp_path / "recent-kick.db") as store2:
            rt2 = _runtime(
                config=_make_config(),
                store=store2,
                backend=backend2,
                emitted=emitted2,
                clock=clock2,
            )
            await rt2.run_poll()
            clock2.advance(120)
            kick_time = clock2.utc - dt.timedelta(seconds=30)
            kick_entry = AuditEntry(
                entry_id=str(int(utc_to_snowflake(kick_time)) + 1),
                action="kick",
                target_id=PERSON_ID,
                actor_id=ACTOR_ID,
                created_at=kick_time,
            )
            guild2.audit_log = [kick_entry]
            del guild2.members[PERSON_ID]
            await rt2.run_poll()
            assert len(emitted2) == 1
            alert2 = emitted2[0]
            assert alert2.severity is Severity.HIGH
            assert alert2.mention is True
            text2 = " ".join((alert2.title, *alert2.lines))
            assert "kicked by ModKicker" in text2
            assert PERSON_ID in text2 and ACTOR_ID in text2
            # The same audit event arriving live afterwards must not duplicate the alert.
            await rt2.handle_audit_log_entry(SERVER_ID, kick_entry)
            assert len(emitted2) == 1
            clock2.advance(120)
            await rt2.run_poll()
            assert len(emitted2) == 1

    asyncio.run(_run())


def test_person_role_changes_grade_both_directions_unknown_and_no_bot_wording(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        backend.guilds[SERVER_ID] = _make_guild(present=())
        backend.user_names[ACTOR_ID] = "ModByUser"
        emitted: list[Alert] = []
        with Store(tmp_path / "roles.db") as store:
            rt = _runtime(
                config=_make_config(),
                store=store,
                backend=backend,
                emitted=emitted,
                clock=clock,
            )

            async def _send(
                *,
                entry_suffix: int,
                added: tuple[AuditRoleChange, ...] = (),
                removed: tuple[AuditRoleChange, ...] = (),
                actor_name: str = "",
            ) -> Alert:
                before = len(emitted)
                await rt.handle_audit_log_entry(
                    SERVER_ID,
                    AuditEntry(
                        entry_id=f"50000000000000020{entry_suffix}",
                        action="member_role_update",
                        target_id=PERSON_ID,
                        target_name="Alice",
                        actor_id=ACTOR_ID,
                        actor_name=actor_name,
                        created_at=clock.utc,
                        roles_added=added,
                        roles_removed=removed,
                    ),
                )
                assert len(emitted) == before + 1
                return emitted[-1]

            admin = AuditRoleChange(ADMIN_ROLE, "Admin")
            color = AuditRoleChange(COLOR_ROLE, "Color")
            manage = AuditRoleChange(MANAGE_ROLE, "Moderator")

            gained = await _send(entry_suffix=1, added=(admin,), removed=(color,))
            assert gained.severity is Severity.HIGH
            assert gained.mention is True
            gained_text = " ".join((gained.title, *gained.lines))
            assert f"Roles added: Admin ({ADMIN_ROLE})" in gained_text
            assert f"Roles removed: Color ({COLOR_ROLE})" in gained_text
            assert f"Changed by: ModByUser ({ACTOR_ID})" in gained_text
            assert "Permissions: Administrator" in gained_text
            assert "bot" not in gained_text.lower()

            lost = await _send(entry_suffix=2, removed=(admin,), actor_name="ModExplicit")
            assert lost.severity is Severity.HIGH
            assert lost.mention is True
            lost_text = " ".join((lost.title, *lost.lines))
            assert f"Roles removed: Admin ({ADMIN_ROLE})" in lost_text
            assert "Roles added: none" in lost_text
            assert "ModExplicit" in lost_text
            assert "bot" not in lost_text.lower()

            low = await _send(entry_suffix=3, added=(color,))
            assert low.severity is Severity.LOW
            assert low.mention is False
            low_text = " ".join((low.title, *low.lines))
            assert f"Roles added: Color ({COLOR_ROLE})" in low_text
            assert "Permissions:" not in low_text
            assert "No Administrator or manage-level permissions" not in low_text
            assert "bot" not in low_text.lower()

            medium = await _send(entry_suffix=4, added=(manage,))
            assert medium.severity is Severity.MEDIUM
            assert medium.mention is False
            medium_text = " ".join((medium.title, *medium.lines))
            assert "Permissions: Kick Members, Manage Roles" in medium_text
            assert "bot" not in medium_text.lower()

            unknown = await _send(
                entry_suffix=5, added=(AuditRoleChange(DELETED_ROLE, "Deleted Role"),)
            )
            assert unknown.severity is Severity.MEDIUM
            assert unknown.mention is False
            unknown_text = " ".join((unknown.title, *unknown.lines))
            assert f"Roles added: Deleted Role ({DELETED_ROLE})" in unknown_text
            assert "Changed role permissions: unknown" in unknown_text
            assert "Permissions unknown (bot left or lookup failed)" not in unknown_text
            assert rt.tracker.active_records() == ()

    asyncio.run(_run())


def _real_guild_for_people() -> discord.Guild:
    def _role_payload(
        role_id: int, name: str, position: int, permissions: str
    ) -> dict[str, object]:
        return {
            "id": str(role_id),
            "name": name,
            "color": 0,
            "hoist": False,
            "position": position,
            "permissions": permissions,
            "managed": False,
            "mentionable": False,
            "colors": {"primary_color": 0, "secondary_color": None, "tertiary_color": None},
            "flags": 0,
        }

    data: dict[str, object] = {
        "id": SERVER_ID,
        "name": "Real Guild",
        "owner_id": "1",
        "roles": [
            _role_payload(int(SERVER_ID), "@everyone", 0, "0"),
            _role_payload(int(ADMIN_ROLE), "Admin", 1, str(ADMINISTRATOR_BIT)),
            _role_payload(int(COLOR_ROLE), "Color", 2, "0"),
            _role_payload(int(WATCHER_ROLE), "Watcher", 3, str(VIEW_AUDIT_LOG_BIT)),
        ],
        "channels": [],
        "emojis": [],
        "features": [],
        "members": [],
        "member_count": 1,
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

    return discord.Guild(data=cast(Any, data), state=cast(Any, _State()))


def _real_audit_entry(
    guild: discord.Guild,
    *,
    action: discord.AuditLogAction,
    target_id: int,
    actor_id: int,
    entry_id: int,
    changes: list[dict[str, object]] | None = None,
) -> discord.AuditLogEntry:
    data: dict[str, object] = {
        "id": str(entry_id),
        "action_type": action.value,
        "target_id": str(target_id),
        "user_id": str(actor_id),
        "changes": [] if changes is None else changes,
    }
    return discord.AuditLogEntry(
        users={},
        integrations={},
        app_commands={},
        automod_rules={},
        webhooks={},
        data=cast(Any, data),
        guild=guild,
    )


@pytest.mark.parametrize(
    ("action", "verb"),
    [
        (discord.AuditLogAction.kick, "kicked"),
        (discord.AuditLogAction.ban, "banned"),
    ],
)
def test_real_discord_kick_and_ban_audit_objects_drive_person_alerts(
    action: discord.AuditLogAction, verb: str, tmp_path: Path
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        backend.guilds[SERVER_ID] = _make_guild(present=())
        backend.user_names[PERSON_ID] = "RealTarget"
        backend.user_names[ACTOR_ID] = "RealMod"
        real_guild = _real_guild_for_people()
        raw_entry = _real_audit_entry(
            real_guild,
            action=action,
            target_id=int(PERSON_ID),
            actor_id=int(ACTOR_ID),
            entry_id=int(utc_to_snowflake(clock.utc)) + 1,
        )
        converted = convert_audit_entry(raw_entry)
        assert converted is not None
        assert converted.action == action.name
        assert converted.target_id == PERSON_ID
        assert converted.target_name == ""
        assert converted.actor_id == ACTOR_ID
        assert converted.actor_name == ""

        emitted: list[Alert] = []
        with Store(tmp_path / f"real-{action.name}.db") as store:
            rt = _runtime(
                config=_make_config(),
                store=store,
                backend=backend,
                emitted=emitted,
                clock=clock,
            )
            await rt.handle_audit_log_entry(SERVER_ID, converted)
            assert len(emitted) == 1
            alert = emitted[0]
            assert alert.severity is Severity.HIGH
            assert alert.mention is True
            text = " ".join((alert.title, *alert.lines))
            assert verb in text
            assert "RealTarget" in text and "RealMod" in text
            assert PERSON_ID in text and ACTOR_ID in text
            assert PERSON_ID in backend.user_name_calls
            assert ACTOR_ID in backend.user_name_calls

    asyncio.run(_run())


def test_real_discord_member_role_update_audit_object_grades_and_lists_roles(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        real_guild = _real_guild_for_people()
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        fake_guild = _make_guild(present=())
        fake_guild.role_permissions.update(
            {str(role.id): role.permissions.value for role in real_guild.roles}
        )
        backend.guilds[SERVER_ID] = fake_guild
        backend.user_names[PERSON_ID] = "RealTarget"
        backend.user_names[ACTOR_ID] = "RealMod"
        emitted: list[Alert] = []
        with Store(tmp_path / "real-roles.db") as store:
            rt = _runtime(
                config=_make_config(),
                store=store,
                backend=backend,
                emitted=emitted,
                clock=clock,
            )
            base_id = int(utc_to_snowflake(clock.utc))
            raw = _real_audit_entry(
                real_guild,
                action=discord.AuditLogAction.member_role_update,
                target_id=int(PERSON_ID),
                actor_id=int(ACTOR_ID),
                entry_id=base_id + 1,
                changes=[
                    {
                        "key": "$add",
                        "new_value": [
                            {"id": ADMIN_ROLE, "name": "Admin"},
                            {"id": DELETED_ROLE, "name": "Deleted Role"},
                        ],
                    },
                    {"key": "$remove", "new_value": [{"id": COLOR_ROLE, "name": "Color"}]},
                ],
            )
            converted = convert_audit_entry(raw)
            assert converted is not None
            assert converted.action == "member_role_update"
            assert [r.role_id for r in converted.roles_added] == [ADMIN_ROLE, DELETED_ROLE]
            assert [r.role_name for r in converted.roles_added] == ["Admin", "Deleted Role"]
            assert [r.role_id for r in converted.roles_removed] == [COLOR_ROLE]
            assert [r.role_name for r in converted.roles_removed] == ["Color"]

            await rt.handle_audit_log_entry(SERVER_ID, converted)
            assert len(emitted) == 1
            alert = emitted[0]
            assert alert.severity is Severity.HIGH
            assert alert.mention is True
            text = " ".join((alert.title, *alert.lines))
            assert "RealTarget" in text and "RealMod" in text
            assert f"Admin ({ADMIN_ROLE})" in text
            assert f"Deleted Role ({DELETED_ROLE})" in text
            assert f"Color ({COLOR_ROLE})" in text
            assert "Permissions: Administrator" in text

            # A real audit diff with only a deleted role has unknown permissions -> MEDIUM.
            raw2 = _real_audit_entry(
                real_guild,
                action=discord.AuditLogAction.member_role_update,
                target_id=int(PERSON_ID),
                actor_id=int(ACTOR_ID),
                entry_id=base_id + 2,
                changes=[
                    {
                        "key": "$add",
                        "new_value": [{"id": "999999999999999999", "name": "OnlyDeleted"}],
                    }
                ],
            )
            converted2 = convert_audit_entry(raw2)
            assert converted2 is not None
            assert converted2.roles_added == (AuditRoleChange("999999999999999999", "OnlyDeleted"),)
            await rt.handle_audit_log_entry(SERVER_ID, converted2)
            assert len(emitted) == 2
            unknown = emitted[1]
            assert unknown.severity is Severity.MEDIUM
            assert unknown.mention is False
            unknown_text = " ".join((unknown.title, *unknown.lines))
            assert "Roles added: OnlyDeleted (999999999999999999)" in unknown_text
            assert "Changed role permissions: unknown" in unknown_text

    asyncio.run(_run())


@pytest.mark.parametrize("mode", ["removed", "disabled"])
def test_remove_person_or_disable_module_closes_incident_without_back_message(
    mode: str, tmp_path: Path
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(present=())
        backend.guilds[SERVER_ID] = guild
        emitted: list[Alert] = []
        with Store(tmp_path / f"close-{mode}.db") as store:
            cfg = _make_config()
            rt = _runtime(
                config=cfg,
                store=store,
                backend=backend,
                emitted=emitted,
                clock=clock,
            )
            await rt.handle_audit_log_entry(
                SERVER_ID,
                AuditEntry(
                    entry_id="500000000000000100",
                    action="kick",
                    target_id=PERSON_ID,
                    target_name="TargetPerson",
                    actor_id=ACTOR_ID,
                    actor_name="ModActor",
                    created_at=clock.utc,
                ),
            )
            assert len(emitted) == 1
            assert store.list_incidents()
            if mode == "removed":
                new_cfg = replace(
                    cfg,
                    servers=(replace(cfg.servers[0], people=()),),
                )
            else:
                new_cfg = replace(cfg, modules=replace(cfg.modules, people_watch=False))
            rt.update_config(new_cfg)
            assert rt.tracker.active_records() == ()
            assert store.list_incidents() == []
            guild.members[PERSON_ID] = _member(PERSON_ID, "TargetPerson")
            clock.advance(120)
            await rt.run_poll()
            clock.advance(120)
            await rt.run_poll()
            assert len(emitted) == 1  # no "is back" resolved message

    asyncio.run(_run())


def test_load_persisted_state_loads_both_person_incident_kinds_and_prunes_unmonitored(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        db_path = tmp_path / "both-kinds.db"
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        guild = _make_guild(present=())
        backend.guilds[SERVER_ID] = guild
        cfg = _make_config(people=(PERSON_ID, PERSON2_ID))
        emitted: list[Alert] = []
        with Store(db_path) as store:
            rt = _runtime(
                config=cfg,
                store=store,
                backend=backend,
                emitted=emitted,
                clock=clock,
            )
            await rt.handle_audit_log_entry(
                SERVER_ID,
                AuditEntry(
                    entry_id="500000000000000100",
                    action="ban",
                    target_id=PERSON_ID,
                    target_name="BannedPerson",
                    actor_id=ACTOR_ID,
                    actor_name="Mod",
                    created_at=clock.utc,
                ),
            )
            # Person 2 leaves via two polls so the MEDIUM left incident posts.
            await rt.run_poll()
            assert len(emitted) == 1
            clock.advance(120)
            await rt.run_poll()
            assert len(emitted) == 2
            assert emitted[1].severity is Severity.MEDIUM
            kinds = {row.kind for row in store.list_incidents()}
            assert kinds == {"person_removed", "person_left"}

        with Store(db_path) as store2:
            rt2 = _runtime(
                config=cfg,
                store=store2,
                backend=backend,
                emitted=emitted,
                clock=clock,
            )
            carried = rt2.load_persisted_state()
            assert len(carried) == 2
            active = {r.key.kind for r in rt2.tracker.active_records()}
            assert active == {IncidentKind.PERSON_REMOVED, IncidentKind.PERSON_LEFT}
            # Still absent: no duplicate open alerts after restart.
            count_before = len(emitted)
            clock.advance(120)
            await rt2.run_poll()
            assert len(emitted) == count_before

        # A stored row whose person is no longer monitored is pruned on load, silently.
        with Store(db_path) as store3:
            rt3 = _runtime(
                config=_make_config(people=()),
                store=store3,
                backend=backend,
                emitted=emitted,
                clock=clock,
            )
            assert rt3.load_persisted_state() == []
            assert store3.list_incidents() == []
            assert len(emitted) == 2

    asyncio.run(_run())


def test_mask_config_for_intents_masks_people_watch_without_moderation() -> None:
    cfg = _make_config(
        people_watch=True,
        bot_watch=True,
        offline=True,
        bot_added=True,
        channel_watch=True,
    )
    no_moderation = discord.Intents.none()
    no_moderation.guilds = True
    no_moderation.presences = True
    no_moderation.guild_messages = True
    masked = mask_config_for_intents(cfg, no_moderation)
    assert masked.modules.people_watch is False
    assert masked.modules.bot_added is False
    assert masked.modules.bot_watch.enabled is False
    assert masked.modules.bot_watch.offline is True
    assert masked.modules.channel_watch is True

    moderation_no_presence = discord.Intents.none()
    moderation_no_presence.guilds = True
    moderation_no_presence.moderation = True
    moderation_no_presence.guild_messages = True
    masked2 = mask_config_for_intents(cfg, moderation_no_presence)
    assert masked2.modules.people_watch is True
    assert masked2.modules.bot_added is True
    assert masked2.modules.bot_watch.enabled is True
    assert masked2.modules.bot_watch.offline is False
    assert masked2.modules.channel_watch is True

    no_messages = discord.Intents.none()
    no_messages.guilds = True
    no_messages.moderation = True
    no_messages.presences = True
    masked3 = mask_config_for_intents(cfg, no_messages)
    assert masked3.modules.people_watch is True
    assert masked3.modules.channel_watch is False


def test_unknown_future_incident_kind_is_skipped_on_load(tmp_path: Path) -> None:
    clock = _FakeClock()
    with Store(tmp_path / "future-kind.db") as store:
        store.upsert_incident(
            IncidentRow(
                incident_key="future_kind:111111111111111111:222222222222222222",
                kind="future_kind",
                server_id=SERVER_ID,
                target_id="222222222222222222",
                severity="high",
                state="open",
                opened_at=clock.utc,
                clearing_since=None,
                payload_json="{}",
            )
        )
        tracker = IncidentTracker(offline_after_seconds=240, store=store)
        assert tracker.load_from_store(now=clock.mono, utc_now=clock.utc) == []
        assert tracker.active_records() == ()
        assert store.list_incidents() == []


def test_person_alert_names_are_escaped_for_every_destination(tmp_path: Path) -> None:
    async def _run() -> None:
        clock = _FakeClock()
        backend = FakeDiscordBackend(watcher_user_id=WATCHER_ID)
        backend.guilds[SERVER_ID] = _make_guild(present=())
        backend.user_names[PERSON_ID] = "Evil @everyone [x](https://evil.example)"
        backend.user_names[ACTOR_ID] = "Bad_@here <@123456789012345678>"
        emitted: list[Alert] = []
        with Store(tmp_path / "escape.db") as store:
            rt = _runtime(
                config=_make_config(),
                store=store,
                backend=backend,
                emitted=emitted,
                clock=clock,
            )
            await rt.handle_audit_log_entry(
                SERVER_ID,
                AuditEntry(
                    entry_id="500000000000000100",
                    action="kick",
                    target_id=PERSON_ID,
                    actor_id=ACTOR_ID,
                    created_at=clock.utc,
                ),
            )
            assert len(emitted) == 1
            alert = emitted[0]

            slack = render_slack(
                alert,
                SlackAlertConfig(
                    name="s",
                    webhook_env="SLACK",
                    webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok"),
                    mention="<!here>",
                ),
            )
            telegram_html = render_telegram_html(
                alert,
                TelegramAlertConfig(
                    name="t",
                    token_env="TELEGRAM_BOT_TOKEN",
                    token=SecretStr("123456:ABCDEF"),
                    chat_id="-1001",
                    mention="@oncall",
                ),
            )
            telegram_plain = render_telegram_plain(
                alert,
                TelegramAlertConfig(
                    name="t",
                    token_env="TELEGRAM_BOT_TOKEN",
                    token=SecretStr("123456:ABCDEF"),
                    chat_id="-1001",
                    mention="@oncall",
                ),
            )
            webhook = render_discord_webhook(
                alert,
                DiscordWebhookAlertConfig(
                    name="w",
                    url_env="DISCORD_ALERT_WEBHOOK",
                    webhook_url=SecretStr(
                        "https://discord.com/api/webhooks/111111111111111111/tok"
                    ),
                    webhook_id="111111111111111111",
                    mention_role="222222222222222222",
                ),
            )
            for rendered in (slack, telegram_html, telegram_plain, webhook.content):
                assert "https://evil.example" not in rendered
                assert "@everyone" not in rendered
                assert "@here" not in rendered
                assert "Bad_@here" not in rendered
                assert "<@123456789012345678>" not in rendered
            assert webhook.allowed_mentions == {
                "parse": [],
                "roles": ["222222222222222222"],
                "users": [],
            }

    asyncio.run(_run())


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


def _people_setup_responses(message: dict[str, Any]) -> tuple[str, bool, bool]:
    text = str(message["content"])
    ephemeral = bool(message.get("ephemeral"))
    allowed = message.get("allowed_mentions")
    mentions_disabled = allowed is not None and allowed.to_dict() == {"parse": []}
    return text, ephemeral, mentions_disabled


def test_setup_people_add_remove_autocomplete_limits_and_module_toggle(tmp_path: Path) -> None:
    async def _run() -> None:
        owner_id = 222222222222222222
        other_id = 333333333333333333
        outsider_server = "111111111111111112"
        env = {
            "DISCORD_TOKEN": "SUPER_SECRET_PEOPLE_SETUP_TOKEN",
            "WATCH_SERVERS": SERVER_ID,
        }
        with Store(tmp_path / "people-setup.db") as store:
            ctrl = SetupController(store=store, env=env)
            reloaded: list[AppConfig] = []
            audit_alerts: list[Alert] = []

            async def _on_updated(new_cfg: AppConfig) -> None:
                reloaded.append(new_cfg)

            client = DiscordPyClient(
                config=ctrl.current_config(),
                setup_controller=ctrl,
                on_config_updated=_on_updated,
                enqueue_audit_alert=audit_alerts.append,
            )
            cast(Any, client)._connection.user = SimpleNamespace(id=int(WATCHER_ID))
            client.operator_ids = frozenset({str(owner_id)})

            class _FakeGuild:
                def __init__(self) -> None:
                    self.id = int(SERVER_ID)
                    self.name = "Owner Server"
                    self.owner_id = owner_id
                    self.unavailable = False
                    self.cached_members: dict[int, Any] = {}

                def get_member(self, uid: int) -> Any:
                    return self.cached_members.get(uid)

            guild = _FakeGuild()
            grp = cast(Any, client.tree.get_command("setup"))

            # Add a member: defers, escapes the name, stores only the ID, reloads, audits.
            member = SimpleNamespace(
                id=int(PERSON_ID),
                bot=False,
                guild=SimpleNamespace(id=int(SERVER_ID)),
                display_name="Alice\n**Admin**",
                name="alice",
            )
            add_inter = _FakeInteraction(user_id=owner_id, guild=guild)
            await grp.people.callback(grp, add_inter, add=member)
            assert add_inter.response.deferred is True
            assert len(add_inter.followup.messages) == 1
            text, ephemeral, mentions_disabled = _people_setup_responses(
                add_inter.followup.messages[0]
            )
            assert ephemeral and mentions_disabled
            assert "Watching person" in text and PERSON_ID in text and "Alice" in text
            assert "\n" not in text
            assert "SUPER_SECRET_PEOPLE_SETUP_TOKEN" not in text
            assert reloaded[-1].servers[0].people == (PERSON_ID,)
            assert len(audit_alerts) == 1
            assert audit_alerts[0].severity is Severity.LOW
            assert audit_alerts[0].bypass_min_severity is True
            raw_saved = store.get_guild_setup(SERVER_ID) or ""
            assert PERSON_ID in raw_saved
            assert "Alice" not in raw_saved and "Admin" not in raw_saved

            # Bots are refused and pointed to /setup bot-add.
            bot_inter = _FakeInteraction(user_id=owner_id, guild=guild)
            await grp.people.callback(
                grp,
                bot_inter,
                add=SimpleNamespace(
                    id=888888888888888888,
                    bot=True,
                    guild=SimpleNamespace(id=int(SERVER_ID)),
                    display_name="HelperBot",
                ),
            )
            assert bot_inter.response.deferred is False
            bot_text = bot_inter.response.messages[0]["content"]
            assert "/setup bot-add" in bot_text
            assert "bot" in bot_text.lower()
            _, bot_ephemeral, bot_mentions_disabled = _people_setup_responses(
                bot_inter.response.messages[0]
            )
            assert bot_ephemeral and bot_mentions_disabled
            assert len(reloaded) == 1 and len(audit_alerts) == 1

            # People not in this server are refused.
            outside_inter = _FakeInteraction(user_id=owner_id, guild=guild)
            await grp.people.callback(
                grp,
                outside_inter,
                add=SimpleNamespace(
                    id=int(PERSON2_ID),
                    bot=False,
                    guild=SimpleNamespace(id=int(outsider_server)),
                    display_name="Outsider",
                ),
            )
            assert "isn't in this server" in outside_inter.response.messages[0]["content"]
            assert len(reloaded) == 1 and len(audit_alerts) == 1

            # Missing both options is rejected without defer.
            no_opt_inter = _FakeInteraction(user_id=owner_id, guild=guild)
            await grp.people.callback(grp, no_opt_inter)
            no_opt_text = no_opt_inter.response.messages[0]["content"]
            assert "add" in no_opt_text and "remove" in no_opt_text

            # Remove a typed ID with BOM/whitespace.
            remove_inter = _FakeInteraction(user_id=owner_id, guild=guild)
            await grp.people.callback(grp, remove_inter, remove=f"\ufeff{PERSON_ID} \r\n")
            assert remove_inter.response.deferred is True
            remove_text, remove_ephemeral, remove_mentions_disabled = _people_setup_responses(
                remove_inter.followup.messages[0]
            )
            assert remove_ephemeral and remove_mentions_disabled
            assert "Removed watched person" in remove_text and PERSON_ID in remove_text
            assert reloaded[-1].servers[0].people == ()
            assert len(audit_alerts) == 2

            # Unknown typed ID: clear invalid-option error, no write, no reload, no audit.
            bad_inter = _FakeInteraction(user_id=owner_id, guild=guild)
            await grp.people.callback(grp, bad_inter, remove=PERSON2_ID)
            assert bad_inter.response.deferred is True
            bad_text, bad_ephemeral, bad_mentions_disabled = _people_setup_responses(
                bad_inter.followup.messages[0]
            )
            assert bad_text.startswith("Invalid people option:")
            assert PERSON2_ID in bad_text
            assert bad_ephemeral and bad_mentions_disabled
            assert len(reloaded) == 2 and len(audit_alerts) == 2
            assert (store.get_guild_setup(SERVER_ID) or "").count(PERSON2_ID) == 0

            # Re-add for autocomplete checks; cached names are plain sanitized text.
            re_add_inter = _FakeInteraction(user_id=owner_id, guild=guild)
            await grp.people.callback(
                grp,
                re_add_inter,
                add=SimpleNamespace(
                    id=int(PERSON_ID),
                    bot=False,
                    guild=SimpleNamespace(id=int(SERVER_ID)),
                    display_name="Alice\n**Admin**",
                    name="alice",
                ),
            )
            assert len(reloaded) == 3 and len(audit_alerts) == 3
            guild.cached_members[int(PERSON_ID)] = SimpleNamespace(
                id=int(PERSON_ID),
                display_name="Alice_Mod [x](https://evil.example) " + "A" * 140,
                name="alice_mod",
            )
            owner_inter = _FakeInteraction(user_id=owner_id, guild=guild)
            choices = await grp._watched_person_autocomplete(owner_inter, "")
            assert [c.value for c in choices] == [PERSON_ID]
            label = choices[0].name
            assert PERSON_ID in label
            assert len(label) <= 100
            assert "\n" not in label
            assert "\\" not in label
            assert "A" * 80 not in label
            searched = await grp._watched_person_autocomplete(owner_inter, "alice_mod")
            assert [c.value for c in searched] == [PERSON_ID]
            # Name search is plain text, not backslash-escaped.
            assert "alice_mod" in searched[0].name.lower()
            # Non-owner and untrusted server callers get no suggestions.
            assert (
                await grp._watched_person_autocomplete(
                    _FakeInteraction(user_id=other_id, guild=guild), ""
                )
                == []
            )
            stranger_guild = SimpleNamespace(
                id=int(outsider_server),
                name="Stranger Server",
                owner_id=owner_id,
                unavailable=False,
            )
            assert (
                await grp._watched_person_autocomplete(
                    _FakeInteraction(user_id=owner_id, guild=stranger_guild), ""
                )
                == []
            )

            # Uncached member still suggests the watched ID.
            guild.cached_members.clear()
            fallback_choices = await grp._watched_person_autocomplete(owner_inter, "")
            assert [c.value for c in fallback_choices] == [PERSON_ID]
            assert PERSON_ID in fallback_choices[0].name

            # Runtime's in-memory last-known name (never persisted) feeds suggestions too.
            def _runtime_name(sid: str, pid: str) -> str | None:
                return "Runtime_Alice" if sid == SERVER_ID and pid == PERSON_ID else None

            client.runtime = cast(
                Any,
                SimpleNamespace(person_display_name=_runtime_name),
            )
            runtime_choices = await grp._watched_person_autocomplete(owner_inter, "runtime_alice")
            assert [c.value for c in runtime_choices] == [PERSON_ID]
            assert "Runtime_Alice" in runtime_choices[0].name
            client.runtime = None

            # /setup modules toggles people_watch.
            mod_inter = _FakeInteraction(user_id=owner_id, guild=guild)
            await grp.modules.callback(grp, mod_inter, people_watch=False)
            assert mod_inter.response.deferred is True
            mod_text = mod_inter.followup.messages[0]["content"]
            assert "people_watch=off" in mod_text
            assert reloaded[-1].modules.people_watch is False
            assert len(audit_alerts) == 4

            # Status lists watched people,
            status_inter = _FakeInteraction(user_id=owner_id, guild=guild)
            await grp.status.callback(grp, status_inter)
            status_text = status_inter.response.messages[0]["content"]
            assert "**Watched people in this server** *(user IDs only)*" in status_text
            assert f"- `{PERSON_ID}`" in status_text
            assert "`people_watch`: off" in status_text
            assert "Alice" not in status_text

            await client.close()

    asyncio.run(_run())


def test_setup_modules_enabling_people_watch_without_moderation_intent_needs_restart(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        owner_id = 222222222222222222
        env = {
            "DISCORD_TOKEN": "FAKE_MODULE_PEOPLE_TOKEN",
            "WATCH_SERVERS": SERVER_ID,
            "WATCH_BOT_WATCH": "false",
            "WATCH_BOT_ADDED": "false",
            "WATCH_CHANNEL_WATCH": "false",
            "WATCH_PEOPLE_WATCH": "false",
        }
        with Store(tmp_path / "module-people.db") as store:
            ctrl = SetupController(store=store, env=env)
            reloaded: list[AppConfig] = []
            audit_alerts: list[Alert] = []

            async def _on_updated(new_cfg: AppConfig) -> None:
                reloaded.append(new_cfg)

            client = DiscordPyClient(
                config=ctrl.current_config(),
                setup_controller=ctrl,
                on_config_updated=_on_updated,
                enqueue_audit_alert=audit_alerts.append,
            )
            cast(Any, client)._connection.user = SimpleNamespace(id=int(WATCHER_ID))
            assert client.intents.moderation is False
            guild = SimpleNamespace(
                id=int(SERVER_ID), name="Owner Server", owner_id=owner_id, unavailable=False
            )
            grp = cast(Any, client.tree.get_command("setup"))
            inter = _FakeInteraction(user_id=owner_id, guild=guild)
            await grp.modules.callback(grp, inter, people_watch=True)
            assert inter.response.deferred is True
            text, ephemeral, mentions_disabled = _people_setup_responses(inter.followup.messages[0])
            assert "people_watch=on" in text
            assert "Restart the watcher" in text
            assert ephemeral and mentions_disabled
            assert ctrl.current_config().modules.people_watch is True
            assert client.current_config.modules.people_watch is False
            assert reloaded[-1].modules.people_watch is False
            assert len(audit_alerts) == 1
            restarted = DiscordPyClient(config=ctrl.current_config(), setup_controller=ctrl)
            try:
                assert restarted.intents.moderation is True
                assert restarted.current_config.modules.people_watch is True
            finally:
                await restarted.close()
            await client.close()

    asyncio.run(_run())


def test_setup_people_enforces_25_limit_through_command(tmp_path: Path) -> None:
    async def _run() -> None:
        owner_id = 222222222222222222
        env = {
            "DISCORD_TOKEN": "FAKE_SETUP_PEOPLE_LIMIT",
            "WATCH_SERVERS": SERVER_ID,
        }
        with Store(tmp_path / "people-limit.db") as store:
            ctrl = SetupController(store=store, env=env)
            for idx in range(25):
                ctrl.add_person(SERVER_ID, user_id=str(710000000000000000 + idx))
            reloaded: list[AppConfig] = []
            audit_alerts: list[Alert] = []

            async def _on_updated(new_cfg: AppConfig) -> None:
                reloaded.append(new_cfg)

            client = DiscordPyClient(
                config=ctrl.current_config(),
                setup_controller=ctrl,
                on_config_updated=_on_updated,
                enqueue_audit_alert=audit_alerts.append,
            )
            cast(Any, client)._connection.user = SimpleNamespace(id=int(WATCHER_ID))
            client.operator_ids = frozenset({str(owner_id)})
            guild = SimpleNamespace(
                id=int(SERVER_ID), name="Owner Server", owner_id=owner_id, unavailable=False
            )
            grp = cast(Any, client.tree.get_command("setup"))
            choices = await grp._watched_person_autocomplete(
                _FakeInteraction(user_id=owner_id, guild=guild), ""
            )
            assert len(choices) == 25
            assert {c.value for c in choices} == {
                str(710000000000000000 + idx) for idx in range(25)
            }
            inter = _FakeInteraction(user_id=owner_id, guild=guild)
            await grp.people.callback(
                grp,
                inter,
                add=SimpleNamespace(
                    id=710000000000000025,
                    bot=False,
                    guild=SimpleNamespace(id=int(SERVER_ID)),
                    display_name="One Too Many",
                ),
            )
            assert inter.response.deferred is True
            text, ephemeral, mentions_disabled = _people_setup_responses(inter.followup.messages[0])
            assert text.startswith("Invalid people option:")
            assert "25" in text
            assert ephemeral and mentions_disabled
            assert reloaded == [] and audit_alerts == []
            saved = json.loads(store.get_guild_setup(SERVER_ID) or "{}")
            assert len(saved["people"]) == 25
            assert "710000000000000025" not in saved["people"]
            await client.close()

    asyncio.run(_run())

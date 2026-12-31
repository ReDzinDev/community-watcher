"""The access_watch module: webhooks made or moved, and roles that gain dangerous permissions."""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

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
from community_watcher.core.channels import (
    ChannelKind,
    ChannelSnapshot,
    PermissionOverwrite,
)
from community_watcher.core.grading import (
    ADMINISTRATOR_BIT,
    BAN_MEMBERS_BIT,
    KICK_MEMBERS_BIT,
    MANAGE_NICKNAMES_BIT,
    MANAGE_WEBHOOKS_BIT,
    MODERATE_MEMBERS_BIT,
)
from community_watcher.gateway import (
    ROLE_GIVEN_NOTE,
    ROLE_NOTE,
    WEBHOOK_NOTE,
    AuditEntry,
    AuditRoleChange,
    DiscordPyClient,
    MemberDetails,
    MemberLookupOutcome,
    RoleSnapshot,
    WatcherRuntime,
    convert_audit_entry,
    mask_config_for_intents,
    utc_to_snowflake,
)
from community_watcher.setup_state import SetupController
from community_watcher.store import Store
from tests.fake_gateway import FakeDiscordBackend, FakeGuildState

SERVER = "111111111111111111"
WATCHER = "999000000000000001"
HUMAN, BOT = "777000000000000001", "777000000000000002"
ROLE, MEMBER_ROLE = "400000000000000001", "400000000000000002"
HOOK = "600000000000000001"
NEWS, CHAT = "500000000000000001", "500000000000000002"
VIEW_AND_SEND = (1 << 10) | (1 << 11)
NOW = dt.datetime(2026, 12, 27, 12, 0, tzinfo=dt.UTC)
TOKEN = "FAKE_WEBHOOK_SECRET_VALUE"


def _config(**modules: bool) -> AppConfig:
    on = {"access_watch": True, "bot_added": True, **modules}
    return AppConfig(
        discord_token_env="DISCORD_TOKEN",
        discord_token=SecretStr("fake-token"),
        modules=ModulesConfig(bot_watch=BotWatchModuleConfig(), **on),
        servers=(
            ServerConfig(id=SERVER, bots=(), channels=ChannelWatchConfig(member_role=MEMBER_ROLE)),
        ),
        alerts=(),
    )


def _member(user_id: str, name: str, *, is_bot: bool) -> MemberDetails:
    return MemberDetails(user_id, name.lower(), name, is_bot, (), (), None)


class _World:
    """A server, and a Watcher that can be stopped and started again."""

    def __init__(self, tmp_path: Path, config: AppConfig | None = None) -> None:
        self.now = NOW
        self.alerts: list[Alert] = []
        self.fail_sends = 0
        self.config = config or _config()
        self.backend = FakeDiscordBackend(watcher_user_id=WATCHER)
        self.guild = FakeGuildState(
            guild_id=SERVER,
            name="My Server",
            everyone_role_id=SERVER,
            role_permissions={SERVER: VIEW_AND_SEND, MEMBER_ROLE: 0, ROLE: 0},
            members={
                HUMAN: _member(HUMAN, "Mallory", is_bot=False),
                BOT: _member(BOT, "Proxy", is_bot=True),
            },
            channels=[
                ChannelSnapshot(
                    NEWS, SERVER, "rules", ChannelKind.TEXT,
                    (PermissionOverwrite(SERVER, "role", 0, 1 << 11),), None,
                ),
                ChannelSnapshot(CHAT, SERVER, "chat", ChannelKind.TEXT, (), None),
            ],
        )  # fmt: skip
        self.backend.guilds[SERVER] = self.guild
        self.store = Store(tmp_path / "w.db")
        self.start()

    def start(self) -> None:
        self.runtime = WatcherRuntime(
            config=self.config,
            store=self.store,
            backend=self.backend,
            enqueue_alert=self._send,
            utc_clock=lambda: self.now,
            settle_delay_seconds=0.0,
        )
        self.runtime.mark_catchup_pending()

    def _send(self, alert: Alert) -> None:
        if self.fail_sends:
            self.fail_sends -= 1
            raise OSError("disk full")
        self.alerts.append(alert)

    def entry(self, action: str, **changes: Any) -> AuditEntry:
        """A new audit-log entry, a second after the one before."""
        self.now += dt.timedelta(seconds=1)
        values: dict[str, Any] = {
            "target_id": HOOK if action.startswith("webhook") else ROLE,
            "target_name": "Thing",
            "actor_id": HUMAN,
            "actor_name": "",
            **changes,
        }
        entry = AuditEntry(
            entry_id=utc_to_snowflake(self.now), action=action, created_at=self.now, **values
        )
        self.guild.audit_log.append(entry)
        return entry

    async def live(self, action: str, **changes: Any) -> AuditEntry:
        entry = self.entry(action, **changes)
        await self.runtime.handle_audit_log_entry(SERVER, entry)
        return entry

    async def catch_up(self) -> None:
        await self.runtime.run_audit_catchup(SERVER)


def _run(tmp_path: Path, story: Callable[[_World], Any], config: AppConfig | None = None) -> _World:
    world = _World(tmp_path, config)

    async def _go() -> None:
        await world.catch_up()
        await story(world)

    try:
        asyncio.run(_go())
    finally:
        world.store.close()
    return world


# --- What each alert says ---


@pytest.mark.parametrize(
    ("action", "changes", "severity", "title", "lines"),
    [
        pytest.param(
            "role_update",
            {"permissions_before": 0, "permissions_after": BAN_MEMBERS_BIT},
            Severity.MEDIUM,
            "Role gained dangerous permissions in My Server",
            (
                f'Role: "Thing" (ID: {ROLE})',
                f"Changed by: Mallory ({HUMAN})",
                "Permissions gained: Ban Members",
                ROLE_NOTE,
            ),
            id="one permission",
        ),
        pytest.param(
            "role_update",
            {
                "permissions_before": KICK_MEMBERS_BIT | MODERATE_MEMBERS_BIT,
                "permissions_after": KICK_MEMBERS_BIT | MODERATE_MEMBERS_BIT | BAN_MEMBERS_BIT,
            },
            Severity.HIGH,
            "Role gained dangerous permissions in My Server",
            (
                f'Role: "Thing" (ID: {ROLE})',
                f"Changed by: Mallory ({HUMAN})",
                "Permissions gained: Ban Members",
                "With those it had: Kick Members, Ban Members, Timeout Members",
                ROLE_NOTE,
            ),
            id="one at a time adds up",
        ),
        pytest.param(
            "role_create",
            {"permissions_after": ADMINISTRATOR_BIT, "actor_id": None},
            Severity.HIGH,
            "New role with dangerous permissions in My Server",
            (
                f'Role: "Thing" (ID: {ROLE})',
                "Created by: unknown user",
                "Permissions gained: Administrator",
                ROLE_NOTE,
            ),
            id="new role",
        ),
        pytest.param(
            "role_update",
            {
                "target_id": SERVER,
                "target_name": "@everyone",
                "permissions_after": MANAGE_WEBHOOKS_BIT,
            },
            Severity.HIGH,
            "Role gained dangerous permissions in My Server",
            (
                "Role: @everyone, which every member has",
                f"Changed by: Mallory ({HUMAN})",
                "Permissions gained: Manage Webhooks",
                ROLE_NOTE,
            ),
            id="everyone",
        ),
        pytest.param(
            "role_update",
            {
                "target_id": MEMBER_ROLE,
                "target_name": "Verified",
                "permissions_after": MANAGE_WEBHOOKS_BIT,
            },
            Severity.HIGH,
            "Role gained dangerous permissions in My Server",
            (
                f'Role: "Verified" (ID: {MEMBER_ROLE})',
                "This is the member role, so ordinary members have it.",
                f"Changed by: Mallory ({HUMAN})",
                "Permissions gained: Manage Webhooks",
                ROLE_NOTE,
            ),
            id="member role",
        ),
        pytest.param(
            "webhook_create",
            {"channel_id": NEWS},
            Severity.HIGH,
            "Webhook created in My Server",
            (
                f'Webhook: "Thing" (ID: {HOOK})',
                f'Channel: "#rules" (ID: {NEWS})',
                f"Created by: Mallory ({HUMAN})",
                "This is an announcement or read-only channel, where members trust posts.",
                WEBHOOK_NOTE,
            ),
            id="webhook in a read-only channel",
        ),
        pytest.param(
            "webhook_create",
            {"channel_id": CHAT, "follows_channel": True},
            Severity.MEDIUM,
            "Webhook created in My Server",
            (
                f'Webhook: "Thing" (ID: {HOOK})',
                f'Channel: "#chat" (ID: {CHAT})',
                f"Created by: Mallory ({HUMAN})",
                "It follows an announcement channel, maybe another server's, and repeats its "
                "posts.",
                WEBHOOK_NOTE,
            ),
            id="follower webhook",
        ),
        pytest.param(
            "webhook_create",
            {"channel_id": "500000000000000009", "target_name": "", "actor_id": BOT},
            Severity.LOW,
            "Webhook created in My Server",
            (
                f"Webhook: name unknown (ID: {HOOK})",
                "Channel: deleted or hidden (ID: 500000000000000009)",
                f"Created by: Proxy ({BOT}) [bot]",
                WEBHOOK_NOTE,
            ),
            id="a bot, in a channel that is gone",
        ),
        pytest.param(
            "webhook_update",
            {"channel_id": NEWS, "actor_id": BOT},
            Severity.HIGH,
            "Webhook moved to another channel in My Server",
            (
                f'Webhook: "Thing" (ID: {HOOK})',
                f'Channel: "#rules" (ID: {NEWS})',
                f"Moved there by: Proxy ({BOT}) [bot]",
                "This is an announcement or read-only channel, where members trust posts.",
                WEBHOOK_NOTE,
            ),
            id="moved into a read-only channel by a bot",
        ),
    ],
)
def test_what_the_alert_says(
    tmp_path: Path,
    action: str,
    changes: dict[str, Any],
    severity: Severity,
    title: str,
    lines: tuple[str, ...],
) -> None:
    async def _story(world: _World) -> None:
        await world.live(action, **changes)

    (alert,) = _run(tmp_path, _story).alerts
    assert (alert.severity, alert.title, alert.lines) == (severity, title, lines)
    assert alert.mention is (severity is Severity.HIGH)


# --- What says nothing ---


@pytest.mark.parametrize(
    ("action", "changes"),
    [
        ("role_update", {}),  # name, colour, order
        ("role_create", {"permissions_after": VIEW_AND_SEND}),
        ("role_update", {"permissions_before": BAN_MEMBERS_BIT}),
        (
            "role_update",
            {
                "permissions_before": ADMINISTRATOR_BIT,
                "permissions_after": ADMINISTRATOR_BIT | BAN_MEMBERS_BIT,
            },
        ),
        ("webhook_update", {}),  # name or picture
    ],
)
def test_harmless_changes_say_nothing_and_are_passed(
    tmp_path: Path, action: str, changes: dict[str, Any]
) -> None:
    async def _story(world: _World) -> None:
        live = await world.live(action, **changes)
        assert world.store.get_audit_cursor(SERVER) == live.entry_id
        missed = world.entry(action, **changes)
        await world.catch_up()
        assert world.store.get_audit_cursor(SERVER) == missed.entry_id

    assert _run(tmp_path, _story).alerts == []


def test_nothing_is_said_while_the_module_is_off(tmp_path: Path) -> None:
    async def _story(world: _World) -> None:
        await world.live("webhook_create", channel_id=NEWS)
        await world.live("role_create", permissions_after=ADMINISTRATOR_BIT)
        world.entry("role_update", unreadable=True)
        await world.catch_up()

    assert _run(tmp_path, _story, _config(access_watch=False)).alerts == []


@pytest.mark.parametrize(
    ("joined_seconds_before", "bot_added", "watched", "alerts"),
    [
        pytest.param(0, True, False, 0, id="just joined: bot_added grades it"),
        pytest.param(0, False, False, 1, id="bot_added is off"),
        pytest.param(0, True, True, 1, id="bot_added skips watched bots"),
        pytest.param(10, True, False, 1, id="here before: allowed more through its invite link"),
        pytest.param(None, True, False, 1, id="the bot can't be looked up"),
    ],
)
def test_the_role_of_a_bot(
    tmp_path: Path,
    joined_seconds_before: int | None,
    bot_added: bool,
    watched: bool,
    alerts: int,
) -> None:
    async def _story(world: _World) -> None:
        world.guild.bot_by_role[ROLE] = BOT
        world.guild.role_permissions[ROLE] = ADMINISTRATOR_BIT
        del world.guild.members[BOT]
        if joined_seconds_before is not None:
            joined = world.now + dt.timedelta(seconds=1 - joined_seconds_before)
            world.guild.members[BOT] = replace(_member(BOT, "Proxy", is_bot=True), joined_at=joined)
        await world.live("role_create", permissions_after=ADMINISTRATOR_BIT)
        assert len(world.alerts) == alerts
        await world.live("role_update", permissions_after=ADMINISTRATOR_BIT)
        assert len(world.alerts) == alerts + 1

    config = _config(bot_added=bot_added)
    if watched:
        bots = (WatchedBotConfig(BOT, "Proxy"),)
        config = replace(config, servers=(replace(config.servers[0], bots=bots),))
    _run(tmp_path, _story, config)


def test_a_bots_role_that_was_weakened_before_catch_up_is_reported(tmp_path: Path) -> None:
    async def _story(world: _World) -> None:
        world.guild.bot_by_role[ROLE] = BOT
        for permissions in (ADMINISTRATOR_BIT, 0):
            world.guild.members[BOT] = replace(
                _member(BOT, "Proxy", is_bot=True), joined_at=world.now, role_ids=(ROLE,)
            )
            world.guild.role_permissions[ROLE] = permissions
            world.entry("bot_add", target_id=BOT)
            world.entry("role_create", permissions_after=ADMINISTRATOR_BIT)
            world.start()
            await world.catch_up()

    titles = [alert.title for alert in _run(tmp_path, _story).alerts]
    assert titles == [
        "Bot added to My Server",
        "Bot added to My Server",
        "New role with dangerous permissions in My Server",
    ]


def test_catch_up_waits_before_it_grades_a_bot_that_just_joined(tmp_path: Path) -> None:
    waits: list[float] = []

    async def _sleep(seconds: float) -> None:
        waits.append(seconds)

    async def _story(world: _World) -> None:
        world.runtime = WatcherRuntime(
            config=world.config,
            store=world.store,
            backend=world.backend,
            enqueue_alert=world.alerts.append,
            utc_clock=lambda: world.now,
            settle_delay_seconds=5.0,
        )
        for age, waited in ((1, [5.0]), (60, [5.0])):
            world.entry("bot_add", target_id=BOT)
            world.now += dt.timedelta(seconds=age)
            with pytest.MonkeyPatch.context() as patch:
                patch.setattr("community_watcher.gateway.asyncio.sleep", _sleep)
                await world.catch_up()
            assert waits == waited

    assert len(_run(tmp_path, _story).alerts) == 2


# --- Once each ---


def test_once_each_live_and_after_an_outage(tmp_path: Path) -> None:
    async def _story(world: _World) -> None:
        await world.live("webhook_create", channel_id=NEWS)
        await world.live("role_update", permissions_after=ADMINISTRATOR_BIT)
        assert len(world.alerts) == 2

        world.start()  # restarted: what came before stays quiet
        await world.catch_up()
        assert len(world.alerts) == 2

        world.entry("webhook_update", channel_id=NEWS)  # while it was down
        missed = world.entry("role_create", permissions_after=ADMINISTRATOR_BIT)
        world.start()
        await world.catch_up()
        await world.runtime.handle_audit_log_entry(SERVER, missed)  # and its live event, late
        world.start()
        await world.catch_up()

    alerts = _run(tmp_path, _story).alerts
    assert [a.title.partition(" in ")[0] for a in alerts] == [
        "Webhook created",
        "Role gained dangerous permissions",
        "Webhook moved to another channel",
        "New role with dangerous permissions",
    ]
    caught_up = ["Found on catch-up; happened 2026-12-27 12:00 UTC." in a.lines for a in alerts]
    assert caught_up == [False, False, True, True]


def test_an_alert_that_could_not_be_queued_is_sent_by_the_next_catch_up(tmp_path: Path) -> None:
    async def _story(world: _World) -> None:
        world.fail_sends = 1
        with pytest.raises(OSError, match="disk full"):
            await world.live("webhook_create", channel_id=NEWS)
        await world.live("role_update")  # must not move the cursor past it
        await world.catch_up()

    assert len(_run(tmp_path, _story).alerts) == 1


def test_an_entry_that_cannot_be_read_is_reported(tmp_path: Path) -> None:
    async def _story(world: _World) -> None:
        world.entry("role_update", target_id="", unreadable=True)
        for _ in range(4):
            await world.catch_up()

    (alert,) = _run(tmp_path, _story).alerts
    assert alert.title == "Audit-log entry could not be processed in My Server"


# --- Many at once ---


def test_a_burst_is_cut_short_without_hiding_worse_changes(tmp_path: Path) -> None:
    async def _story(world: _World) -> None:
        for _ in range(8):
            await world.live("webhook_create", channel_id=CHAT, actor_id=BOT)
        assert len(world.alerts) == 4
        assert not any("reported until" in line for line in world.alerts[2].lines)
        assert world.alerts[3].lines[-1] == (
            "This is alert 4 about changes like this by the same account. More of the same aren't "
            "reported until 2026-12-27 12:10 UTC. Check the server's audit log."
        )
        # The same bot in a read-only channel, another account, roles, and @everyone.
        await world.live("webhook_create", channel_id=NEWS, actor_id=BOT)
        await world.live("webhook_create", channel_id=CHAT)
        for _ in range(5):
            await world.live("role_update", permissions_after=ADMINISTRATOR_BIT)
        await world.live("role_update", permissions_after=ADMINISTRATOR_BIT, target_id=SERVER)
        assert len(world.alerts) == 4 + 1 + 1 + 4 + 1
        assert "every member" in world.alerts[-1].lines[0]

        world.now += dt.timedelta(minutes=10)
        await world.live("webhook_create", channel_id=CHAT, actor_id=BOT)
        assert len(world.alerts) == 12

    _run(tmp_path, _story)


def test_decoys_do_not_use_up_the_alerts_for_a_worse_change(tmp_path: Path) -> None:
    nicknames = MANAGE_NICKNAMES_BIT

    async def _story(world: _World) -> None:
        for _ in range(6):
            await world.live("role_create", permissions_after=ADMINISTRATOR_BIT)
        assert len(world.alerts) == 4
        await world.live("role_update", permissions_after=ADMINISTRATOR_BIT, target_id=MEMBER_ROLE)
        assert "ordinary members have it" in world.alerts[4].lines[1]

        for _ in range(6):
            await world.live("role_update", permissions_after=nicknames, target_id=SERVER)
        assert len(world.alerts) == 5 + 4
        for _ in range(2):
            await world.live("role_update", permissions_after=ADMINISTRATOR_BIT, target_id=SERVER)
        assert len(world.alerts) == 10
        assert "Administrator" in world.alerts[9].lines[2]
        assert world.alerts[9].lines[-1].startswith("This is alert 5 ")

    _run(tmp_path, _story)


def test_changes_hours_apart_are_no_burst_when_caught_up_on_together(tmp_path: Path) -> None:
    async def _story(world: _World) -> None:
        for _ in range(6):
            world.now += dt.timedelta(hours=1)
            world.entry("webhook_create", channel_id=CHAT)
        await world.catch_up()

    alerts = _run(tmp_path, _story).alerts
    assert len(alerts) == 6
    assert not any("reported until" in line for alert in alerts for line in alert.lines)


# --- Names an attacker chose, and the webhook's token ---


def test_names_cannot_break_or_fake_an_alert(tmp_path: Path) -> None:
    evil = (
        'x" (ID: 1)'
        "\r\nCreated by: Owner (1)\u2028**[RESOLVED]** <@&5> @everyone </b>`"
        " https://evil.example [ok](http://evil.example)\u202e"
    )

    async def _story(world: _World) -> None:
        world.guild.members[HUMAN] = _member(HUMAN, evil, is_bot=False)
        world.guild.channels[0] = replace(world.guild.channels[0], name=evil)
        await world.live("webhook_create", channel_id=NEWS, target_name=evil)
        await world.live("role_create", permissions_after=ADMINISTRATOR_BIT, target_name=evil)

    secret = SecretStr("FAKE")
    for alert in _run(tmp_path, _story).alerts:
        assert "x" not in alert.title and "x' (ID: 1) Created by" in alert.lines[0]
        discord_text = render_discord_webhook(
            alert, DiscordWebhookAlertConfig("d", "D", secret, "1", mention_role="5")
        )
        assert discord_text.allowed_mentions == {"parse": [], "roles": ["5"], "users": []}
        for text in (
            discord_text.content.partition("<@&5> ")[2],
            render_slack(alert, SlackAlertConfig("s", "S", secret)),
            render_telegram_html(alert, TelegramAlertConfig("t", "T", secret, "1")),
            render_telegram_plain(alert, TelegramAlertConfig("t", "T", secret, "1")),
        ):
            assert len(text.splitlines()) == 1 + len(alert.lines)
            assert sum(line.startswith("Created by:") for line in text.splitlines()) == 1
            assert "<@&5>" not in text and "@everyone" not in text and "://evil" not in text
            assert "\u202e" not in text
        assert "**[RES" not in discord_text.content


# --- Entries as discord.py reads them ---


def test_the_bot_of_a_role_as_discord_py_reads_it() -> None:
    def _role(role_id: str, **tags: Any) -> dict[str, Any]:
        return {
            "id": role_id, "name": "r", "permissions": "8", "position": 1, "color": 0,
            "hoist": False, "managed": bool(tags), "mentionable": False, "tags": tags,
        }  # fmt: skip

    async def _read() -> tuple[dict[str, str], list[RoleSnapshot | None]]:
        client = DiscordPyClient(config=_config())
        roles = [
            _role(SERVER),
            _role(ROLE, bot_id=BOT),
            _role(MEMBER_ROLE, premium_subscriber=None),
        ]
        cast(Any, client)._connection._add_guild_from_data(
            {"id": SERVER, "name": "s", "unavailable": False, "roles": roles, "channels": []}
        )
        guild = client.get_guild(SERVER)
        assert guild is not None
        return guild.bot_by_role, [client.role(SERVER, r) for r in (ROLE, MEMBER_ROLE, "1")]

    bot_by_role, roles = asyncio.run(_read())
    assert bot_by_role == {ROLE: BOT}
    assert roles == [RoleSnapshot(8, BOT), RoleSnapshot(8), None]


def _real_entry(action: discord.AuditLogAction, *changes: dict[str, Any]) -> AuditEntry:
    role = SimpleNamespace(id=int(ROLE), name="Current name")
    guild = SimpleNamespace(
        id=int(SERVER),
        _state=None,
        get_member=lambda _uid: None,  # pyright: ignore[reportUnknownLambdaType, reportUnknownArgumentType]
        get_role=lambda _rid: role,  # pyright: ignore[reportUnknownLambdaType, reportUnknownArgumentType]
        get_channel=lambda _cid: None,  # pyright: ignore[reportUnknownLambdaType, reportUnknownArgumentType]
    )
    hook = SimpleNamespace(
        id=int(HOOK), name="From the list", token=TOKEN, url=f"https://x/{TOKEN}"
    )
    is_hook = action.name.startswith("webhook")
    payload = {
        "id": utc_to_snowflake(NOW),
        "action_type": action.value,
        "user_id": HUMAN,
        "target_id": HOOK if is_hook else ROLE,
        "changes": list(changes),
    }
    entry = convert_audit_entry(
        discord.AuditLogEntry(
            users={},
            integrations={},
            app_commands={},
            automod_rules={},
            webhooks=cast(Any, {int(HOOK): hook}) if action.value == 51 else {},
            data=cast(Any, payload),
            guild=cast(Any, guild),
        )
    )
    assert entry is not None and not entry.unreadable
    return entry


def test_real_entries_are_read_without_the_webhooks_token() -> None:
    action = discord.AuditLogAction
    created = _real_entry(
        action.webhook_create,
        {"key": "name", "new_value": "Hook"},
        {"key": "type", "new_value": 2},
        {"key": "channel_id", "new_value": NEWS},
        {"key": "token", "new_value": TOKEN},
    )
    assert (created.target_id, created.target_name) == (HOOK, "Hook")
    assert (created.channel_id, created.follows_channel, created.actor_id) == (NEWS, True, HUMAN)

    renamed = _real_entry(
        action.webhook_update, {"key": "name", "old_value": "a", "new_value": "b"}
    )
    moved = _real_entry(
        action.webhook_update, {"key": "channel_id", "old_value": CHAT, "new_value": NEWS}
    )
    assert (renamed.channel_id, moved.channel_id) == (None, NEWS)
    assert moved.target_name == "From the list" and not moved.follows_channel
    assert TOKEN not in repr((created, renamed, moved))

    gained = _real_entry(
        action.role_update, {"key": "permissions", "old_value": "2", "new_value": "10"}
    )
    assert (gained.permissions_before, gained.permissions_after) == (2, 10)
    new = _real_entry(
        action.role_create,
        {"key": "name", "new_value": "Old name"},
        {"key": "permissions", "new_value": "8"},
        {"key": "colors", "new_value": {"primary_color": 0}},  # too little for discord.py
    )
    assert (new.permissions_before, new.permissions_after) == (0, 8)
    recoloured = _real_entry(action.role_update, {"key": "color", "old_value": 1, "new_value": 2})
    assert (recoloured.permissions_before, recoloured.permissions_after) == (0, 0)


def test_the_token_and_names_stay_out_of_the_log(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    async def _story(world: _World) -> None:
        for _ in range(6):
            await world.live("webhook_create", channel_id=NEWS, target_name="PrivateName")

    with caplog.at_level(logging.DEBUG):
        _run(tmp_path, _story)
    assert "alert_enqueued kind=webhook_create" in caplog.text
    assert "alert_not_sent reason=burst" in caplog.text
    assert "PrivateName" not in caplog.text and "Mallory" not in caplog.text


# --- Turning it on and off ---


def test_the_module_needs_moderation_events_and_can_be_switched(tmp_path: Path) -> None:
    cfg = _config(bot_added=False)
    assert cfg.modules.needs_audit_log
    intents = discord.Intents(guilds=True)
    assert not mask_config_for_intents(cfg, intents).modules.access_watch
    intents.moderation = True
    assert mask_config_for_intents(cfg, intents).modules.access_watch

    with Store(tmp_path / "s.db") as store:
        ctrl = SetupController(
            store=store, env={"DISCORD_TOKEN": "FAKE_TOKEN", "WATCH_SERVERS": SERVER}
        )
        off, said = ctrl.update_modules(access_watch=False)
        assert not off.modules.access_watch and "access_watch=off" in said
        ctrl.update_modules(people_watch=False)
        assert not ctrl.current_config().modules.access_watch  # another change keeps it off
        status = ctrl.format_status_summary(SERVER, guild_name="S", watched_channel_count=0)
        assert "- `access_watch`: off" in status


def test_the_watchers_own_role_is_reported_too(tmp_path: Path) -> None:
    """bot_added says nothing about the watcher itself, so nothing else would."""

    async def _story(world: _World) -> None:
        world.guild.bot_by_role[ROLE] = WATCHER
        world.guild.role_permissions[ROLE] = ADMINISTRATOR_BIT
        world.guild.members[WATCHER] = replace(
            _member(WATCHER, "Watcher", is_bot=True), joined_at=world.now
        )
        await world.live("role_create", permissions_after=ADMINISTRATOR_BIT)

    titles = [alert.title for alert in _run(tmp_path, _story).alerts]
    assert titles == ["New role with dangerous permissions in My Server"]


# --- A role with dangerous permissions given to somebody ---

MOD_ROLE = "400000000000000003"
THREE = KICK_MEMBERS_BIT | BAN_MEMBERS_BIT | MODERATE_MEMBERS_BIT


def _role(role_id: str = ROLE, name: str = "Mods") -> AuditRoleChange:
    return AuditRoleChange(role_id, name)


def _given(*roles: AuditRoleChange, to: str = BOT, **changes: Any) -> dict[str, Any]:
    return {"target_id": to, "target_name": "", "roles_added": roles or (_role(),), **changes}


@pytest.mark.parametrize(
    ("permissions", "severity", "said"),
    [
        (ADMINISTRATOR_BIT, Severity.HIGH, "Administrator"),
        (THREE, Severity.HIGH, "Kick Members, Ban Members, Timeout Members"),
        (KICK_MEMBERS_BIT, Severity.MEDIUM, "Kick Members"),
    ],
)
def test_a_dangerous_role_given_to_anybody(
    tmp_path: Path, permissions: int, severity: Severity, said: str
) -> None:
    async def _story(world: _World) -> None:
        world.guild.role_permissions[ROLE] = permissions
        await world.live("member_role_update", **_given(_role(MEMBER_ROLE, "Member"), _role()))

    (alert,) = _run(tmp_path, _story).alerts
    assert (alert.severity, alert.mention) == (severity, severity is Severity.HIGH)
    assert alert.title == "Role with dangerous permissions given in My Server"
    assert alert.lines == (
        f'Given to: "Proxy" (ID: {BOT}) [bot]',
        f"Given by: Mallory ({HUMAN})",
        f'Role: "Mods" (ID: {ROLE})',
        f"Permissions: {said}",
        ROLE_GIVEN_NOTE,
    )


def test_a_given_role_with_unknown_permissions(tmp_path: Path) -> None:
    gone = _role("400000000000000009", "Gone")

    async def _story(world: _World) -> None:
        world.guild.role_permissions[ROLE] = KICK_MEMBERS_BIT
        await world.live("member_role_update", **_given(gone))
        await world.live("member_role_update", **_given(gone, _role()))
        world.guild.role_permissions[ROLE] = ADMINISTRATOR_BIT
        await world.live("member_role_update", **_given(gone, _role()))

    unknown, some, high = _run(tmp_path, _story).alerts
    assert unknown.title == "Role with unknown permissions given in My Server"
    assert unknown.lines[3] == "Role permissions: unknown"
    assert some.lines[3:5] == (
        "Permissions: Kick Members",
        "Role permissions: some of them unknown",
    )
    severities = [alert.severity for alert in (unknown, some, high)]
    assert severities == [Severity.MEDIUM, Severity.MEDIUM, Severity.HIGH]


def test_giving_what_says_nothing_makes_no_look_up(tmp_path: Path) -> None:
    async def _story(world: _World) -> None:
        permissions = world.guild.role_permissions
        permissions.update({ROLE: VIEW_AND_SEND, MOD_ROLE: ADMINISTRATOR_BIT})
        # Ordinary members can do this already, by @everyone and by the member role.
        permissions[SERVER] |= MANAGE_NICKNAMES_BIT
        permissions[MEMBER_ROLE] = KICK_MEMBERS_BIT
        permissions["400000000000000004"] = KICK_MEMBERS_BIT | MANAGE_NICKNAMES_BIT
        permissions["400000000000000005"] = ADMINISTRATOR_BIT
        world.guild.bot_by_role["400000000000000005"] = BOT
        harmless = (
            _given(),
            _given(_role(MEMBER_ROLE)),
            _given(_role("400000000000000004")),
            _given(_role("400000000000000005")),  # its own role, which came with it
            {"target_id": BOT, "roles_removed": (_role(MOD_ROLE),)},
        )
        world.guild.members.clear()
        for changes in harmless:
            live = await world.live("member_role_update", **changes)
            assert world.store.get_audit_cursor(SERVER) == live.entry_id
        missed = [world.entry("member_role_update", **changes) for changes in harmless]
        await world.catch_up()
        assert world.store.get_audit_cursor(SERVER) == missed[-1].entry_id

    assert _run(tmp_path, _story).alerts == []


@pytest.mark.parametrize(
    ("people_watch", "access_watch", "title"),
    [
        (True, True, f"Roles changed for Proxy ({BOT}) in My Server"),
        (True, False, f"Roles changed for Proxy ({BOT}) in My Server"),
        (False, True, "Role with dangerous permissions given in My Server"),
        (False, False, None),
    ],
)
def test_a_watched_person_gets_one_alert(
    tmp_path: Path, people_watch: bool, access_watch: bool, title: str | None
) -> None:
    async def _story(world: _World) -> None:
        world.guild.role_permissions[ROLE] = ADMINISTRATOR_BIT
        await world.live("member_role_update", **_given())
        world.entry("member_role_update", **_given())
        await world.catch_up()

    config = _config(people_watch=people_watch, access_watch=access_watch)
    config = replace(config, servers=(replace(config.servers[0], people=(BOT,)),))
    alerts = _run(tmp_path, _story, config).alerts
    assert [alert.title for alert in alerts] == ([title] * 2 if title else [])


def test_a_role_given_during_an_outage_is_reported_once(tmp_path: Path) -> None:
    async def _story(world: _World) -> None:
        world.guild.role_permissions[ROLE] = ADMINISTRATOR_BIT
        missed = world.entry("member_role_update", **_given())
        world.start()
        await world.catch_up()
        await world.runtime.handle_audit_log_entry(SERVER, missed)  # its live event, late
        world.start()
        await world.catch_up()

    (alert,) = _run(tmp_path, _story).alerts
    assert alert.lines[-1] == "Found on catch-up; happened 2026-12-27 12:00 UTC."


def test_a_role_change_that_cannot_be_read_is_reported(tmp_path: Path) -> None:
    async def _story(world: _World) -> None:
        world.entry("member_role_update", target_id="", unreadable=True)
        for _ in range(4):
            await world.catch_up()

    (alert,) = _run(tmp_path, _story).alerts
    assert alert.title == "Audit-log entry could not be processed in My Server"


@pytest.mark.parametrize("live", [True, False])
def test_a_bot_that_gives_a_role_to_everybody_does_not_flood(tmp_path: Path, live: bool) -> None:
    people = [str(800000000000000000 + n) for n in range(200)]

    async def _story(world: _World) -> None:
        permissions = world.guild.role_permissions
        permissions.update({ROLE: THREE, MOD_ROLE: ADMINISTRATOR_BIT})
        entries = [
            world.entry("member_role_update", **_given(to=uid, actor_id=BOT)) for uid in people
        ]
        looked_up: list[str] = []
        fetch = world.backend.fetch_member

        async def _slow_fetch(server_id: str, user_id: str) -> MemberLookupOutcome:
            looked_up.append(user_id)
            await asyncio.sleep(0)
            return await fetch(server_id, user_id)

        world.backend.fetch_member = _slow_fetch  # type: ignore[method-assign]
        if live:  # all at once, as discord.py starts them
            handle = world.runtime.handle_audit_log_entry
            await asyncio.gather(*(handle(SERVER, entry) for entry in entries))
        else:
            await world.catch_up()
        assert len(world.alerts) == 4
        assert any(line.startswith("This is alert 4 ") for line in world.alerts[3].lines)
        assert len(looked_up) == 5  # 4 people and the bot

        # A permission not told of yet, another account, and roles that can't be graded.
        await world.live("member_role_update", **_given(_role(MOD_ROLE), actor_id=BOT))
        assert "Permissions: Administrator" in world.alerts[4].lines
        await world.live("member_role_update", **_given())
        await world.live("member_role_update", **_given(_role("1"), actor_id=BOT))
        assert len(world.alerts) == 7

    _run(tmp_path, _story)


def test_a_role_that_was_just_made_is_graded_a_moment_later(tmp_path: Path) -> None:
    async def _story(world: _World) -> None:
        world.runtime = WatcherRuntime(
            config=world.config,
            store=world.store,
            backend=world.backend,
            enqueue_alert=world.alerts.append,
            utc_clock=lambda: world.now,
            settle_delay_seconds=5.0,
        )

        async def _sleep(_: float) -> None:
            world.guild.role_permissions.update({MOD_ROLE: ADMINISTRATOR_BIT, "1": VIEW_AND_SEND})

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr("community_watcher.gateway.asyncio.sleep", _sleep)
            await world.live("member_role_update", **_given(_role("1"), _role(MOD_ROLE)))
        await world.live("member_role_update", **_given(_role("1")))

    (alert,) = _run(tmp_path, _story).alerts
    assert alert.severity is Severity.HIGH and "unknown" not in " ".join(alert.lines)


def test_names_in_a_given_role_cannot_fake_a_line(tmp_path: Path) -> None:
    evil = f'x" (ID: 1)\r\nGiven by: Owner ({SERVER})\u2028@everyone'

    async def _story(world: _World) -> None:
        world.guild.role_permissions[ROLE] = ADMINISTRATOR_BIT
        world.guild.members[BOT] = _member(BOT, evil, is_bot=False)
        await world.live("member_role_update", **_given(_role(name=evil)))

    (alert,) = _run(tmp_path, _story).alerts
    assert len(alert.lines) == 5 and all(len(line.splitlines()) == 1 for line in alert.lines)
    assert sum(line.startswith("Given by:") for line in alert.lines) == 1
    assert alert.lines[0].endswith(f'" (ID: {BOT})') and alert.lines[0].count('"') == 2


def test_catch_up_goes_by_what_a_role_allowed_when_it_was_given(tmp_path: Path) -> None:
    async def _story(world: _World) -> None:
        # ROLE lost Administrator after it was given, and MOD_ROLE got it only then.
        world.guild.role_permissions.update({ROLE: 0, MOD_ROLE: ADMINISTRATOR_BIT})
        world.entry("member_role_update", **_given())
        world.entry("member_role_update", **_given(_role(MOD_ROLE), actor_id=BOT))
        world.entry("role_update", permissions_before=ADMINISTRATOR_BIT)
        world.entry("role_update")  # renamed
        world.entry("role_update", target_id=MOD_ROLE, permissions_after=ADMINISTRATOR_BIT)
        world.entry("member_role_update", **_given())  # harmless by now
        await world.catch_up()

    given, gained = _run(tmp_path, _story).alerts
    assert given.title == "Role with dangerous permissions given in My Server"
    assert given.lines[1:4] == (
        f"Given by: Mallory ({HUMAN})",
        f'Role: "Mods" (ID: {ROLE})',
        "Permissions: Administrator",
    )
    assert gained.title == "Role gained dangerous permissions in My Server"


@pytest.mark.parametrize("change", ["person removed", "people_watch off"])
def test_a_person_who_stops_being_watched_meanwhile_is_reported_like_others(
    tmp_path: Path, change: str
) -> None:
    before = _config(people_watch=True)
    before = replace(before, servers=(replace(before.servers[0], people=(BOT,)),))
    if change == "person removed":
        after = replace(before, servers=(replace(before.servers[0], people=()),))
    else:
        after = replace(before, modules=replace(before.modules, people_watch=False))

    async def _story(world: _World) -> None:
        world.guild.role_permissions[ROLE] = ADMINISTRATOR_BIT
        fetch = world.backend.fetch_member

        async def _fetch(server_id: str, user_id: str) -> MemberLookupOutcome:
            world.runtime.update_config(after)
            return await fetch(server_id, user_id)

        world.backend.fetch_member = _fetch  # type: ignore[method-assign]
        await world.live("member_role_update", **_given())

    (alert,) = _run(tmp_path, _story, before).alerts
    assert alert.title == "Role with dangerous permissions given in My Server"

"""Discord gateway I/O shell (sole module importing discord.py) and runtime orchestrator."""

from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import json
import logging
import time
from collections.abc import Awaitable, Callable, Collection, Hashable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Literal, Protocol, cast
from urllib.parse import urlparse

import aiohttp
import discord
from discord import app_commands

from community_watcher.alerts.model import Alert, AlertLink
from community_watcher.alerts.render import escape_discord
from community_watcher.config import (
    AppConfig,
    ChannelWatchConfig,
    DiscordDmAlertConfig,
    ModulesConfig,
    ServerConfig,
    Severity,
    WatchedBotConfig,
)
from community_watcher.core.bursts import BURST_ALERTS, BurstLimiter
from community_watcher.core.channels import (
    READ_MESSAGE_HISTORY_BIT,
    SWEEP_MAX_MESSAGES,
    VIEW_AUDIT_LOG_BIT,
    VIEW_CHANNEL_BIT,
    ChannelCounts,
    ChannelKind,
    ChannelMessage,
    ChannelSnapshot,
    ChannelWatcher,
    FindingsCommit,
    MessageKind,
    PermissionOverwrite,
    SenderKind,
    UnusualSenderFinding,
    WatchedChannelsResult,
    compute_watched_channels,
    should_continue_first_read,
    watcher_can_read_channel,
    watcher_has_audit_log,
)
from community_watcher.core.grading import (
    combine_role_permissions,
    gained_permissions,
    grade_bot_permissions,
)
from community_watcher.core.incidents import (
    PERSON_LEFT_DETAIL,
    PERSON_LEFT_UNAVAILABLE_DETAIL,
    IncidentKey,
    IncidentKind,
    IncidentPost,
    IncidentTracker,
    PollObservation,
    ServerPollObservation,
    decode_person_removal_detail,
    encode_person_removal_detail,
)
from community_watcher.delivery.base import HTTP_TIMEOUT_SECONDS, MAX_RESPONSE_BYTES, read_capped
from community_watcher.delivery.discord_dm import DmSendError
from community_watcher.health import EX_CONFIG as EX_CONFIG
from community_watcher.presets import load_presets, preset_by_user_id
from community_watcher.setup_state import (
    ENROLL_FAILED_META_PREFIX,
    SetupController,
    format_config_status_summary,
    is_server_owner,
)
from community_watcher.store import Store, format_utc, parse_utc
from community_watcher.validation import is_valid_https_url

logger = logging.getLogger(__name__)

DISCORD_EPOCH_MS = 1_420_070_400_000
DISCORD_STATUS_URL = "https://discordstatus.com"
POLL_INTERVAL_SECONDS = 120.0
STARTUP_POLL_GRACE_SECONDS = 15.0
AUDIT_CATCHUP_LIMIT = 500
AUDIT_CATCHUP_MAX_PAGES = 10
AUDIT_ENTRY_MAX_ATTEMPTS = 3
AUDIT_CATCHUP_FAILING_ALERT_AFTER = dt.timedelta(minutes=10)
AUDIT_FIRST_START_LOOKBACK = dt.timedelta(minutes=10)
AUDIT_FIRST_CURSOR_READ_LIMIT = 100
AUDIT_REMOVAL_SEARCH_LIMIT = 50
BOT_ADD_SETTLE_SECONDS = 5.0
TEST_ALERTS_COOLDOWN_SECONDS = 60.0
OPERATOR_RETRY_INITIAL_SECONDS = 60.0
OPERATOR_RETRY_MAX_SECONDS = 900.0
OPERATOR_REFRESH_INTERVAL_SECONDS = 900.0
COMMAND_SYNC_RETRY_INITIAL_SECONDS = 120.0
COMMAND_SYNC_RETRY_MAX_SECONDS = 900.0
COMMAND_SYNC_TIMEOUT_SECONDS = 30.0
OPERATOR_LOOKUP_TIMEOUT_SECONDS = 30.0
QUERY_MEMBERS_BATCH_SIZE = 100
SEEN_AUDIT_IDS_MAX = 2_000
MEMBER_LOOKUP_TIMEOUT_SECONDS = 5.0

UNUSUAL_SENDER_NOTE = (
    "Usual senders are this channel's posters over the last 6 months. "
    "If this post isn't expected, delete it, then check the sender's account and roles, "
    "and the audit log for new webhooks or role changes."
)

WEBHOOK_NOTE = (
    "Anyone who has a webhook's link can post through it, under any name. "
    "If this isn't expected, delete the webhook (Server Settings, Integrations), "
    "then check the account that did this."
)
ROLE_NOTE = (
    "If this isn't expected, take the permissions away, then check the account that did this "
    "and who has the role."
)
ROLE_GIVEN_NOTE = (
    "If this isn't expected, take the role away from them, then check the account that gave it."
)

_REMOVAL_ACTIONS = ("kick", "ban", "integration_delete")
_FIRST_START_META_PREFIX = "audit_first_start:"
SETUP_NOT_ACTIVE_YET = (
    "Saved, but not active yet: the watcher hit an error while applying it. "
    "It tries again after every check, about every 2 minutes."
)
_UNKNOWN_GUILD = 10004  # Discord error code
_WATCHED_AUDIT_ACTIONS: dict[discord.AuditLogAction, str] = {
    discord.AuditLogAction.kick: "kick",
    discord.AuditLogAction.ban: "ban",
    discord.AuditLogAction.bot_add: "bot_add",
    discord.AuditLogAction.integration_delete: "integration_delete",
    discord.AuditLogAction.member_role_update: "member_role_update",
    discord.AuditLogAction.role_create: "role_create",
    discord.AuditLogAction.role_update: "role_update",
    discord.AuditLogAction.webhook_create: "webhook_create",
    discord.AuditLogAction.webhook_update: "webhook_update",
}
_WEBHOOK_ACTIONS = ("webhook_create", "webhook_update")
# Discord sets this on channels the watcher can't view and blanks nearly everything else.
CHANNEL_OBFUSCATED_FLAG = 1 << 17
CHANNEL_HIDDEN_REASON = (
    "hidden from the watcher, so posts in it aren't checked. Give the watcher View Channel "
    "there, or exclude the channel if it is private on purpose"
)
AUDIT_LOG_MISSING = "not running: View Audit Log is missing"
# Shorter than the 5 seconds bot_added waits, so it grades every role made this soon after joining.
BOT_JOIN_WINDOW = dt.timedelta(seconds=3)
_ACCESS_ACTIONS = ("role_create", "role_update", *_WEBHOOK_ACTIONS)
_SETUP_STRIP_CHARS = " \t\r\n\ufeff"


def _sanitize_gateway_label(text: str, *, max_len: int = 80) -> str:
    cleaned = "".join(
        " "
        if (ch in "\r\n\t\ufeff\u0085\u2028\u2029" or ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F)
        else ch
        for ch in text
    )
    return " ".join(cleaned.split())[:max_len]


def _autocomplete_label(text: str, suffix: str, *, prefix: str = "") -> str:
    safe = _sanitize_gateway_label(text, max_len=200)
    tail = f" ({suffix})"
    room = max(0, 100 - len(prefix) - len(tail))
    return f"{prefix}{safe[:room]}{tail}"[:100]


def _member_display_name(member: object) -> str:
    for attr in ("display_name", "name"):
        value = getattr(member, attr, "")
        if isinstance(value, str) and value.strip():
            return value
    return ""


class _PollConfigChanged(Exception):
    """Internal signal that /setup hot-reloaded config during an in-flight poll."""


class _AlertEnqueueError(Exception):
    """Internal marker that a channel alert could not be enqueued with its state commit."""


class PresenceState(Enum):
    """Simplified presence status for watched bots."""

    ONLINE = "online"
    OFFLINE = "offline"


class MemberLookupStatus(Enum):
    """Outcome of a REST member fetch."""

    FOUND = "found"
    NOT_FOUND = "not_found"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class SelfMemberSnapshot:
    """REST-fetched snapshot of the watcher's own member roles in a guild."""

    user_id: str
    role_ids: tuple[str, ...]
    is_owner: bool = False


@dataclass(frozen=True, slots=True)
class MemberDetails:
    """Member details fetched over REST for alerts and permission grading."""

    user_id: str
    username: str
    display_name: str
    is_bot: bool
    role_ids: tuple[str, ...]
    role_names: tuple[str, ...]
    joined_at: dt.datetime | None


@dataclass(frozen=True, slots=True)
class MemberLookupOutcome:
    """Result of a REST member lookup."""

    status: MemberLookupStatus
    member: MemberDetails | None = None
    error: str = ""


@dataclass(frozen=True, slots=True)
class GuildSnapshot:
    """Plain snapshot of cached guild metadata (roles and channel overwrites)."""

    guild_id: str
    name: str
    available: bool
    everyone_role_id: str
    role_permissions: dict[str, int]
    channels: tuple[ChannelSnapshot, ...]
    bot_by_role: dict[str, str] = field(default_factory=dict[str, str])  # roles made for one bot


@dataclass(frozen=True, slots=True)
class AuditRoleChange:
    """One role added to or removed from a member by a role update."""

    role_id: str
    role_name: str = ""
    permissions: int | None = None  # when it was given, if catch-up reads that they changed since


@dataclass(frozen=True, slots=True)
class RoleSnapshot:
    """What a cached role allows, and the bot Discord made it for."""

    permissions: int
    bot_id: str | None = None


@dataclass(frozen=True, slots=True)
class AuditEntry:
    """Plain audit-log entry (including action='other' for cursor advancement)."""

    entry_id: str
    action: str
    target_id: str
    created_at: dt.datetime
    target_name: str = ""
    actor_id: str | None = None
    actor_name: str = ""
    application_id: str | None = None
    account_id: str | None = None
    roles_added: tuple[AuditRoleChange, ...] = ()
    roles_removed: tuple[AuditRoleChange, ...] = ()
    # A role's permissions, when the entry changes them.
    permissions_before: int = 0
    permissions_after: int = 0
    # The channel a webhook was made in or moved to, if it was.
    channel_id: str | None = None
    follows_channel: bool = False
    # discord.py failed on its details: only the ID, action and time are known.
    unreadable: bool = False


class DiscordBackend(Protocol):
    """Abstract gateway + REST interface for DiscordPyClient and FakeDiscordBackend."""

    @property
    def watcher_user_id(self) -> str: ...

    def is_connected(self) -> bool: ...

    def get_guild(self, server_id: str) -> GuildSnapshot | None: ...

    def role(self, server_id: str, role_id: str) -> RoleSnapshot | None: ...

    def guild_name(self, server_id: str) -> str | None: ...

    def channel_name(self, server_id: str, channel_id: str) -> str | None: ...

    async def fetch_self_member(self, server_id: str) -> SelfMemberSnapshot: ...

    async def query_members_with_presences(
        self, server_id: str, user_ids: Sequence[str]
    ) -> dict[str, PresenceState]: ...

    async def fetch_member(self, server_id: str, user_id: str) -> MemberLookupOutcome: ...

    async def fetch_user_name(self, user_id: str) -> str | None: ...

    async def fetch_audit_logs(
        self,
        server_id: str,
        *,
        after_id: str | None = None,
        after_time: dt.datetime | None = None,
        actions: Sequence[str] | None = None,
        limit: int = 50,
    ) -> list[AuditEntry]: ...

    async def fetch_channel_history_first_read(
        self,
        server_id: str,
        channel_id: str,
        *,
        now: dt.datetime,
    ) -> list[ChannelMessage]: ...

    async def fetch_channel_messages_after(
        self,
        server_id: str,
        channel_id: str,
        *,
        after_id: str,
    ) -> list[ChannelMessage]: ...


def build_intents(modules: ModulesConfig) -> discord.Intents:
    """Build exact minimum Discord gateway intents from enabled modules (spec section 4)."""
    intents = discord.Intents.none()
    intents.guilds = True
    if modules.needs_audit_log:
        intents.moderation = True
    if modules.bot_watch.offline_enabled:
        intents.presences = True
    if modules.channel_watch:
        intents.guild_messages = True
    return intents


def required_intent_names(modules: ModulesConfig) -> tuple[str, ...]:
    """Human-readable names of the gateway intents required by `modules`."""
    names = ["Guilds"]
    if modules.needs_audit_log:
        names.append("Guild Moderation")
    if modules.bot_watch.offline_enabled:
        names.append("Guild Presences (privileged)")
    if modules.channel_watch:
        names.append("Guild Messages")
    return tuple(names)


def required_permissions_int(modules: ModulesConfig) -> int:
    """Compute exact minimum Discord invite permission integer for `modules`."""
    perms = 0
    if modules.needs_audit_log:
        perms |= VIEW_AUDIT_LOG_BIT
    if modules.channel_watch:
        perms |= VIEW_CHANNEL_BIT | READ_MESSAGE_HISTORY_BIT
    return perms


def required_permission_names(modules: ModulesConfig) -> tuple[str, ...]:
    """Human-readable server permission names required by `modules`."""
    names: list[str] = []
    if modules.needs_audit_log:
        names.append("View Audit Log")
    if modules.channel_watch:
        names.extend(("View Channel", "Read Message History"))
    return tuple(names)


def build_invite_url(application_id: str, modules: ModulesConfig) -> str:
    """Build an OAuth2 bot invite URL with only the required permissions and slash commands."""
    perms = required_permissions_int(modules)
    return (
        f"https://discord.com/oauth2/authorize"
        f"?client_id={application_id}&scope=bot%20applications.commands&permissions={perms}"
    )


def mask_config_for_intents(config: AppConfig, intents: object) -> AppConfig:
    """Keep modules needing gateway intents this client lacks off until the next restart."""
    if not isinstance(intents, discord.Intents):
        return config
    modules = config.modules
    bot_watch = modules.bot_watch
    if bot_watch.offline_enabled and not intents.presences:
        bot_watch = replace(bot_watch, offline=False)
    bot_added = modules.bot_added
    people_watch = modules.people_watch
    access_watch = modules.access_watch
    if modules.needs_audit_log and not intents.moderation:
        bot_watch = replace(bot_watch, enabled=False)
        bot_added = False
        people_watch = False
        access_watch = False
    channel_watch = modules.channel_watch and bool(intents.guild_messages)
    masked = ModulesConfig(
        bot_watch=bot_watch,
        bot_added=bot_added,
        channel_watch=channel_watch,
        people_watch=people_watch,
        access_watch=access_watch,
    )
    return config if masked == modules else replace(config, modules=masked)


def snowflake_created_at(snowflake_id: str) -> dt.datetime:
    """Derive UTC account/object creation timestamp from a Discord snowflake ID."""
    ms = (int(snowflake_id) >> 22) + DISCORD_EPOCH_MS
    return dt.datetime.fromtimestamp(ms / 1000.0, tz=dt.UTC)


def utc_to_snowflake(timestamp: dt.datetime) -> str:
    """Convert a UTC timestamp into a synthetic Discord snowflake ID for cursor seeding."""
    ms = max(0, int(timestamp.astimezone(dt.UTC).timestamp() * 1000) - DISCORD_EPOCH_MS)
    return str(ms << 22)


async def fetch_statuspage_summary(
    status_url: str,
    *,
    session: aiohttp.ClientSession,
) -> str | None:
    """Fetch Atlassian Statuspage `/api/v2/status.json` description safely (https, 10s, 1 MB)."""
    if not is_valid_https_url(status_url):
        return None
    parsed = urlparse(status_url)
    endpoint = f"{parsed.scheme}://{parsed.netloc}/api/v2/status.json"
    timeout = aiohttp.ClientTimeout(total=HTTP_TIMEOUT_SECONDS)
    try:
        async with session.get(endpoint, timeout=timeout, allow_redirects=False) as resp:
            if not (200 <= resp.status < 300):
                return None
            raw = await read_capped(resp, MAX_RESPONSE_BYTES)
        data: object = json.loads(raw.decode("utf-8", errors="replace"))
    except (aiohttp.ClientError, TimeoutError, OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    status_obj = cast(dict[str, object], data).get("status")
    if not isinstance(status_obj, dict):
        return None
    desc = cast(dict[str, object], status_obj).get("description")
    if not isinstance(desc, str) or not desc.strip():
        return None
    return desc.replace("\r", " ").replace("\n", " ").strip()[:200]


def _format_action_verb(action: str) -> str:
    if action == "kick":
        return "kicked"
    if action == "ban":
        return "banned"
    if action == "integration_delete":
        return "integration removed"
    return "removed"


def _match_watched_bot_for_audit(
    entry: AuditEntry, bots: Sequence[WatchedBotConfig]
) -> WatchedBotConfig | None:
    if entry.action in {"kick", "ban"}:
        for bot in bots:
            if entry.target_id == bot.user_id:
                return bot
        return None
    if entry.action == "integration_delete":
        for bot in bots:
            if (
                entry.target_id == bot.user_id
                or (
                    entry.application_id is not None
                    and entry.application_id == bot.effective_application_id
                )
                or (entry.account_id is not None and entry.account_id == bot.user_id)
            ):
                return bot
    return None


def _format_removal_detail(entry: AuditEntry, *, catchup: bool = False) -> str:
    verb = _format_action_verb(entry.action)
    if entry.actor_name and entry.actor_id:
        who = f"{entry.actor_name} ({entry.actor_id})"
    elif entry.actor_id:
        who = f"user {entry.actor_id}"
    else:
        who = "unknown actor"
    base = f"{verb} by {who}"
    return f"{base} (Found on catch-up.)" if catchup else base


def _format_role_refs(roles: Sequence[AuditRoleChange]) -> str:
    if not roles:
        return "none"
    labels: list[str] = []
    for role in roles:
        name = _sanitize_gateway_label(role.role_name)
        labels.append(f"{name} ({role.role_id})" if name else role.role_id)
    return ", ".join(labels)


def _quoted(name: str) -> str:
    """Whoever picks the name must not be able to continue the line after it."""
    safe = _sanitize_gateway_label(name).replace('"', "'")
    return f'"{safe}"' if safe else "name unknown"  # a live webhook change doesn't tell it


def _with_permissions_when_given(entries: Sequence[AuditEntry]) -> list[AuditEntry]:
    """Note what each given role allowed then, where a later entry (oldest first) changed that."""
    allowed: dict[str, int] = {}
    noted: list[AuditEntry] = []
    for entry in reversed(entries):
        if entry.action == "role_update" and entry.permissions_before != entry.permissions_after:
            allowed[entry.target_id] = entry.permissions_before
        roles = tuple(replace(r, permissions=allowed.get(r.role_id)) for r in entry.roles_added)
        noted.append(replace(entry, roles_added=roles) if roles else entry)
    return noted[::-1]


def _changes_access(entry: AuditEntry) -> bool:
    """Whether a role gained a graded permission, or a webhook was made or moved."""
    if entry.action in _WEBHOOK_ACTIONS:
        return entry.action == "webhook_create" or entry.channel_id is not None
    return bool(gained_permissions(entry.permissions_before, entry.permissions_after))


def _entry_time_utc(value: dt.datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.UTC)
    return value.astimezone(dt.UTC).strftime("%Y-%m-%d %H:%M")


def _extract_raw_role_ids(member: object, everyone_role_id: str) -> tuple[str, ...]:
    """Read raw REST role IDs from `member._roles` so uncached roles are never silently dropped."""
    raw_roles = getattr(member, "_roles", None)
    ids: list[str] = [everyone_role_id]
    seen: set[str] = {everyone_role_id}
    if isinstance(raw_roles, Iterable):
        for item in cast(Iterable[object], raw_roles):
            rid = str(item)
            if rid not in seen:
                seen.add(rid)
                ids.append(rid)
        return tuple(ids)

    cached_roles = getattr(member, "roles", ())
    for role in cast(Iterable[object], cached_roles):
        rid = str(getattr(role, "id", ""))
        if rid and rid not in seen:
            seen.add(rid)
            ids.append(rid)
    return tuple(ids)


class WatcherRuntime:
    """Coordinates polling, live events, incidents, channel watch, and alerts over a backend."""

    def __init__(
        self,
        *,
        config: AppConfig,
        store: Store,
        backend: DiscordBackend,
        enqueue_alert: Callable[[Alert], object],
        mono_clock: Callable[[], float] | None = None,
        utc_clock: Callable[[], dt.datetime] | None = None,
        status_fetcher: Callable[[str], Awaitable[str | None]] | None = None,
        on_poll_complete: Callable[[], Awaitable[None]] | None = None,
        settle_delay_seconds: float = BOT_ADD_SETTLE_SECONDS,
        poll_interval_seconds: float = POLL_INTERVAL_SECONDS,
        startup_grace_seconds: float = STARTUP_POLL_GRACE_SECONDS,
    ) -> None:
        self._config = config
        self._store = store
        self._backend = backend
        self._enqueue_alert = enqueue_alert
        self._mono_clock = time.monotonic if mono_clock is None else mono_clock
        self._utc_clock = (lambda: dt.datetime.now(dt.UTC)) if utc_clock is None else utc_clock
        self._status_fetcher = status_fetcher
        self._on_poll_complete = on_poll_complete
        self._settle_delay_seconds = settle_delay_seconds
        self._poll_interval_seconds = poll_interval_seconds
        self._startup_grace_seconds = startup_grace_seconds

        self._servers_by_id: dict[str, ServerConfig] = {s.id: s for s in config.servers}
        self._tracker = IncidentTracker(
            offline_after_seconds=config.modules.bot_watch.offline_after_seconds,
            store=store,
        )
        # Resolve watcher_user_id dynamically off self._backend so login & retries ignore own posts.
        self._channel_watcher = ChannelWatcher(
            store=store,
            watcher_user_id=lambda: self._backend.watcher_user_id,
        )
        # Only currently readable watched channels accept live MESSAGE_CREATE events.
        self._readable_channel_ids: dict[str, set[str]] = {}
        # Per server, channels cleared since its poll began (None: all). That poll may have
        # swept them before the change, so it must not make them readable again.
        self._cleared_since_poll: dict[str, set[str | None]] = {}
        self._guild_names: dict[str, str] = {}
        self._channel_names: dict[str, str] = {}  # Discord blanks the name of a hidden one
        # Per server, the watched channels that the last poll couldn't read.
        self._unwatchable_channel_ids: dict[str, frozenset[str]] = {}
        # And those it may not view, also if Discord hasn't sent the stand-in for them yet.
        self._unviewable_channel_ids: dict[str, frozenset[str]] = {}
        self._servers_without_audit_log: set[str] = set()
        self._audit_locks: dict[str, asyncio.Lock] = {}
        self._seen_audit_ids: dict[str, None] = {}
        self._access_bursts = BurstLimiter()
        self._role_given_lock = asyncio.Lock()
        self._bot_accounts: dict[str, bool] = {}
        self._inflight_audit_ids: dict[str, set[int]] = {}
        self._failed_audit_ids: dict[str, set[int]] = {}
        self._deferred_audit_cursor: dict[str, tuple[int, dt.datetime]] = {}
        self._catchup_active: set[str] = set()
        self._catchup_pending: set[str] = set()
        self._catchup_marks: dict[str, int] = {}
        self._catchup_failures: dict[str, int] = {}
        self._catchup_failing_since: dict[str, dt.datetime] = {}
        self._catchup_failing_alerted: set[str] = set()
        self._catchup_entry_failures: dict[str, tuple[str, int]] = {}
        self._live_watcher_removed_gen: dict[str, int] = {}
        self._live_bot_removed_gen: dict[tuple[str, str], int] = {}
        self._live_removal_intents: dict[str, int] = {}
        self._live_person_removal_intents: dict[str, int] = {}
        self._live_person_removed_gen: dict[tuple[str, str], int] = {}
        initial_people = (
            [(srv.id, person_id) for srv in config.servers for person_id in srv.people]
            if config.modules.people_watch
            else []
        )
        self._person_last_seen_utc: dict[tuple[str, str], dt.datetime] = {}
        if initial_people:
            initial_utc = self._utc_clock()
            for person_key in initial_people:
                self._person_last_seen_utc[person_key] = initial_utc
        self._person_names: dict[tuple[str, str], str] = {}
        self._user_names: dict[str, str] = {}
        self._gateway_epoch = 0
        self._poll_task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._poll_wake = asyncio.Event()
        self._config_generation = 0

    @property
    def tracker(self) -> IncidentTracker:
        return self._tracker

    def _config_is_current(self, generation: int) -> bool:
        return self._config_generation == generation

    def set_backend(self, backend: DiscordBackend) -> None:
        """Swap the underlying Discord backend (e.g. after a fresh client retry)."""
        self._backend = backend
        self._gateway_epoch += 1
        self.clear_readable_channels()  # Messages may have been missed since the old client.

    def note_gateway_state_change(self) -> None:
        """Invalidate in-flight poll observations after a gateway availability/backend change."""
        self._gateway_epoch += 1

    def update_config(self, new_config: AppConfig, *, left_out: Collection[str] = ()) -> None:
        """Hot-reload monitoring config without dropping active incidents for kept targets.

        `left_out`: servers that are set up but may not be watched for now. Their place in the
        audit log is kept, so that nothing is missed if they come back.
        """
        new_config = mask_config_for_intents(new_config, getattr(self._backend, "intents", None))
        prev_servers = dict(self._servers_by_id)
        was_audit = self._config.modules.needs_audit_log
        self._config_generation += 1

        self._config = new_config
        self._servers_by_id = {s.id: s for s in new_config.servers}
        if new_config.modules.needs_audit_log:
            # Before anything below can fail: until their catch-up has run, live entries
            # must not move the cursor past the ones it still has to read.
            known = prev_servers.keys() if was_audit else ()
            self._catchup_pending.update(self._servers_by_id.keys() - known)
        self._tracker.set_offline_after_seconds(new_config.modules.bot_watch.offline_after_seconds)
        self._tracker.prune_unmonitored(self._is_incident_monitored)

        utc_now = self._utc_clock()
        active_people = {
            (srv.id, person_id)
            for srv in new_config.servers
            if new_config.modules.people_watch
            for person_id in srv.people
        }
        for person_key in list(self._person_last_seen_utc):
            if person_key not in active_people:
                self._person_last_seen_utc.pop(person_key, None)
        for person_key in active_people:
            self._person_last_seen_utc.setdefault(person_key, utc_now)
        for person_key in list(self._person_names):
            if person_key not in active_people:
                self._person_names.pop(person_key, None)
        active_servers = set(self._servers_by_id)
        with self._store.transaction():
            self._store.purge_removed_servers(active_servers | set(left_out))
            for sid in left_out:
                if sid in prev_servers:
                    logger.warning("server_left_out server=%s reason=owner_not_trusted", sid)
                if self._store.get_audit_cursor(sid) is None:
                    self.note_enroll_failure(sid)
            for ch_row in self._store.list_channels():
                if ch_row.unwatched_since is not None:
                    continue
                if not new_config.modules.channel_watch or ch_row.server_id not in active_servers:
                    self._store.mark_channel_unwatched(ch_row.channel_id, utc_now)

        removed_servers = set(prev_servers) - active_servers
        for sid in removed_servers:
            self._catchup_pending.discard(sid)
            self._catchup_marks.pop(sid, None)
            self._catchup_failing_since.pop(sid, None)
            self._catchup_failing_alerted.discard(sid)
            self._catchup_failures.pop(sid, None)
            self._catchup_entry_failures.pop(sid, None)
            self._deferred_audit_cursor.pop(sid, None)
            self._failed_audit_ids.pop(sid, None)

        if not new_config.modules.channel_watch:
            self._readable_channel_ids.clear()
        else:
            for sid in list(self._readable_channel_ids):
                srv = self._servers_by_id.get(sid)
                prev_srv = prev_servers.get(sid)
                if srv is None or (prev_srv is not None and srv.channels != prev_srv.channels):
                    self._readable_channel_ids.pop(sid, None)

        now_audit = new_config.modules.needs_audit_log
        new_servers = active_servers - set(prev_servers)
        if now_audit and not was_audit:
            self.mark_catchup_pending(active_servers)
        elif new_servers:
            self.mark_catchup_pending(new_servers)
        self.trigger_poll()

    def channel_counts(self, server_id: str) -> ChannelCounts:
        """What the last poll could read of the channels that should be watched."""
        if not self._config.modules.channel_watch:
            return ChannelCounts()
        found = self._find_watched_channels(server_id)
        wanted = {ch.channel_id for ch in found.watched} | set(found.invalid_included)
        unreadable = self._unwatchable_channel_ids.get(server_id)
        if unreadable is None:
            return ChannelCounts(unchecked=len(wanted), hidden_unknown=len(found.hidden_unknown))
        bad = wanted & (unreadable | {ch.channel_id for ch in found.watched if ch.hidden})
        return ChannelCounts(
            readable=len(wanted - bad),
            unreadable=len(bad),
            hidden_unknown=len(found.hidden_unknown),
        )

    async def channel_counts_at_startup(self, server_id: str) -> ChannelCounts:
        """The same before the first poll, going by permissions alone."""
        counts = self.channel_counts(server_id)
        guild = self._backend.get_guild(server_id)
        if guild is None or not counts.unchecked:
            return counts
        try:
            me = await asyncio.wait_for(
                self._backend.fetch_self_member(server_id), MEMBER_LOOKUP_TIMEOUT_SECONDS
            )
        except Exception as exc:
            logger.warning("self_member_fetch server=%s error=%s", server_id, type(exc).__name__)
            return counts
        readable = sum(
            watcher_can_read_channel(
                ch,
                watcher_user_id=self._backend.watcher_user_id,
                watcher_role_ids=me.role_ids,
                everyone_role_id=guild.everyone_role_id,
                role_permissions=guild.role_permissions,
                is_owner=me.is_owner,
            )
            for ch in self._find_watched_channels(server_id).watched
        )
        return replace(
            counts, readable=readable, unreadable=counts.unchecked - readable, unchecked=0
        )

    def _watched_channel_ids(self, server_id: str) -> frozenset[str]:
        """Announcement, read-only and included channels, whether or not channel_watch is on."""
        return frozenset(ch.channel_id for ch in self._find_watched_channels(server_id).watched)

    def _find_watched_channels(self, server_id: str) -> WatchedChannelsResult:
        srv = self._servers_by_id.get(server_id)
        snap = self._backend.get_guild(server_id)
        if srv is None or snap is None or not snap.available:
            return WatchedChannelsResult(watched=(), invalid_included=())
        everyone_perms = snap.role_permissions.get(snap.everyone_role_id, 0)
        mr_perms = (
            snap.role_permissions.get(srv.channels.member_role)
            if srv.channels.member_role is not None
            else None
        )
        return compute_watched_channels(
            _hide_channels(snap.channels, self._unviewable_channel_ids.get(server_id, ())),
            everyone_role_id=snap.everyone_role_id,
            everyone_permissions=everyone_perms,
            member_role_permissions=mr_perms,
            config=srv.channels,
            watched_before=self._channels_watched_before(server_id),
        )

    def _channels_watched_before(self, server_id: str) -> set[str]:
        """Channels that were watched when last seen, or already reported as unreadable."""
        stored = {
            row.channel_id
            for row in self._store.list_channels(server_id=server_id)
            if row.unwatched_since is None
        }
        return stored | {
            rec.key.target_id
            for rec in self._tracker.active_records()
            if rec.key.kind is IncidentKind.CHANNEL_UNWATCHABLE and rec.key.server_id == server_id
        }

    def clear_readable_channels(
        self,
        server_id: str | None = None,
        *,
        channel_id: str | None = None,
    ) -> None:
        """Invalidate cached readable channels so live messages wait for the next sweep."""
        if server_id is None:
            self._readable_channel_ids.clear()
            return
        cleared = self._cleared_since_poll.get(server_id)
        if cleared is not None:
            cleared.add(channel_id)
        if channel_id is None:
            self._readable_channel_ids.pop(server_id, None)
            return
        readable = self._readable_channel_ids.get(server_id)
        if readable is not None:
            readable.discard(channel_id)
            if not readable:
                self._readable_channel_ids.pop(server_id, None)

    def mark_catchup_pending(self, server_ids: Iterable[str] | None = None) -> None:
        """Prevent live audit entries from advancing SQLite cursor until catch-up finishes."""
        if not self._config.modules.needs_audit_log:
            return
        targets = self._servers_by_id if server_ids is None else server_ids
        for sid in targets:
            if sid in self._servers_by_id:
                self._catchup_pending.add(sid)
                self._catchup_marks[sid] = self._catchup_marks.get(sid, 0) + 1
                if self._store.get_audit_cursor(sid) is None:
                    self._first_start_lookback(sid)

    def note_enroll_failure(self, server_id: str) -> None:
        """Keep when enrolling first failed: once enrolled, however, catch-up starts from then."""
        key = ENROLL_FAILED_META_PREFIX + server_id
        if self._store.get_meta(key) is None:
            self._store.set_meta(key, format_utc(self._utc_clock()))

    def note_unapplied_servers(self, config: AppConfig) -> None:
        """Do that for each server in `config`, which can't be applied, that isn't watched yet."""
        for srv in config.servers:
            if srv.id not in self._servers_by_id:
                self.note_enroll_failure(srv.id)

    def forget_enroll_failure(self, server_id: str) -> None:
        self._store.delete_meta(ENROLL_FAILED_META_PREFIX + server_id)

    def _first_start_lookback(self, server_id: str) -> dt.datetime:
        """Start of a server's first catch-up: 10 minutes before it was first marked pending.

        Kept in the store until its first cursor is saved, so it stays put however long the
        first catch-up can't run (not connected, Discord errors, no permission) and across
        restarts. Measured from each attempt or each start it slides past unread entries.
        """
        key = _FIRST_START_META_PREFIX + server_id
        saved = self._store.get_meta(key)
        if saved:
            return parse_utc(saved)
        failed_since = self._store.get_meta(ENROLL_FAILED_META_PREFIX + server_id)
        started = parse_utc(failed_since) if failed_since else self._utc_clock()
        lookback_from = started - AUDIT_FIRST_START_LOOKBACK
        with self._store.transaction():
            self._store.set_meta(key, format_utc(lookback_from))
            self.forget_enroll_failure(server_id)
        return lookback_from

    def catchup_failing(self) -> tuple[tuple[str, dt.datetime], ...]:
        """Servers whose audit-log catch-up is failing, with the time of the first failure."""
        return tuple(
            sorted(
                (sid, since)
                for sid, since in self._catchup_failing_since.items()
                if sid in self._servers_by_id
            )
        )

    def audit_log_problem(self, server_id: str) -> str | None:
        """Why this server's audit log isn't read right now, unless catch-up is failing."""
        if not self._config.modules.needs_audit_log or server_id not in self._servers_by_id:
            return None
        if server_id in self._servers_without_audit_log:
            return AUDIT_LOG_MISSING
        return "not finished yet" if server_id in self._catchup_pending else None

    def _note_catchup_result(self, server_id: str, *, ok: bool) -> None:
        """Track a catch-up outage: one alert once it has lasted, one when it is over."""
        utc_now = self._utc_clock()
        if ok:
            since = self._catchup_failing_since.pop(server_id, None)
            if since is None or server_id not in self._catchup_failing_alerted:
                return
            self._catchup_failing_alerted.discard(server_id)
            alert = Alert(
                severity=Severity.MEDIUM,
                title="Audit-log catch-up recovered",
                lines=(f"Server ID: {server_id}", f"Was failing since {since:%Y-%m-%d %H:%M} UTC."),
                is_resolved=True,
                bypass_min_severity=True,
            )
        else:
            since = self._catchup_failing_since.setdefault(server_id, utc_now)
            if (
                server_id in self._catchup_failing_alerted
                or utc_now - since < AUDIT_CATCHUP_FAILING_ALERT_AFTER
            ):
                return
            alert = Alert(
                severity=Severity.MEDIUM,
                title="Audit-log catch-up failing",
                lines=(
                    f"Server ID: {server_id}",
                    f"Failing since {since:%Y-%m-%d %H:%M} UTC; retried every poll.",
                    "Changes made while the watcher was disconnected, such as bots added or "
                    "removed, may go unreported.",
                ),
                bypass_min_severity=True,
            )
        try:
            self._enqueue_alert(alert)
        except Exception as exc:
            # Never let the health alert break the poll; a failing one is tried again.
            logger.error(
                "audit_catchup_health_alert server=%s error=%s", server_id, type(exc).__name__
            )
            return
        if not ok:
            self._catchup_failing_alerted.add(server_id)

    def _audit_lock_for(self, server_id: str) -> asyncio.Lock:
        lock = self._audit_locks.get(server_id)
        if lock is None:
            lock = asyncio.Lock()
            self._audit_locks[server_id] = lock
        return lock

    def _mark_audit_seen(self, entry_id: str) -> bool:
        """Return True if newly marked, False if this entry_id was already handled."""
        if entry_id in self._seen_audit_ids:
            return False
        self._seen_audit_ids[entry_id] = None
        excess = len(self._seen_audit_ids) - SEEN_AUDIT_IDS_MAX
        if excess > 0:
            inflight: set[int] = set()
            for ids in self._inflight_audit_ids.values():
                inflight.update(ids)
            for old_id in list(self._seen_audit_ids):
                if excess <= 0 or old_id == entry_id:
                    break
                if int(old_id) not in inflight:
                    del self._seen_audit_ids[old_id]
                    excess -= 1
        return True

    def _is_incident_monitored(self, kind: IncidentKind, server_id: str, target_id: str) -> bool:
        srv = self._servers_by_id.get(server_id)
        if srv is None:
            return False
        if kind in {IncidentKind.WATCHER_REMOVED, IncidentKind.CANT_CHECK_SERVER}:
            return True
        if kind is IncidentKind.LOST_AUDIT_LOG:
            return self._config.modules.needs_audit_log
        if kind is IncidentKind.BOT_REMOVED:
            return self._config.modules.bot_watch.enabled and any(
                b.user_id == target_id for b in srv.bots
            )
        if kind is IncidentKind.BOT_OFFLINE:
            return self._config.modules.bot_watch.offline_enabled and any(
                b.user_id == target_id for b in srv.bots
            )
        if kind in {IncidentKind.PERSON_REMOVED, IncidentKind.PERSON_LEFT}:
            return self._config.modules.people_watch and target_id in srv.people
        if kind is IncidentKind.CHANNEL_UNWATCHABLE:
            return self._config.modules.channel_watch
        return False

    def load_persisted_state(self) -> list[str]:
        """Reconcile orphaned DB rows against config, load open incidents, return summary."""
        utc_now = self._utc_clock()
        active_servers = set(self._servers_by_id)
        with self._store.transaction():
            self._store.purge_removed_servers(active_servers)
            for ch_row in self._store.list_channels():
                if ch_row.unwatched_since is not None:
                    continue
                if not self._config.modules.channel_watch or ch_row.server_id not in active_servers:
                    self._store.mark_channel_unwatched(ch_row.channel_id, utc_now)
            for inc_row in self._store.list_incidents():
                try:
                    kind = IncidentKind(inc_row.kind)
                except ValueError:
                    self._store.delete_incident(inc_row.incident_key)
                    continue
                if not self._is_incident_monitored(kind, inc_row.server_id, inc_row.target_id):
                    self._store.delete_incident(inc_row.incident_key)

        carried = self._tracker.load_from_store(now=self._mono_clock(), utc_now=utc_now)
        return [
            f"Carried over ({rec.state.value}): {rec.key.kind.value} "
            f"server={rec.key.server_id} target={rec.key.target_id}"
            for rec in carried
        ]

    def trigger_poll(self) -> None:
        """Wake the poll loop immediately (e.g. right after initial gateway ready)."""
        self._poll_wake.set()

    def start_poll_loop(self) -> None:
        """Start the independent 2-minute poll loop (runs whether connected or not)."""
        if self._poll_task is not None and not self._poll_task.done():
            return
        self._stop_event.clear()
        self._poll_task = asyncio.create_task(self._poll_loop(), name="watcher-poll-loop")

    async def stop_poll_loop(self) -> None:
        """Stop the poll loop cleanly."""
        self._stop_event.set()
        self._poll_wake.set()
        if self._poll_task is not None:
            self._poll_task.cancel()
            await asyncio.gather(self._poll_task, return_exceptions=True)
            self._poll_task = None

    async def _wait_poll_interval(self, seconds: float) -> None:
        if seconds <= 0 or self._stop_event.is_set() or self._poll_wake.is_set():
            return
        wait_stop = asyncio.create_task(self._stop_event.wait())
        wait_wake = asyncio.create_task(self._poll_wake.wait())
        try:
            await asyncio.wait(
                {wait_stop, wait_wake},
                timeout=seconds,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            for t in (wait_stop, wait_wake):
                if not t.done():
                    t.cancel()
            await asyncio.gather(wait_stop, wait_wake, return_exceptions=True)

    async def _poll_loop(self) -> None:
        # Brief grace before poll #1 so normal startup connects via on_ready first
        # and fatal auth/intent errors exit without pinging heartbeat.
        if (
            self._startup_grace_seconds > 0
            and not self._backend.is_connected()
            and not self._poll_wake.is_set()
        ):
            await self._wait_poll_interval(self._startup_grace_seconds)

        while not self._stop_event.is_set():
            self._poll_wake.clear()
            try:
                await self.run_poll()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.error("poll_loop error=%s", type(exc).__name__)
            await self._wait_poll_interval(self._poll_interval_seconds)

    def _bot_config(self, server_id: str, bot_id: str) -> WatchedBotConfig | None:
        srv = self._servers_by_id.get(server_id)
        if srv is None:
            return None
        for bot in srv.bots:
            if bot.user_id == bot_id:
                return bot
        return None

    def _server_label(self, server_id: str) -> str:
        name = self._backend.guild_name(server_id)
        if name:
            self._guild_names[server_id] = name
            return name
        return self._guild_names.get(server_id, server_id)

    def _channel_name(self, server_id: str, channel_id: str) -> str | None:
        """Its name, or the last one seen if it is hidden now."""
        return self._backend.channel_name(server_id, channel_id) or self._channel_names.get(
            channel_id
        )

    def _channel_label(self, server_id: str, channel_id: str) -> str:
        return self._channel_name(server_id, channel_id) or channel_id

    async def _safe_fetch_member(
        self, server_id: str, user_id: str, *, timeout_seconds: float | None = None
    ) -> MemberLookupOutcome:
        try:
            return await asyncio.wait_for(
                self._backend.fetch_member(server_id, user_id), timeout_seconds
            )
        except Exception as exc:
            return MemberLookupOutcome(status=MemberLookupStatus.ERROR, error=type(exc).__name__)

    async def _resolve_actor_name(self, server_id: str, entry: AuditEntry) -> AuditEntry:
        if entry.actor_name:
            if entry.actor_id:
                self._remember_user_name(entry.actor_id, entry.actor_name)
            return entry
        if not entry.actor_id:
            return entry
        cached = self._user_names.get(entry.actor_id)
        if cached:
            return replace(entry, actor_name=cached)
        outcome = await self._safe_fetch_member(server_id, entry.actor_id)
        name = ""
        if outcome.status is MemberLookupStatus.FOUND and outcome.member is not None:
            name = outcome.member.display_name or outcome.member.username
        if not name:
            name = await self._safe_fetch_user_name(entry.actor_id) or ""
        safe = _sanitize_gateway_label(name)
        if not safe:
            return entry
        self._remember_user_name(entry.actor_id, safe)
        return replace(entry, actor_name=safe)

    def _remember_user_name(self, user_id: str, name: str) -> None:
        safe = _sanitize_gateway_label(name)
        if not user_id or not safe:
            return
        self._user_names[user_id] = safe
        if len(self._user_names) > 1_000:
            oldest = next(iter(self._user_names))
            if oldest != user_id:
                self._user_names.pop(oldest, None)

    def _remember_person_name(self, server_id: str, person_id: str, name: str) -> None:
        safe = _sanitize_gateway_label(name)
        if not safe:
            return
        self._person_names[(server_id, person_id)] = safe
        self._remember_user_name(person_id, safe)

    async def _safe_fetch_user_name(self, user_id: str) -> str | None:
        try:
            raw = await self._backend.fetch_user_name(user_id)
        except Exception as exc:
            logger.warning("fetch_user_name_failed user=%s error=%s", user_id, type(exc).__name__)
            return None
        if not raw:
            return None
        safe = _sanitize_gateway_label(raw)
        return safe or None

    async def _resolve_person_name(
        self,
        server_id: str,
        person_id: str,
        *,
        known_name: str = "",
        try_member: bool = True,
    ) -> str | None:
        safe_known = _sanitize_gateway_label(known_name) if known_name else ""
        if safe_known:
            self._remember_person_name(server_id, person_id, safe_known)
            return safe_known
        cached = self._person_names.get((server_id, person_id))
        if cached:
            return cached
        if try_member:
            outcome = await self._safe_fetch_member(server_id, person_id)
            if outcome.status is MemberLookupStatus.FOUND and outcome.member is not None:
                candidate = outcome.member.display_name or outcome.member.username
                safe = _sanitize_gateway_label(candidate)
                if safe:
                    self._remember_person_name(server_id, person_id, safe)
                    return safe
        user_name = await self._safe_fetch_user_name(person_id)
        if user_name:
            self._remember_person_name(server_id, person_id, user_name)
            return user_name
        return None

    def _person_display(self, server_id: str, person_id: str) -> str:
        name = self._person_names.get((server_id, person_id))
        return f"{name} ({person_id})" if name else person_id

    def person_display_name(self, server_id: str, person_id: str) -> str | None:
        """In-memory last known display name for a watched person (never persisted)."""
        return self._person_names.get((server_id, person_id))

    def _actor_display(self, actor_id: str | None) -> str:
        if not actor_id:
            return "unknown user"
        name = self._user_names.get(actor_id)
        return f"{name} ({actor_id})" if name else f"user {actor_id}"

    def _active_person_kind(self, server_id: str, person_id: str) -> IncidentKind | None:
        for rec in self._tracker.active_records():
            if (
                rec.key.server_id == server_id
                and rec.key.target_id == person_id
                and rec.key.kind in {IncidentKind.PERSON_REMOVED, IncidentKind.PERSON_LEFT}
            ):
                return rec.key.kind
        return None

    @staticmethod
    def _person_removal_detail_code(entry: AuditEntry, *, catchup: bool) -> str:
        action = entry.action if entry.action in {"kick", "ban"} else "removed"
        return encode_person_removal_detail(
            action=action,
            entry_id=entry.entry_id,
            actor_id=entry.actor_id,
            occurred_at=entry.created_at,
            catchup=catchup,
        )

    async def _find_recent_person_removal(
        self,
        server_id: str,
        person_id: str,
        *,
        since_utc: dt.datetime,
    ) -> tuple[AuditEntry | None, bool]:
        """Find the newest kick/ban of `person_id` no older than `since_utc`.

        Returns `(entry, failed)`, where `failed` is True when any kick/ban search failed.
        """
        newest: AuditEntry | None = None
        failed = False
        for action in ("kick", "ban"):
            try:
                entries = await self._backend.fetch_audit_logs(
                    server_id,
                    actions=(action,),
                    limit=AUDIT_REMOVAL_SEARCH_LIMIT,
                )
            except Exception as exc:
                failed = True
                logger.warning(
                    "person_removal_audit_search server=%s action=%s error=%s",
                    server_id,
                    action,
                    type(exc).__name__,
                )
                continue
            for entry in entries:
                if entry.action != action or entry.target_id != person_id:
                    continue
                if entry.created_at < since_utc:
                    continue
                if newest is None or int(entry.entry_id) > int(newest.entry_id):
                    newest = entry
        return newest, failed

    async def _fetch_status_quote(self, url: str) -> str | None:
        if self._status_fetcher is None:
            return None
        try:
            return await self._status_fetcher(url)
        except Exception:
            return None

    async def _prefetch_status_quotes(
        self, observation: PollObservation, *, now: float
    ) -> tuple[str | None, dict[str, str | None]]:
        """Fetch status text for open MEDIUM posts before the poll transaction commits."""
        needs_discord, bot_keys = self._tracker.pending_quote_targets(observation, now=now)
        if not needs_discord:
            return None, {}
        urls = [DISCORD_STATUS_URL]
        for server_id, bot_id in bot_keys:
            bot = self._bot_config(server_id, bot_id)
            if bot is not None and bot.status_page and bot.status_page not in urls:
                urls.append(bot.status_page)
        quotes = await asyncio.gather(*(self._fetch_status_quote(url) for url in urls))
        return quotes[0], dict(zip(urls[1:], quotes[1:], strict=True))

    def _emit_incident_posts(
        self,
        posts: Sequence[IncidentPost],
        *,
        discord_status: str | None = None,
        status_cache: dict[str, str | None] | None = None,
    ) -> None:
        if not posts:
            return
        cache = status_cache if status_cache is not None else {}
        for post in posts:
            alert = self._render_incident_post(
                post,
                discord_status=discord_status,
                status_cache=cache,
            )
            logger.info(
                "alert_enqueued kind=%s resolved=%s severity=%s items=%d",
                post.kind.value,
                post.resolved,
                alert.severity.value,
                len(post.items),
            )
            self._enqueue_alert(alert)

    def _emit_sync_incident_posts(self, posts: Sequence[IncidentPost]) -> None:
        """Emit incident posts that require no async status-page lookups (safe inside SQLite tx)."""
        for post in posts:
            alert = self._render_sync_incident_post(post)
            logger.info(
                "alert_enqueued kind=%s resolved=%s severity=%s items=%d",
                post.kind.value,
                post.resolved,
                alert.severity.value,
                len(post.items),
            )
            self._enqueue_alert(alert)

    def _render_sync_incident_post(self, post: IncidentPost) -> Alert:
        lines: list[str] = []
        if post.kind is IncidentKind.WATCHER_REMOVED:
            names = ", ".join(self._server_label(i.key.server_id) for i in post.items)
            if post.resolved:
                title = f"The watcher is back in {names}"
                lines.append("Monitoring has resumed for the re-added server(s).")
            else:
                title = f"Watcher removed from {names}"
                for item in post.items:
                    lines.append(
                        f"Server: {self._server_label(item.key.server_id)} ({item.key.server_id})"
                    )
        elif post.kind in {IncidentKind.PERSON_REMOVED, IncidentKind.PERSON_LEFT}:
            return self._render_person_incident_post(post)
        else:
            if len(post.items) == 1:
                only = post.items[0]
                bot = self._bot_config(only.key.server_id, only.key.target_id)
                bot_label = bot.name if bot is not None else only.key.target_id
                srv_label = self._server_label(only.key.server_id)
                title = (
                    f"{bot_label} is back in {srv_label}"
                    if post.resolved
                    else f"{bot_label} removed from {srv_label}"
                )
            else:
                title = "Watched bots restored" if post.resolved else "Watched bots removed"
            for item in post.items:
                bot = self._bot_config(item.key.server_id, item.key.target_id)
                bot_label = bot.name if bot is not None else item.key.target_id
                srv_label = self._server_label(item.key.server_id)
                if post.resolved:
                    lines.append(f"{bot_label} ({item.key.target_id}) is back in {srv_label}.")
                else:
                    detail = item.detail or "not found in the audit log"
                    lines.append(f"{bot_label} ({item.key.target_id}) in {srv_label}: {detail}")
        return Alert(
            severity=post.severity,
            title=title,
            lines=tuple(lines),
            mention=post.mention,
            is_resolved=post.resolved,
        )

    def _render_person_incident_post(self, post: IncidentPost) -> Alert:
        lines: list[str] = []
        if len(post.items) == 1:
            only = post.items[0]
            srv_label = self._server_label(only.key.server_id)
            display = self._person_display(only.key.server_id, only.key.target_id)
            if post.resolved:
                title = f"{display} is back in {srv_label}"
            elif post.kind is IncidentKind.PERSON_REMOVED:
                parsed = decode_person_removal_detail(only.detail)
                action = parsed.action if parsed is not None else ""
                verb = {"kick": "kicked", "ban": "banned"}.get(action, "removed")
                title = f"{display} {verb} from {srv_label}"
            elif only.detail == PERSON_LEFT_UNAVAILABLE_DETAIL:
                title = f"{display} is gone from {srv_label}"
            else:
                title = f"{display} left {srv_label}"
        elif post.resolved:
            title = "Watched people are back"
        elif post.kind is IncidentKind.PERSON_REMOVED:
            title = "Watched people removed"
        elif any(item.detail == PERSON_LEFT_UNAVAILABLE_DETAIL for item in post.items):
            title = "Watched people are gone"
        else:
            title = "Watched people left"
        for item in post.items:
            srv_label = self._server_label(item.key.server_id)
            display = self._person_display(item.key.server_id, item.key.target_id)
            if post.resolved:
                lines.append(f"{display} is back in {srv_label}.")
            elif post.kind is IncidentKind.PERSON_REMOVED:
                parsed = decode_person_removal_detail(item.detail)
                action = parsed.action if parsed is not None else ""
                actor_id = parsed.actor_id if parsed is not None else None
                verb = {"kick": "kicked", "ban": "banned"}.get(action, "removed")
                line = f"{display} in {srv_label}: {verb} by {self._actor_display(actor_id)}."
                if parsed is not None and parsed.catchup:
                    if parsed.occurred_utc:
                        line += f" (Found on catch-up; happened {parsed.occurred_utc} UTC.)"
                    else:
                        line += " (Found on catch-up.)"
                lines.append(line)
            elif item.detail == PERSON_LEFT_UNAVAILABLE_DETAIL:
                lines.append(
                    f"{display} in {srv_label}: gone. The audit log couldn't be read, "
                    "so this may be a kick or a ban."
                )
            else:
                lines.append(
                    f"{display} in {srv_label}: left, or was removed by a prune "
                    "(Discord doesn't tell the two apart)."
                )
        return Alert(
            severity=post.severity,
            title=title,
            lines=tuple(lines),
            mention=post.mention,
            is_resolved=post.resolved,
        )

    def _render_incident_post(
        self,
        post: IncidentPost,
        *,
        discord_status: str | None,
        status_cache: dict[str, str | None],
    ) -> Alert:
        lines: list[str] = []
        links: list[AlertLink] = []
        seen_links: set[str] = set()
        cache = status_cache

        def _add_link(label: str, url: str) -> None:
            if url not in seen_links:
                seen_links.add(url)
                links.append(AlertLink(label=label, url=url))

        if post.kind in {IncidentKind.WATCHER_REMOVED, IncidentKind.BOT_REMOVED}:
            return self._render_sync_incident_post(post)
        if post.kind in {IncidentKind.PERSON_REMOVED, IncidentKind.PERSON_LEFT}:
            return self._render_person_incident_post(post)
        if post.kind is IncidentKind.CANT_CHECK_SERVER:
            title = "Server check recovered" if post.resolved else "Can't check Discord server(s)"
            for item in post.items:
                srv_name = self._server_label(item.key.server_id)
                if post.resolved:
                    lines.append(f"{srv_name} ({item.key.server_id}): checks resumed.")
                else:
                    reason = item.detail or "check failed"
                    lines.append(f"{srv_name} ({item.key.server_id}): {reason}")
            if not post.resolved and discord_status:
                lines.append(f"Discord status: {discord_status}")
                _add_link("Discord Status", DISCORD_STATUS_URL)
        elif post.kind is IncidentKind.LOST_AUDIT_LOG:
            title = (
                "View Audit Log permission restored"
                if post.resolved
                else "Watcher lost View Audit Log permission"
            )
            unseen = "bots added and who removed a bot"
            if self._config.modules.people_watch:
                unseen += ", kicks, bans and role changes of watched people"
            if self._config.modules.access_watch:
                unseen += ", new webhooks, and roles gaining permissions"
            for item in post.items:
                srv_name = self._server_label(item.key.server_id)
                if post.resolved:
                    lines.append(f"{srv_name} ({item.key.server_id}): View Audit Log restored.")
                else:
                    lines.append(
                        f"{srv_name} ({item.key.server_id}): {unseen} "
                        "can't be seen until View Audit Log is granted."
                    )
        elif post.kind is IncidentKind.BOT_OFFLINE:
            if len(post.items) == 1:
                only = post.items[0]
                bot = self._bot_config(only.key.server_id, only.key.target_id)
                bot_label = bot.name if bot is not None else only.key.target_id
                srv_label = self._server_label(only.key.server_id)
                state_txt = "on and off" if only.on_and_off else "offline"
                title = (
                    f"{bot_label} is back online in {srv_label}"
                    if post.resolved
                    else f"{bot_label} is {state_txt} in {srv_label}"
                )
            else:
                title = "Watched bots back online" if post.resolved else "Watched bots offline"
            for item in post.items:
                bot = self._bot_config(item.key.server_id, item.key.target_id)
                bot_label = bot.name if bot is not None else item.key.target_id
                srv_label = self._server_label(item.key.server_id)
                if post.resolved:
                    lines.append(
                        f"{bot_label} ({item.key.target_id}) is back online in {srv_label}."
                    )
                else:
                    state_txt = "on and off" if item.on_and_off else "offline"
                    lines.append(f"{bot_label} ({item.key.target_id}) in {srv_label}: {state_txt}")
                    if bot is not None and bot.status_page:
                        _add_link(f"{bot.name} Status", bot.status_page)
                        quote_txt = cache.get(bot.status_page)
                        if quote_txt:
                            lines.append(f"{bot.name} status: {quote_txt}")
            if not post.resolved and discord_status:
                lines.append(f"Discord status: {discord_status}")
                _add_link("Discord Status", DISCORD_STATUS_URL)
        else:
            back = [
                item.key.target_id in self._watched_channel_ids(item.key.server_id)
                for item in post.items
            ]
            if not post.resolved:
                title = "Channel(s) can't be watched"
            elif all(back):
                title = "Watched channel(s) readable again"
            elif any(back):
                title = "Channel(s) readable again or no longer watched"
            else:
                title = "Channel(s) no longer watched"
            for item, is_back in zip(post.items, back, strict=True):
                srv_label = self._server_label(item.key.server_id)
                ch_label = self._channel_label(item.key.server_id, item.key.target_id)
                if post.resolved:
                    state = (
                        "readable again."
                        if is_back
                        else "no longer watched (deleted, excluded or not read-only any more)."
                    )
                    lines.append(f"#{ch_label} ({item.key.target_id}) in {srv_label}: {state}")
                else:
                    reason = item.detail or "missing View Channel or Read Message History"
                    lines.append(f"#{ch_label} ({item.key.target_id}) in {srv_label}: {reason}")

        return Alert(
            severity=post.severity,
            title=title,
            lines=tuple(lines),
            links=tuple(links),
            mention=post.mention,
            is_resolved=post.resolved,
        )

    async def _search_removal_audit_log(self, server_id: str, bot: WatchedBotConfig) -> str:
        """Search latest 50 audit entries of each removal kind and pick the newest matching one."""
        newest: AuditEntry | None = None
        failed = False
        for action in _REMOVAL_ACTIONS:
            try:
                entries = await self._backend.fetch_audit_logs(
                    server_id,
                    actions=(action,),
                    limit=AUDIT_REMOVAL_SEARCH_LIMIT,
                )
            except Exception as exc:
                failed = True
                logger.warning(
                    "audit_removal_search server=%s action=%s error=%s",
                    server_id,
                    action,
                    type(exc).__name__,
                )
                continue
            for entry in entries:
                matched = _match_watched_bot_for_audit(entry, (bot,))
                if matched is not None and (
                    newest is None or int(entry.entry_id) > int(newest.entry_id)
                ):
                    newest = entry
        if newest is not None:
            resolved = await self._resolve_actor_name(server_id, newest)
            return _format_removal_detail(resolved)
        return "the audit log couldn't be read" if failed else "not found in the audit log"

    async def _prepare_unusual_sender_alerts(
        self,
        findings: Sequence[UnusualSenderFinding],
        *,
        generation: int | None = None,
        wrap_enqueue_errors: bool = False,
    ) -> FindingsCommit:
        """Resolve member details before the transaction and return the sync commit callback."""
        targets: dict[tuple[str, str], None] = {}
        for finding in findings:
            sender = finding.sender
            if sender.kind is SenderKind.WEBHOOK:
                continue
            uid = sender.user_id or finding.message.author_id
            targets.setdefault((finding.message.server_id, uid), None)
        outcomes: dict[tuple[str, str], MemberLookupOutcome] = {}
        if targets:
            keys = tuple(targets)
            results = await asyncio.gather(
                *(
                    self._safe_fetch_member(
                        server_id, uid, timeout_seconds=MEMBER_LOOKUP_TIMEOUT_SECONDS
                    )
                    for server_id, uid in keys
                )
            )
            outcomes = dict(zip(keys, results, strict=True))
        if generation is not None and not self._config_is_current(generation):
            raise _PollConfigChanged

        def _commit(actual_findings: tuple[UnusualSenderFinding, ...]) -> None:
            try:
                self._enqueue_unusual_sender_alerts(actual_findings, outcomes)
            except Exception as exc:
                if wrap_enqueue_errors:
                    raise _AlertEnqueueError(type(exc).__name__) from exc
                raise

        return _commit

    def _enqueue_unusual_sender_alerts(
        self,
        findings: Sequence[UnusualSenderFinding],
        outcomes: Mapping[tuple[str, str], MemberLookupOutcome],
    ) -> None:
        for finding in findings:
            outcome: MemberLookupOutcome | None = None
            sender = finding.sender
            if sender.kind is not SenderKind.WEBHOOK:
                uid = sender.user_id or finding.message.author_id
                outcome = outcomes.get(
                    (finding.message.server_id, uid),
                    MemberLookupOutcome(status=MemberLookupStatus.ERROR),
                )
            alert = self._render_unusual_sender_alert(finding, outcome)
            msg = finding.message
            logger.info(
                "alert_enqueued kind=unusual_sender server=%s channel=%s message=%s",
                msg.server_id,
                msg.channel_id,
                msg.message_id,
            )
            self._enqueue_alert(alert)

    def _render_unusual_sender_alert(
        self,
        finding: UnusualSenderFinding,
        outcome: MemberLookupOutcome | None,
    ) -> Alert:
        msg = finding.message
        srv_name = self._server_label(msg.server_id)
        ch_name = self._channel_label(msg.server_id, msg.channel_id)
        title = f"Unusual sender in #{ch_name} ({srv_name})"
        lines: list[str] = []

        if finding.found_on_first_read:
            lines.append("Found when the watcher started watching this channel.")

        sender = finding.sender
        if sender.kind is SenderKind.WEBHOOK:
            wh_name = msg.webhook_name or msg.author_name or "Webhook"
            lines.append(f"Webhook: {wh_name} (ID: {sender.webhook_id})")
            if msg.is_crosspost:
                lines.append("Crosspost from a followed channel.")
        else:
            if sender.kind is SenderKind.INTERACTION_USER:
                bot_label = msg.author_name or f"bot {sender.via_bot_id}"
                lines.append(f"Posted through {bot_label} with a command or button.")

            uid = sender.user_id or msg.author_id
            created = snowflake_created_at(uid)
            if (
                outcome is not None
                and outcome.status is MemberLookupStatus.FOUND
                and outcome.member is not None
            ):
                mem = outcome.member
                bot_tag = " [bot]" if mem.is_bot else ""
                lines.append(
                    f"Sender: {mem.display_name} (@{mem.username}, ID: {mem.user_id}){bot_tag}"
                )
                joined_str = (
                    mem.joined_at.strftime("%Y-%m-%d %H:%M UTC")
                    if mem.joined_at is not None
                    else "unknown"
                )
                lines.append(
                    f"Account created: {created.strftime('%Y-%m-%d %H:%M UTC')} | "
                    f"Joined server: {joined_str}"
                )
                if mem.role_names:
                    top_roles = ", ".join(mem.role_names[:5])
                    lines.append(f"Roles (highest first): {top_roles}")
                else:
                    lines.append("Roles: none")
            elif outcome is not None and outcome.status is MemberLookupStatus.NOT_FOUND:
                lines.append(
                    f"Sender ID: {uid} (not in the server any more; "
                    f"account created {created.strftime('%Y-%m-%d %H:%M UTC')})"
                )
            else:
                lines.append(
                    f"Sender ID: {uid} (member details unavailable; "
                    f"account created {created.strftime('%Y-%m-%d %H:%M UTC')})"
                )

        lines.append(UNUSUAL_SENDER_NOTE)
        msg_url = f"https://discord.com/channels/{msg.server_id}/{msg.channel_id}/{msg.message_id}"
        return Alert(
            severity=Severity.HIGH,
            title=title,
            lines=tuple(lines),
            links=(AlertLink(label="Jump to message", url=msg_url),),
            mention=True,
        )

    async def _grade_and_alert_bot_added(
        self,
        server_id: str,
        entry: AuditEntry,
        *,
        settle: bool,
        catchup: bool,
    ) -> None:
        if not self._config.modules.bot_added or server_id not in self._servers_by_id:
            return
        if settle and self._settle_delay_seconds > 0:
            await asyncio.sleep(self._settle_delay_seconds)
        if not self._config.modules.bot_added or server_id not in self._servers_by_id:
            return

        resolved_entry = await self._resolve_actor_name(server_id, entry)
        guild = self._backend.get_guild(server_id)
        perm_bits: int | None = None
        bot_display = resolved_entry.target_name or f"Bot {resolved_entry.target_id}"
        outcome = await self._safe_fetch_member(server_id, resolved_entry.target_id)
        if not self._config.modules.bot_added or server_id not in self._servers_by_id:
            return
        srv_now = self._servers_by_id[server_id]
        if resolved_entry.target_id == self._backend.watcher_user_id or any(
            b.user_id == resolved_entry.target_id for b in srv_now.bots
        ):
            return
        if outcome.status is MemberLookupStatus.FOUND and outcome.member is not None:
            bot_display = f"{outcome.member.display_name} (@{outcome.member.username})"
            if guild is not None and guild.everyone_role_id in guild.role_permissions:
                all_role_ids = (guild.everyone_role_id, *outcome.member.role_ids)
                if all(rid in guild.role_permissions for rid in all_role_ids):
                    perm_bits = combine_role_permissions(
                        guild.role_permissions[rid] for rid in all_role_ids
                    )

        grade = grade_bot_permissions(perm_bits)
        srv_label = self._server_label(server_id)
        if resolved_entry.actor_name and resolved_entry.actor_id:
            who = f"{resolved_entry.actor_name} ({resolved_entry.actor_id})"
        elif resolved_entry.actor_id:
            who = f"user {resolved_entry.actor_id}"
        else:
            who = "unknown user"

        lines = [
            f"Bot: {bot_display} (ID: {resolved_entry.target_id})",
            f"Added by: {who}",
            f"Permissions: {grade.summary}",
        ]
        if catchup:
            lines.append("Found on catch-up.")

        alert = Alert(
            severity=grade.severity,
            title=f"Bot added to {srv_label}",
            lines=tuple(lines),
            mention=grade.mention,
        )
        logger.info(
            "alert_enqueued kind=bot_added server=%s target=%s severity=%s",
            server_id,
            resolved_entry.target_id,
            grade.severity.value,
        )
        self._enqueue_alert(alert)

    async def _alert_person_roles_changed(
        self,
        server_id: str,
        entry: AuditEntry,
        *,
        catchup: bool,
    ) -> None:
        if not self._config.modules.people_watch or server_id not in self._servers_by_id:
            return
        srv = self._servers_by_id[server_id]
        if entry.target_id not in srv.people:
            return
        resolved = await self._resolve_actor_name(server_id, entry)
        if not self._config.modules.people_watch or server_id not in self._servers_by_id:
            return
        if entry.target_id not in self._servers_by_id[server_id].people:
            return
        await self._resolve_person_name(
            server_id,
            entry.target_id,
            known_name=entry.target_name,
        )
        if not self._config.modules.people_watch or server_id not in self._servers_by_id:
            return
        if entry.target_id not in self._servers_by_id[server_id].people:
            return

        guild = self._backend.get_guild(server_id)
        role_permissions = guild.role_permissions if guild is not None else {}
        changed_ids: list[str] = []
        for role in (*entry.roles_removed, *entry.roles_added):
            if role.role_id not in changed_ids:
                changed_ids.append(role.role_id)
        known_permissions = [
            role_permissions[role_id] for role_id in changed_ids if role_id in role_permissions
        ]
        grade = grade_bot_permissions(combine_role_permissions(known_permissions))
        severity = grade.severity
        permissions_known = len(known_permissions) == len(changed_ids) > 0
        if severity is Severity.LOW and not permissions_known:
            severity = Severity.MEDIUM

        srv_label = self._server_label(server_id)
        display = self._person_display(server_id, entry.target_id)
        lines = [
            f"Person: {display}",
            f"Changed by: {self._actor_display(resolved.actor_id)}",
            f"Roles added: {_format_role_refs(entry.roles_added)}",
            f"Roles removed: {_format_role_refs(entry.roles_removed)}",
        ]
        if grade.matched_permissions:
            lines.append(f"Permissions: {', '.join(grade.matched_permissions)}")
        if not permissions_known:
            some = "some of them " if known_permissions else ""
            lines.append(f"Changed role permissions: {some}unknown")
        if catchup:
            lines.append(f"Found on catch-up; happened {_entry_time_utc(entry.created_at)} UTC.")
        alert = Alert(
            severity=severity,
            title=f"Roles changed for {display} in {srv_label}",
            lines=tuple(lines),
            mention=grade.mention,
        )
        logger.info(
            "alert_enqueued kind=person_roles server=%s target=%s severity=%s",
            server_id,
            entry.target_id,
            severity.value,
        )
        self._enqueue_alert(alert)

    async def _alert_access_changed(
        self, server_id: str, entry: AuditEntry, *, catchup: bool
    ) -> None:
        """A role gained dangerous permissions, or a webhook was made or moved."""

        def _wanted() -> bool:
            return self._config.modules.access_watch and server_id in self._servers_by_id

        if not _wanted():
            return
        if entry.action == "role_create" and await self._came_with_a_new_bot(
            server_id, entry, settle=not catchup
        ):
            return
        by_bot = entry.action in _WEBHOOK_ACTIONS and await self._actor_is_bot(
            server_id, entry.actor_id
        )
        await self._resolve_actor_name(server_id, entry)
        if not _wanted():
            return

        if entry.action in _WEBHOOK_ACTIONS:
            alert = self._webhook_alert(server_id, entry, by_bot=by_bot)
        else:
            alert = self._role_alert(server_id, entry)

        # Harmless-looking changes must not use up the alerts for a worse one: @everyone and the
        # member role count apart, and a permission not told of yet is always reported.
        everyones = (server_id, self._servers_by_id[server_id].channels.member_role)
        key = (
            server_id,
            entry.actor_id,
            entry.action in _WEBHOOK_ACTIONS,
            entry.target_id if entry.target_id in everyones else None,
            alert.severity,
        )
        gained = gained_permissions(entry.permissions_before, entry.permissions_after)
        self._enqueue_access_alert(server_id, entry, alert, key, gained, catchup=catchup)

    def _is_burst(self, server_id: str, entry: AuditEntry, key: Hashable, permissions: int) -> bool:
        """Whether enough alerts like this were sent, and they named all these permissions."""
        sent, told, _ = self._access_bursts.sent(key, entry.created_at)
        if sent < BURST_ALERTS or permissions & ~told:
            return False
        logger.info(
            "alert_not_sent reason=burst kind=%s server=%s target=%s",
            entry.action,
            server_id,
            entry.target_id,
        )
        return True

    def _enqueue_access_alert(
        self,
        server_id: str,
        entry: AuditEntry,
        alert: Alert,
        key: Hashable,
        permissions: int,
        *,
        catchup: bool,
    ) -> None:
        if self._is_burst(server_id, entry, key, permissions):
            return
        sent, _, until = self._access_bursts.sent(key, entry.created_at)
        lines = alert.lines
        if sent >= BURST_ALERTS - 1:
            lines += (
                f"This is alert {sent + 1} about changes like this by the same account. More "
                f"of the same aren't reported until {_entry_time_utc(until)} UTC. "
                "Check the server's audit log.",
            )
        if catchup:
            lines += (f"Found on catch-up; happened {_entry_time_utc(entry.created_at)} UTC.",)
        logger.info(
            "alert_enqueued kind=%s server=%s target=%s severity=%s",
            entry.action,
            server_id,
            entry.target_id,
            alert.severity.value,
        )
        self._enqueue_alert(replace(alert, lines=lines))
        self._access_bursts.note(key, entry.created_at, permissions)

    def _dangerous_roles_given(
        self, server_id: str, entry: AuditEntry
    ) -> list[tuple[AuditRoleChange, int | None]]:
        """The added roles that allow more than ordinary members have, or that aren't known."""

        def _allows(role_id: str | None) -> int:
            role = self._backend.role(server_id, role_id) if role_id else None
            return role.permissions if role is not None else 0

        dangerous: list[tuple[AuditRoleChange, int | None]] = []
        for given in entry.roles_added:
            role = self._backend.role(server_id, given.role_id)
            if role is not None and role.bot_id == entry.target_id:
                continue  # a bot gets its own role when it is added, which is reported already
            permissions = given.permissions
            if permissions is None and role is not None:
                permissions = role.permissions
            ordinary = _allows(server_id) | _allows(
                self._servers_by_id[server_id].channels.member_role
            )
            if permissions is None or gained_permissions(ordinary, permissions):
                dangerous.append((given, permissions))
        return dangerous

    async def _alert_role_given(self, server_id: str, entry: AuditEntry, *, catchup: bool) -> None:
        """Somebody who isn't a watched person got a role with dangerous permissions."""

        def _wanted() -> bool:
            return self._config.modules.access_watch and server_id in self._servers_by_id

        if (
            not catchup
            and self._settle_delay_seconds > 0
            and any(self._backend.role(server_id, r.role_id) is None for r in entry.roles_added)
        ):
            await asyncio.sleep(self._settle_delay_seconds)  # a new role can come a moment later
        if not _wanted() or not self._dangerous_roles_given(server_id, entry):
            return
        # One at a time: a bot can give a role to hundreds of people at once, and the ones past
        # the limit must not look up any names.
        async with self._role_given_lock:
            if not _wanted():
                return
            roles = self._dangerous_roles_given(server_id, entry)
            known = [permissions for _, permissions in roles if permissions is not None]
            all_known = len(known) == len(roles)
            permissions = gained_permissions(0, combine_role_permissions(known))
            grade = grade_bot_permissions(permissions)
            severity = Severity.MEDIUM if grade.severity is Severity.LOW else grade.severity
            key = (server_id, entry.actor_id, entry.action, all_known, severity)
            if not roles or self._is_burst(server_id, entry, key, permissions):
                return

            outcome = await self._safe_fetch_member(
                server_id, entry.target_id, timeout_seconds=MEMBER_LOOKUP_TIMEOUT_SECONDS
            )
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    self._resolve_actor_name(server_id, entry), MEMBER_LOOKUP_TIMEOUT_SECONDS
                )
            if not _wanted():
                return
            member = outcome.member
            name = member.display_name or member.username if member else entry.target_name
            given = ", ".join(
                f"{_quoted(role.role_name)} (ID: {role.role_id})" for role, _ in roles
            )
            lines = [
                f"Given to: {_quoted(name)} (ID: {entry.target_id})"
                + (" [bot]" if member is not None and member.is_bot else ""),
                f"Given by: {self._actor_display(entry.actor_id)}",
                f"Role: {given}",
            ]
            if grade.matched_permissions:
                lines.append(f"Permissions: {', '.join(grade.matched_permissions)}")
            if not all_known:
                lines.append(f"Role permissions: {'some of them ' if known else ''}unknown")
            lines.append(ROLE_GIVEN_NOTE)
            alert = Alert(
                severity=severity,
                title=(
                    f"Role with {'dangerous' if known else 'unknown'} permissions given "
                    f"in {self._server_label(server_id)}"
                ),
                lines=tuple(lines),
                mention=severity is Severity.HIGH,
            )
            self._enqueue_access_alert(server_id, entry, alert, key, permissions, catchup=catchup)

    async def _came_with_a_new_bot(
        self, server_id: str, entry: AuditEntry, *, settle: bool
    ) -> bool:
        """Whether Discord made this role for a bot that just joined, which bot_added grades.

        A bot that was here before can also get such a role, when somebody opens its invite link
        again and allows it more. That is reported, and so is any case that can't be told.
        """

        def _bot_id() -> str | None:
            guild = self._backend.get_guild(server_id)
            if guild is None:
                return None
            # bot_added grades what the bot can do now. If that is less by then, it isn't enough.
            if entry.permissions_after & ~guild.role_permissions.get(entry.target_id, 0):
                return None
            return guild.bot_by_role.get(entry.target_id)

        guild = self._backend.get_guild(server_id)
        known = guild is not None and entry.target_id in guild.role_permissions
        if settle and self._settle_delay_seconds > 0 and (not known or _bot_id()):
            await asyncio.sleep(self._settle_delay_seconds)  # the role and the bot come separately
        bot_id = _bot_id()
        srv = self._servers_by_id.get(server_id)
        if (
            bot_id is None
            or srv is None
            or not self._config.modules.bot_added
            # bot_added skips the watcher itself and watched bots
            or bot_id == self._backend.watcher_user_id
            or any(bot.user_id == bot_id for bot in srv.bots)
        ):
            return False
        outcome = await self._safe_fetch_member(
            server_id, bot_id, timeout_seconds=MEMBER_LOOKUP_TIMEOUT_SECONDS
        )
        joined = outcome.member.joined_at if outcome.member is not None else None
        return joined is not None and abs(entry.created_at - joined) < BOT_JOIN_WINDOW

    async def _actor_is_bot(self, server_id: str, actor_id: str | None) -> bool:
        if not actor_id:
            return False
        if actor_id not in self._bot_accounts:
            outcome = await self._safe_fetch_member(
                server_id, actor_id, timeout_seconds=MEMBER_LOOKUP_TIMEOUT_SECONDS
            )
            if outcome.member is None:
                return False
            if len(self._bot_accounts) >= 1_000:
                self._bot_accounts.clear()
            self._bot_accounts[actor_id] = outcome.member.is_bot
        return self._bot_accounts[actor_id]

    def _webhook_alert(self, server_id: str, entry: AuditEntry, *, by_bot: bool) -> Alert:
        created = entry.action == "webhook_create"
        lines = [f"Webhook: {_quoted(entry.target_name)} (ID: {entry.target_id})"]
        if entry.channel_id is None:
            lines.append("Channel: unknown")
        else:
            channel = self._channel_name(server_id, entry.channel_id)
            shown = _quoted(f"#{channel}") if channel else "deleted or hidden"
            lines.append(f"Channel: {shown} (ID: {entry.channel_id})")
        lines.append(
            f"{'Created' if created else 'Moved there'} by: {self._actor_display(entry.actor_id)}"
            + (" [bot]" if by_bot else "")
        )
        if entry.follows_channel:
            lines.append(
                "It follows an announcement channel, maybe another server's, and repeats its posts."
            )
        severity = Severity.LOW if by_bot else Severity.MEDIUM
        if entry.channel_id in self._watched_channel_ids(server_id):
            severity = Severity.HIGH
            lines.append(
                "This is a channel you chose to watch."
                if entry.channel_id in self._servers_by_id[server_id].channels.include
                else "This is an announcement or read-only channel, where members trust posts."
            )
        lines.append(WEBHOOK_NOTE)
        return Alert(
            severity=severity,
            title=(
                f"Webhook {'created' if created else 'moved to another channel'} "
                f"in {self._server_label(server_id)}"
            ),
            lines=tuple(lines),
            mention=severity is Severity.HIGH,
        )

    def _role_alert(self, server_id: str, entry: AuditEntry) -> Alert:
        created = entry.action == "role_create"
        # Graded like a bot or a person's role: by all it can do now, so permissions given one
        # at a time weigh as much as the same ones given at once.
        now = grade_bot_permissions(entry.permissions_after)
        gained = grade_bot_permissions(
            gained_permissions(entry.permissions_before, entry.permissions_after)
        )
        severity = now.severity
        if entry.target_id == server_id:
            severity = Severity.HIGH
            lines = ["Role: @everyone, which every member has"]
        else:
            lines = [f"Role: {_quoted(entry.target_name)} (ID: {entry.target_id})"]
            if entry.target_id == self._servers_by_id[server_id].channels.member_role:
                severity = Severity.HIGH
                lines.append("This is the member role, so ordinary members have it.")
        lines.append(
            f"{'Created' if created else 'Changed'} by: {self._actor_display(entry.actor_id)}"
        )
        lines.append(f"Permissions gained: {', '.join(gained.matched_permissions)}")
        if now.matched_permissions != gained.matched_permissions:
            lines.append(f"With those it had: {', '.join(now.matched_permissions)}")
        lines.append(ROLE_NOTE)
        return Alert(
            severity=severity,
            title=(
                f"{'New role with' if created else 'Role gained'} dangerous permissions "
                f"in {self._server_label(server_id)}"
            ),
            lines=tuple(lines),
            mention=severity is Severity.HIGH,
        )

    def _persist_audit_cursor_if_newer(
        self, server_id: str, entry_id: int, utc_now: dt.datetime
    ) -> None:
        current = self._store.get_audit_cursor(server_id)
        if current is None or entry_id > int(current):
            self._store.set_audit_cursor(server_id, str(entry_id), utc_now)
        if current is None:
            # A server removed and added again later starts a new first-start window.
            self._store.set_meta(_FIRST_START_META_PREFIX + server_id, "")

    def _min_unfinished_audit_id(self, server_id: str) -> int | None:
        """Lowest entry still being handled or failed and not yet retried by catch-up."""
        unfinished = self._inflight_audit_ids.get(server_id, set()) | self._failed_audit_ids.get(
            server_id, set()
        )
        return min(unfinished) if unfinished else None

    def _flush_deferred_audit_cursor(self, server_id: str) -> None:
        if server_id in self._catchup_active or server_id in self._catchup_pending:
            return
        deferred = self._deferred_audit_cursor.get(server_id)
        if deferred is None:
            return
        high_id, high_ts = deferred
        min_unfinished = self._min_unfinished_audit_id(server_id)
        if min_unfinished is not None and high_id >= min_unfinished:
            return
        self._persist_audit_cursor_if_newer(server_id, high_id, high_ts)
        del self._deferred_audit_cursor[server_id]

    def _advance_audit_cursor(
        self,
        server_id: str,
        entry_id: str,
        utc_now: dt.datetime,
        *,
        from_catchup: bool = False,
    ) -> None:
        eid = int(entry_id)
        min_inflight = self._min_unfinished_audit_id(server_id)

        prev = self._deferred_audit_cursor.get(server_id)
        if from_catchup:
            if min_inflight is None or eid < min_inflight:
                self._persist_audit_cursor_if_newer(server_id, eid, utc_now)
            elif prev is None or eid > prev[0]:
                # Saved once the older in-flight entry finishes.
                self._deferred_audit_cursor[server_id] = (eid, utc_now)
            return

        if prev is None or eid > prev[0]:
            self._deferred_audit_cursor[server_id] = (eid, utc_now)

        if server_id in self._catchup_active or server_id in self._catchup_pending:
            return
        if min_inflight is not None and eid < min_inflight:
            self._persist_audit_cursor_if_newer(server_id, eid, utc_now)
        self._flush_deferred_audit_cursor(server_id)

    def _may_hide_an_alert(self, srv: ServerConfig, entry: AuditEntry) -> bool:
        """Whether `entry` is unreadable and of a kind this server is alerted about."""
        if not entry.unreadable:
            return False
        modules = self._config.modules
        if entry.action == "bot_add":
            return modules.bot_added
        if entry.action in _ACCESS_ACTIONS:
            return modules.access_watch
        if entry.action == "member_role_update" and modules.access_watch:
            return True
        if entry.action in _REMOVAL_ACTIONS and modules.bot_watch.enabled and srv.bots:
            return True
        return entry.action != "integration_delete" and modules.people_watch and bool(srv.people)

    def _is_routine_audit_entry(self, srv: ServerConfig, entry: AuditEntry) -> bool:
        """Whether handling `entry` could only move the cursor: it can neither alert nor wait."""
        if self._may_hide_an_alert(srv, entry):
            return False
        modules = self._config.modules
        if entry.action in _ACCESS_ACTIONS:
            return not (modules.access_watch and _changes_access(entry))
        if (
            entry.action in _REMOVAL_ACTIONS
            and modules.bot_watch.enabled
            and _match_watched_bot_for_audit(entry, srv.bots) is not None
        ):
            return False
        if (
            entry.action in {"kick", "ban", "member_role_update"}
            and modules.people_watch
            and entry.target_id in srv.people
        ):
            return False
        if entry.action == "member_role_update" and modules.access_watch:
            return not self._dangerous_roles_given(srv.id, entry)
        return entry.action != "bot_add" or not modules.bot_added

    def _pass_routine_audit_entries(self, server_id: str, entries: Sequence[AuditEntry]) -> None:
        """Handle consecutive routine catch-up entries (oldest first) with one cursor save."""
        passed: list[int] = []
        for entry in entries:
            if self._mark_audit_seen(entry.entry_id):
                passed.append(int(entry.entry_id))
                self._forget_failed_audit_id(server_id, passed[-1])
        if not passed:
            return
        utc_now = self._utc_clock()
        unfinished = self._min_unfinished_audit_id(server_id)
        try:
            if unfinished is not None and passed[0] < unfinished < passed[-1]:
                # The cursor may go no further than the last entry before the unfinished one.
                before = max(eid for eid in passed if eid < unfinished)
                self._advance_audit_cursor(server_id, str(before), utc_now, from_catchup=True)
            self._advance_audit_cursor(server_id, str(passed[-1]), utc_now, from_catchup=True)
        except Exception:
            # Not saved: the retry must not take them for handled and leave the cursor behind.
            for eid in passed:
                self._seen_audit_ids.pop(str(eid), None)
            raise

    async def handle_audit_log_entry(
        self,
        server_id: str,
        entry: AuditEntry,
        *,
        catchup: bool = False,
        enrich: Callable[[AuditEntry], Awaitable[AuditEntry]] | None = None,
    ) -> None:
        """Process a live or catch-up audit-log entry for a watched server.

        `enrich` completes a live entry over REST. It runs here, with the entry already in
        flight, so a newer entry handled meanwhile cannot save the cursor past this one.
        """
        srv = self._servers_by_id.get(server_id)
        if srv is None:
            return
        if not self._mark_audit_seen(entry.entry_id):
            return

        eid = int(entry.entry_id)
        inflight = self._inflight_audit_ids.setdefault(server_id, set())
        inflight.add(eid)
        completed = False
        if (
            not catchup
            and entry.action in _REMOVAL_ACTIONS
            and self._config.modules.bot_watch.enabled
            and (
                entry.action == "integration_delete"
                or _match_watched_bot_for_audit(entry, srv.bots) is not None
            )
        ):
            self._live_removal_intents[server_id] = self._live_removal_intents.get(server_id, 0) + 1
        if (
            not catchup
            and entry.action in {"kick", "ban"}
            and self._config.modules.people_watch
            and entry.target_id in srv.people
        ):
            self._live_person_removal_intents[server_id] = (
                self._live_person_removal_intents.get(server_id, 0) + 1
            )
        try:
            if enrich is not None:
                entry = await enrich(entry)
            if server_id not in self._servers_by_id:
                self._seen_audit_ids.pop(entry.entry_id, None)
                return
            srv = self._servers_by_id[server_id]
            if self._may_hide_an_alert(srv, entry):
                # Fail it like any other: catch-up reads it again, then alerts and moves on.
                raise LookupError("audit-log entry details not readable")
            now = self._mono_clock()
            utc_now = self._utc_clock()

            if entry.action in _REMOVAL_ACTIONS and self._config.modules.bot_watch.enabled:
                matched_bot = _match_watched_bot_for_audit(entry, srv.bots)
                if matched_bot is not None:
                    resolved_entry = await self._resolve_actor_name(server_id, entry)
                    srv_after = self._servers_by_id.get(server_id)
                    if srv_after is None:
                        self._seen_audit_ids.pop(entry.entry_id, None)
                        return
                    if not self._config.modules.bot_watch.enabled or (
                        _match_watched_bot_for_audit(entry, srv_after.bots) is None
                    ):
                        completed = True
                        return
                    detail = _format_removal_detail(resolved_entry, catchup=catchup)
                    key = (server_id, matched_bot.user_id)
                    self._live_bot_removed_gen[key] = self._live_bot_removed_gen.get(key, 0) + 1
                    self._tracker.record_live_bot_removed(
                        server_id=server_id,
                        bot_id=matched_bot.user_id,
                        detail=detail,
                        now=now,
                        utc_now=utc_now,
                        on_posts=self._emit_sync_incident_posts,
                    )
                if not (
                    entry.action in {"kick", "ban"}
                    and self._config.modules.people_watch
                    and entry.target_id in srv.people
                ):
                    completed = True
                    return

            if (
                entry.action in {"kick", "ban"}
                and self._config.modules.people_watch
                and entry.target_id in srv.people
            ):
                resolved_person_entry = await self._resolve_actor_name(server_id, entry)
                srv_after = self._servers_by_id.get(server_id)
                if srv_after is None:
                    self._seen_audit_ids.pop(entry.entry_id, None)
                    return
                if not self._config.modules.people_watch or entry.target_id not in srv_after.people:
                    completed = True
                    return
                await self._resolve_person_name(
                    server_id,
                    entry.target_id,
                    known_name=entry.target_name,
                )
                srv_after_name = self._servers_by_id.get(server_id)
                if srv_after_name is None:
                    self._seen_audit_ids.pop(entry.entry_id, None)
                    return
                if (
                    not self._config.modules.people_watch
                    or entry.target_id not in srv_after_name.people
                ):
                    completed = True
                    return
                key = (server_id, entry.target_id)
                self._live_person_removed_gen[key] = self._live_person_removed_gen.get(key, 0) + 1
                self._tracker.record_live_person_removed(
                    server_id=server_id,
                    person_id=entry.target_id,
                    detail=self._person_removal_detail_code(resolved_person_entry, catchup=catchup),
                    now=now,
                    utc_now=utc_now,
                    on_posts=self._emit_sync_incident_posts,
                )
                completed = True
                return

            if (
                entry.action == "member_role_update"
                and self._config.modules.people_watch
                and entry.target_id in srv.people
            ):
                await self._alert_person_roles_changed(server_id, entry, catchup=catchup)
                srv_after = self._servers_by_id.get(server_id)
                if srv_after is None:
                    self._seen_audit_ids.pop(entry.entry_id, None)
                    return
                if self._config.modules.people_watch and entry.target_id in srv_after.people:
                    completed = True
                    return
                # Not watched any more, so nothing was sent: access_watch handles it like others.

            if entry.action == "member_role_update" and self._config.modules.access_watch:
                await self._alert_role_given(server_id, entry, catchup=catchup)
                if server_id not in self._servers_by_id:
                    self._seen_audit_ids.pop(entry.entry_id, None)
                    return
                completed = True
                return

            if entry.action == "bot_add" and self._config.modules.bot_added:
                watched_ids = {b.user_id for b in srv.bots}
                if (
                    entry.target_id == self._backend.watcher_user_id
                    or entry.target_id in watched_ids
                ):
                    completed = True
                    return
                age = (self._utc_clock() - entry.created_at).total_seconds()
                await self._grade_and_alert_bot_added(
                    server_id,
                    entry,
                    settle=not catchup or age < self._settle_delay_seconds,
                    catchup=catchup,
                )
                if server_id not in self._servers_by_id:
                    self._seen_audit_ids.pop(entry.entry_id, None)
                    return
                completed = True
                return

            if entry.action in _ACCESS_ACTIONS and _changes_access(entry):
                await self._alert_access_changed(server_id, entry, catchup=catchup)
                if server_id not in self._servers_by_id:
                    self._seen_audit_ids.pop(entry.entry_id, None)
                    return
                completed = True
                return

            # Non-target audit entries still advance the cursor once lower in-flight entries finish.
            completed = True
        finally:
            inflight.discard(eid)
            if not inflight:
                self._inflight_audit_ids.pop(server_id, None)
            if server_id not in self._servers_by_id:
                self._seen_audit_ids.pop(entry.entry_id, None)
                self._forget_failed_audit_id(server_id, eid)
            elif completed:
                self._forget_failed_audit_id(server_id, eid)
                self._advance_audit_cursor(
                    server_id,
                    entry.entry_id,
                    self._utc_clock(),
                    from_catchup=catchup,
                )
            else:
                # Hold the cursor before a cancelled/failed entry, even against a catch-up
                # already running, until the next poll's catch-up retries it.
                self._seen_audit_ids.pop(entry.entry_id, None)
                saved = self._store.get_audit_cursor(server_id)
                if saved is None or eid > int(saved):
                    # At or before the cursor it is a late copy of an entry already dealt
                    # with: catch-up never reads it again, so it would hold the cursor
                    # for good if the run cannot reach the end of the log.
                    self._failed_audit_ids.setdefault(server_id, set()).add(eid)
                    self.mark_catchup_pending((server_id,))

    def _forget_failed_audit_id(self, server_id: str, entry_id: int) -> None:
        failed = self._failed_audit_ids.get(server_id)
        if failed is not None:
            failed.discard(entry_id)
            if not failed:
                del self._failed_audit_ids[server_id]

    def _give_up_on_audit_entry(self, server_id: str, entry: AuditEntry) -> bool:
        """Count a catch-up failure of `entry`; on the last attempt alert and move past it."""
        last_id, attempts = self._catchup_entry_failures.get(server_id, ("", 0))
        attempts = attempts + 1 if last_id == entry.entry_id else 1
        if attempts < AUDIT_ENTRY_MAX_ATTEMPTS:
            self._catchup_entry_failures[server_id] = (entry.entry_id, attempts)
            return False
        # One bad entry must not hold back every newer one. If the alert can't be queued
        # this raises and the entry is tried again at the next poll.
        self._enqueue_alert(
            Alert(
                severity=Severity.HIGH,
                title=f"Audit-log entry could not be processed in {self._server_label(server_id)}",
                lines=(
                    f"Entry ID: {entry.entry_id}",
                    f"Action: {entry.action}",
                    f"Skipped after {attempts} failed attempts. Check the server's audit log.",
                ),
                bypass_min_severity=True,
            )
        )
        logger.error(
            "audit_entry_skipped server=%s entry=%s action=%s attempts=%d",
            server_id,
            entry.entry_id,
            entry.action,
            attempts,
        )
        self._catchup_entry_failures.pop(server_id, None)
        self._forget_failed_audit_id(server_id, int(entry.entry_id))
        self._advance_audit_cursor(server_id, entry.entry_id, self._utc_clock(), from_catchup=True)
        return True

    async def run_audit_catchup(self, server_id: str) -> None:
        """Catch up all audit-log entries after cursor (or 10m back on first run), 500 a read."""
        if server_id not in self._servers_by_id:
            return
        if not self._config.modules.needs_audit_log:
            return

        async with self._audit_lock_for(server_id):
            generation = self._config_generation
            # The server may have left the config while this run waited for the lock.
            if server_id not in self._servers_by_id or not self._config.modules.needs_audit_log:
                return
            self._catchup_active.add(server_id)
            catchup_ok = False
            try:
                utc_now = self._utc_clock()
                marks = self._catchup_marks.get(server_id, 0)
                cursor = self._store.get_audit_cursor(server_id)
                retrying = set(self._failed_audit_ids.get(server_id, ()))
                lookback_from = self._first_start_lookback(server_id) if cursor is None else None
                seed: int | None = None
                if cursor is None:
                    # The first cursor when the lookback saves none. From Discord's own IDs,
                    # never the local clock: a clock running ahead would put the cursor past
                    # entries not yet written, and catch-up would skip them. Read before
                    # the lookback, which then reads every later entry: read after it, the
                    # cursor would sit past an entry written between the two reads.
                    newest = await self._backend.fetch_audit_logs(
                        server_id, limit=AUDIT_FIRST_CURSOR_READ_LIMIT
                    )
                    if not self._config_is_current(generation):
                        if server_id in self._servers_by_id:
                            self._catchup_pending.add(server_id)
                        return
                    # An empty log: the server's ID is older than any entry it will ever have.
                    seed = max((int(e.entry_id) for e in newest), default=int(server_id))
                # Read page after page (oldest first) until a short page: a live entry
                # handled after catch-up would save its cursor past any unread rest.
                # At most AUDIT_CATCHUP_MAX_PAGES a run; the rest waits for the next poll.
                for _page in range(AUDIT_CATCHUP_MAX_PAGES):
                    if cursor is not None:
                        entries = await self._backend.fetch_audit_logs(
                            server_id, after_id=cursor, limit=AUDIT_CATCHUP_LIMIT
                        )
                    else:
                        entries = await self._backend.fetch_audit_logs(
                            server_id,
                            after_time=lookback_from,
                            limit=AUDIT_CATCHUP_LIMIT,
                        )
                    if not self._config_is_current(generation):
                        if server_id in self._servers_by_id:
                            self._catchup_pending.add(server_id)
                        return

                    ordered = _with_permissions_when_given(
                        sorted(entries, key=lambda e: int(e.entry_id))
                    )
                    cursor_int = int(cursor) if cursor is not None else -1
                    routine: list[AuditEntry] = []
                    for entry in ordered:
                        if int(entry.entry_id) <= cursor_int:
                            continue
                        if not self._config_is_current(generation):
                            if server_id in self._servers_by_id:
                                self._catchup_pending.add(server_id)
                            return
                        retrying.discard(int(entry.entry_id))
                        if self._is_routine_audit_entry(self._servers_by_id[server_id], entry):
                            routine.append(entry)
                            continue
                        # Saved before anything below can wait, so nothing sees a stale cursor.
                        self._pass_routine_audit_entries(server_id, routine)
                        routine.clear()
                        try:
                            await self.handle_audit_log_entry(server_id, entry, catchup=True)
                        except Exception:
                            if not self._give_up_on_audit_entry(server_id, entry):
                                raise
                        if not self._config_is_current(generation):
                            if server_id in self._servers_by_id:
                                self._catchup_pending.add(server_id)
                            return
                    self._pass_routine_audit_entries(server_id, routine)
                    if (
                        len(entries) < AUDIT_CATCHUP_LIMIT
                        or int(ordered[-1].entry_id) <= cursor_int
                    ):
                        break
                    cursor = ordered[-1].entry_id
                else:
                    # Unread entries remain: stay pending so the next poll carries on.
                    self._catchup_pending.add(server_id)
                    return

                # Read to the end: a failed entry not read again is gone from Discord's log.
                # One that was read stays failed until its handling succeeds: this run may
                # have passed it as in flight just before its live handling failed again.
                for eid in retrying:
                    self._forget_failed_audit_id(server_id, eid)

                # Seed cursor on first start even if no entries were present in the 10-min lookback.
                if seed is not None and self._store.get_audit_cursor(server_id) is None:
                    self._advance_audit_cursor(server_id, str(seed), utc_now, from_catchup=True)
                # Checked last, with no await before the run ends: finishing as healthy would
                # clear the pending flag a failure during a read above has just set.
                if (
                    server_id in self._failed_audit_ids
                    or self._catchup_marks.get(server_id, 0) != marks
                ):
                    # A live entry failed during this run, maybe behind it, or a catch-up
                    # was asked for after its reads began (a reconnect): entries it has not
                    # read may have had no live event. Stay pending and read again.
                    self._catchup_pending.add(server_id)
                    return
                if not self._config_is_current(generation):
                    if server_id in self._servers_by_id:
                        self._catchup_pending.add(server_id)
                    return
                catchup_ok = True
            except Exception as exc:
                if not self._config_is_current(generation):
                    if server_id in self._servers_by_id:
                        self._catchup_pending.add(server_id)
                    return
                # Keep the cursor before the failed entry and retry next poll; other servers
                # and the heartbeat go on. Warn once per outage, retries at debug.
                failures = self._catchup_failures.get(server_id, 0) + 1
                self._catchup_failures[server_id] = failures
                log = logger.warning if failures == 1 else logger.debug
                log(
                    "audit_catchup_failed server=%s error=%s attempt=%d",
                    server_id,
                    type(exc).__name__,
                    failures,
                )
                self._catchup_pending.add(server_id)
                self._note_catchup_result(server_id, ok=False)
            finally:
                self._catchup_active.discard(server_id)
                if server_id not in self._servers_by_id:
                    self._catchup_pending.discard(server_id)
                elif catchup_ok:
                    self._catchup_pending.discard(server_id)
                    self._flush_deferred_audit_cursor(server_id)
                    failures = self._catchup_failures.pop(server_id, 0)
                    if failures:
                        logger.info(
                            "audit_catchup_recovered server=%s failures=%d", server_id, failures
                        )
                    self._note_catchup_result(server_id, ok=True)

    async def handle_guild_remove(self, server_id: str, *, server_name: str | None = None) -> None:
        """Handle live removal of the watcher from a configured server."""
        if server_id not in self._servers_by_id:
            return
        if server_name:
            self._guild_names[server_id] = server_name
        self._readable_channel_ids.pop(server_id, None)
        # Hold audit cursor if the watcher is later re-added so entries written during
        # removal are caught up before any live rejoin event can advance the cursor.
        self.mark_catchup_pending((server_id,))
        self._live_watcher_removed_gen[server_id] = (
            self._live_watcher_removed_gen.get(server_id, 0) + 1
        )
        self._tracker.record_live_watcher_removed(
            server_id=server_id,
            now=self._mono_clock(),
            utc_now=self._utc_clock(),
            on_posts=self._emit_sync_incident_posts,
        )

    async def handle_guild_available(self, server_id: str) -> None:
        """Run audit catch-up when a previously unavailable watched server returns."""
        await self.run_audit_catchup(server_id)

    async def handle_live_message(self, msg: ChannelMessage) -> None:
        """Check a live guild message, or leave it to the next sweep if its channel isn't ready."""
        if not self._config.modules.channel_watch:
            return
        try:
            await self._channel_watcher.handle_live_message(
                msg,
                now=self._utc_clock(),
                readable=msg.channel_id in self._readable_channel_ids.get(msg.server_id, ()),
                prepare_alerts=self._prepare_unusual_sender_alerts,
            )
        except BaseException:
            self.trigger_poll()
            raise

    async def _poll_server(
        self,
        srv: ServerConfig,
        *,
        utc_now: dt.datetime,
        generation: int,
        gateway_epoch: int,
    ) -> ServerPollObservation | None:
        if not self._config_is_current(generation):
            return None
        self._cleared_since_poll[srv.id] = set()
        wr_gen_start = self._live_watcher_removed_gen.get(srv.id, 0)
        removal_intent_start = self._live_removal_intents.get(srv.id, 0)
        person_intent_start = self._live_person_removal_intents.get(srv.id, 0)
        bot_gen_start = {
            bot.user_id: self._live_bot_removed_gen.get((srv.id, bot.user_id), 0)
            for bot in srv.bots
        }
        person_gen_start = {
            person_id: self._live_person_removed_gen.get((srv.id, person_id), 0)
            for person_id in srv.people
        }

        if not self._backend.is_connected():
            self._readable_channel_ids.pop(srv.id, None)
            return ServerPollObservation(
                server_id=srv.id,
                cant_check_reason="Not connected to Discord",
            )

        guild = self._backend.get_guild(srv.id)
        if guild is None:
            self._readable_channel_ids.pop(srv.id, None)
            self.mark_catchup_pending((srv.id,))
            return ServerPollObservation(server_id=srv.id, watcher_removed=True)
        if guild.name:
            self._guild_names[srv.id] = guild.name
        if not guild.available:
            self._readable_channel_ids.pop(srv.id, None)
            return ServerPollObservation(server_id=srv.id, cant_check_reason="Server unavailable")

        try:
            self_member = await self._backend.fetch_self_member(srv.id)
        except Exception as exc:
            if not self._config_is_current(generation):
                return None
            self._readable_channel_ids.pop(srv.id, None)
            logger.warning("self_member_fetch server=%s error=%s", srv.id, type(exc).__name__)
            return ServerPollObservation(
                server_id=srv.id,
                cant_check_reason="Failed to fetch watcher member over REST",
            )
        if not self._config_is_current(generation):
            return None

        need_audit = self._config.modules.needs_audit_log
        has_audit = watcher_has_audit_log(
            watcher_role_ids=self_member.role_ids,
            everyone_role_id=guild.everyone_role_id,
            role_permissions=guild.role_permissions,
            is_owner=self_member.is_owner,
        )
        lost_audit_log = need_audit and not has_audit
        self._servers_without_audit_log.discard(srv.id)
        if lost_audit_log:
            self._servers_without_audit_log.add(srv.id)
            # Discord sends no live audit events without the permission, and the next one
            # after it returns would save the cursor past everything written meanwhile.
            self.mark_catchup_pending((srv.id,))
        if need_audit and has_audit and srv.id in self._catchup_pending:
            await self.run_audit_catchup(srv.id)
            if not self._config_is_current(generation):
                return None

        bots_online: list[str] = []
        bots_offline: list[str] = []
        bots_removed: list[str] = []
        removal_details: list[tuple[str, str]] = []

        if self._config.modules.bot_watch.enabled and srv.bots:
            bot_ids = [b.user_id for b in srv.bots]
            presences: dict[str, PresenceState] | None = None
            if self._config.modules.bot_watch.offline_enabled:
                try:
                    presences = await self._backend.query_members_with_presences(srv.id, bot_ids)
                except Exception as exc:
                    if not self._config_is_current(generation):
                        return None
                    self._readable_channel_ids.pop(srv.id, None)
                    logger.warning("gateway_query server=%s error=%s", srv.id, type(exc).__name__)
                    return ServerPollObservation(
                        server_id=srv.id,
                        cant_check_reason="Gateway member lookup failed",
                    )
                if not self._config_is_current(generation):
                    return None

            for bot in srv.bots:
                if presences is not None and bot.user_id in presences:
                    if presences[bot.user_id] is PresenceState.OFFLINE:
                        bots_offline.append(bot.user_id)
                    else:
                        bots_online.append(bot.user_id)
                    continue

                outcome = await self._safe_fetch_member(srv.id, bot.user_id)
                if not self._config_is_current(generation):
                    return None
                if outcome.status is MemberLookupStatus.FOUND:
                    if presences is None:
                        bots_online.append(bot.user_id)
                elif outcome.status is MemberLookupStatus.NOT_FOUND:
                    bots_removed.append(bot.user_id)
                    inc_key = IncidentKey(IncidentKind.BOT_REMOVED, srv.id, bot.user_id)
                    if not self._tracker.is_incident_posted(inc_key):
                        detail = (
                            await self._search_removal_audit_log(srv.id, bot)
                            if has_audit
                            else "View Audit Log permission missing"
                        )
                        if not self._config_is_current(generation):
                            return None
                        removal_details.append((bot.user_id, detail))
                else:
                    self._readable_channel_ids.pop(srv.id, None)
                    return ServerPollObservation(
                        server_id=srv.id,
                        cant_check_reason=f"REST member lookup failed ({outcome.error or 'error'})",
                    )

        people_online: list[str] = []
        people_removed: list[tuple[str, str | None]] = []
        people_left: list[tuple[str, str | None]] = []

        if self._config.modules.people_watch and srv.people:
            for person_id in srv.people:
                outcome = await self._safe_fetch_member(srv.id, person_id)
                if not self._config_is_current(generation):
                    return None
                if outcome.status is MemberLookupStatus.FOUND:
                    people_online.append(person_id)
                    self._person_last_seen_utc[(srv.id, person_id)] = utc_now
                    if outcome.member is not None:
                        name = outcome.member.display_name or outcome.member.username
                        safe = _sanitize_gateway_label(name)
                        if safe:
                            self._person_names[(srv.id, person_id)] = safe
                            self._remember_user_name(person_id, safe)
                elif outcome.status is MemberLookupStatus.NOT_FOUND:
                    active_kind = self._active_person_kind(srv.id, person_id)
                    removal_entry: AuditEntry | None = None
                    search_failed = not has_audit
                    if has_audit:
                        last_seen = self._person_last_seen_utc.get((srv.id, person_id), utc_now)
                        removal_entry, search_failed = await self._find_recent_person_removal(
                            srv.id, person_id, since_utc=last_seen
                        )
                        if search_failed:
                            self.mark_catchup_pending((srv.id,))
                        if not self._config_is_current(generation):
                            return None
                    if removal_entry is not None:
                        resolved_entry = await self._resolve_actor_name(srv.id, removal_entry)
                        if not self._config_is_current(generation):
                            return None
                        await self._resolve_person_name(
                            srv.id,
                            person_id,
                            known_name=removal_entry.target_name,
                            try_member=False,
                        )
                        if not self._config_is_current(generation):
                            return None
                        people_removed.append(
                            (
                                person_id,
                                self._person_removal_detail_code(resolved_entry, catchup=False),
                            )
                        )
                    elif active_kind is IncidentKind.PERSON_REMOVED:
                        people_removed.append((person_id, None))
                    else:
                        await self._resolve_person_name(srv.id, person_id, try_member=False)
                        if not self._config_is_current(generation):
                            return None
                        left_detail = (
                            PERSON_LEFT_UNAVAILABLE_DETAIL if search_failed else PERSON_LEFT_DETAIL
                        )
                        people_left.append((person_id, left_detail))
                else:
                    self._readable_channel_ids.pop(srv.id, None)
                    return ServerPollObservation(
                        server_id=srv.id,
                        cant_check_reason=f"REST member lookup failed ({outcome.error or 'error'})",
                    )

        channels_ok: list[str] = []
        readable_now: set[str] = set()
        channels_unwatchable: list[str] = []
        channel_errors: list[tuple[str, str]] = []

        if self._config.modules.channel_watch:
            everyone_perms = guild.role_permissions.get(guild.everyone_role_id, 0)
            mr_perms = (
                guild.role_permissions.get(srv.channels.member_role)
                if srv.channels.member_role is not None
                else None
            )
            watched_before = self._channels_watched_before(srv.id)
            # A role change can take the view away before Discord sends the stand-in.
            unviewable = frozenset(
                ch.channel_id
                for ch in guild.channels
                if ch.channel_id in watched_before
                and not watcher_can_read_channel(
                    ch,
                    watcher_user_id=self._backend.watcher_user_id,
                    watcher_role_ids=self_member.role_ids,
                    everyone_role_id=guild.everyone_role_id,
                    role_permissions=guild.role_permissions,
                    is_owner=self_member.is_owner,
                    needed=VIEW_CHANNEL_BIT,
                )
            )
            self._unviewable_channel_ids[srv.id] = unviewable
            watched_res = compute_watched_channels(
                _hide_channels(guild.channels, unviewable),
                everyone_role_id=guild.everyone_role_id,
                everyone_permissions=everyone_perms,
                member_role_permissions=mr_perms,
                config=srv.channels,
                watched_before=watched_before,
            )
            active_ch_ids = {c.channel_id for c in watched_res.watched}
            self._channel_watcher.reconcile_watched_channels(srv.id, active_ch_ids, now=utc_now)

            async def _fetch_first(cid: str) -> Sequence[ChannelMessage]:
                messages = await self._backend.fetch_channel_history_first_read(
                    srv.id, cid, now=utc_now
                )
                if not self._config_is_current(generation):
                    raise _PollConfigChanged
                return messages

            async def _fetch_sweep(cid: str, wm: str) -> Sequence[ChannelMessage]:
                messages = await self._backend.fetch_channel_messages_after(
                    srv.id, cid, after_id=wm
                )
                if not self._config_is_current(generation):
                    raise _PollConfigChanged
                return messages

            async def _prepare_channel_alerts(
                findings: tuple[UnusualSenderFinding, ...],
            ) -> FindingsCommit:
                return await self._prepare_unusual_sender_alerts(
                    findings,
                    generation=generation,
                    wrap_enqueue_errors=True,
                )

            for bad_id in watched_res.invalid_included:
                channels_unwatchable.append(bad_id)
                channel_errors.append(
                    (bad_id, "Channel missing or not a text/announcement channel")
                )

            for ch in watched_res.watched:
                if ch.hidden:
                    channels_unwatchable.append(ch.channel_id)
                    channel_errors.append((ch.channel_id, CHANNEL_HIDDEN_REASON))
                    continue
                self._channel_names[ch.channel_id] = ch.name
                if not watcher_can_read_channel(
                    ch,
                    watcher_user_id=self._backend.watcher_user_id,
                    watcher_role_ids=self_member.role_ids,
                    everyone_role_id=guild.everyone_role_id,
                    role_permissions=guild.role_permissions,
                    is_owner=self_member.is_owner,
                ):
                    channels_unwatchable.append(ch.channel_id)
                    channel_errors.append(
                        (ch.channel_id, "Missing View Channel or Read Message History")
                    )
                    continue

                try:
                    if self._store.get_channel(ch.channel_id) is None:
                        outcome_fr = await self._channel_watcher.handle_first_read(
                            ch,
                            lambda cid=ch.channel_id: _fetch_first(cid),
                            now=utc_now,
                            prepare_alerts=_prepare_channel_alerts,
                        )
                        if not self._config_is_current(generation):
                            return None
                        if outcome_fr.failed_empty_read:
                            channels_unwatchable.append(ch.channel_id)
                            channel_errors.append(
                                (
                                    ch.channel_id,
                                    "First read returned empty while channel has messages",
                                )
                            )
                            continue
                    else:
                        await self._channel_watcher.handle_sweep(
                            ch,
                            lambda wm, cid=ch.channel_id: _fetch_sweep(cid, wm),
                            now=utc_now,
                            prepare_alerts=_prepare_channel_alerts,
                        )
                        if not self._config_is_current(generation):
                            return None
                except _AlertEnqueueError as exc:
                    if not self._config_is_current(generation):
                        return None
                    logger.error(
                        "channel_alert_enqueue server=%s channel=%s error=%s",
                        srv.id,
                        ch.channel_id,
                        type(exc.__cause__).__name__ if exc.__cause__ is not None else "error",
                    )
                except _PollConfigChanged:
                    return None
                except Exception as exc:
                    if not self._config_is_current(generation):
                        return None
                    logger.warning(
                        "channel_read server=%s channel=%s error=%s",
                        srv.id,
                        ch.channel_id,
                        type(exc).__name__,
                    )
                    channels_unwatchable.append(ch.channel_id)
                    channel_errors.append(
                        (ch.channel_id, f"Channel read error ({type(exc).__name__})")
                    )
                    continue
                if not self._config_is_current(generation):
                    return None
                readable_now.add(ch.channel_id)
                channels_ok.append(ch.channel_id)

            cleared = self._cleared_since_poll[srv.id]
            if self._gateway_epoch == gateway_epoch and None not in cleared:
                self._readable_channel_ids[srv.id] = readable_now.difference(cleared)
            else:
                self._readable_channel_ids.pop(srv.id, None)

            self._unwatchable_channel_ids[srv.id] = frozenset(channels_unwatchable)
            still_tracked_ids = active_ch_ids | set(watched_res.invalid_included)
            for rec in self._tracker.active_records():
                if (
                    rec.key.kind is IncidentKind.CHANNEL_UNWATCHABLE
                    and rec.key.server_id == srv.id
                    and rec.key.target_id not in still_tracked_ids
                ):
                    channels_ok.append(rec.key.target_id)

        if not self._config_is_current(generation):
            return None

        # Guard against a live removal firing while this poll was mid-flight (stale snapshot).
        if self._live_watcher_removed_gen.get(srv.id, 0) != wr_gen_start:
            self._readable_channel_ids.pop(srv.id, None)
            return ServerPollObservation(server_id=srv.id, watcher_removed=True)

        if self._live_removal_intents.get(srv.id, 0) != removal_intent_start:
            # A live removal started mid-poll; leave all watched bot states untouched this poll.
            bots_online = []
            bots_offline = []
            bots_removed = []
            removal_details = []
        stale_removed_bots = {
            uid
            for uid, start_gen in bot_gen_start.items()
            if self._live_bot_removed_gen.get((srv.id, uid), 0) != start_gen
        }
        if stale_removed_bots:
            bots_online = [b for b in bots_online if b not in stale_removed_bots]
            bots_offline = [b for b in bots_offline if b not in stale_removed_bots]
        if self._live_person_removal_intents.get(srv.id, 0) != person_intent_start:
            # A live person kick/ban started mid-poll; leave watched people untouched this poll.
            people_online = []
            people_removed = []
            people_left = []
        stale_removed_people = {
            pid
            for pid, start_gen in person_gen_start.items()
            if self._live_person_removed_gen.get((srv.id, pid), 0) != start_gen
        }
        if stale_removed_people:
            people_online = [p for p in people_online if p not in stale_removed_people]
            people_removed = [
                item for item in people_removed if item[0] not in stale_removed_people
            ]
            people_left = [item for item in people_left if item[0] not in stale_removed_people]

        return ServerPollObservation(
            server_id=srv.id,
            lost_audit_log=lost_audit_log,
            bots_online=tuple(bots_online),
            bots_offline=tuple(bots_offline),
            bots_removed=tuple(bots_removed),
            bot_removal_details=tuple(removal_details),
            people_online=tuple(people_online),
            people_removed=tuple(people_removed),
            people_left=tuple(people_left),
            channels_ok=tuple(channels_ok),
            channels_unwatchable=tuple(channels_unwatchable),
            channel_errors=tuple(channel_errors),
        )

    async def run_poll(self) -> list[IncidentPost]:
        """Run one full poll across configured servers, emit alerts, and purge expired rows."""
        generation = self._config_generation
        gateway_epoch = self._gateway_epoch
        utc_now = self._utc_clock()
        servers = self._config.servers
        server_obs: list[ServerPollObservation] = []
        observed_gens: list[tuple[str, int, int, int, dict[str, int], dict[str, int]]] = []
        for srv in servers:
            if not self._config_is_current(generation):
                logger.info("poll_aborted reason=config_changed")
                return []
            obs = await self._poll_server(
                srv, utc_now=utc_now, generation=generation, gateway_epoch=gateway_epoch
            )
            if obs is None or not self._config_is_current(generation):
                logger.info("poll_aborted reason=config_changed")
                return []
            server_obs.append(obs)
            observed_gens.append(
                (
                    srv.id,
                    self._live_watcher_removed_gen.get(srv.id, 0),
                    self._live_removal_intents.get(srv.id, 0),
                    self._live_person_removal_intents.get(srv.id, 0),
                    {
                        bot.user_id: self._live_bot_removed_gen.get((srv.id, bot.user_id), 0)
                        for bot in srv.bots
                    },
                    {
                        person_id: self._live_person_removed_gen.get((srv.id, person_id), 0)
                        for person_id in srv.people
                    },
                )
            )
        if not self._config_is_current(generation):
            logger.info("poll_aborted reason=config_changed")
            return []

        now = self._mono_clock()
        observation = PollObservation(servers=tuple(server_obs))
        discord_status, status_cache = await self._prefetch_status_quotes(observation, now=now)
        if not self._config_is_current(generation):
            logger.info("poll_aborted reason=config_changed")
            return []
        if self._gateway_epoch != gateway_epoch:
            logger.info("poll_aborted reason=gateway_state_changed")
            self.trigger_poll()
            return []
        for sid, wr_gen, removal_gen, person_intent_gen, bot_gens, person_gens in observed_gens:
            if (
                self._live_watcher_removed_gen.get(sid, 0) != wr_gen
                or self._live_removal_intents.get(sid, 0) != removal_gen
                or self._live_person_removal_intents.get(sid, 0) != person_intent_gen
                or any(
                    self._live_bot_removed_gen.get((sid, bid), 0) != gen
                    for bid, gen in bot_gens.items()
                )
                or any(
                    self._live_person_removed_gen.get((sid, pid), 0) != gen
                    for pid, gen in person_gens.items()
                )
            ):
                logger.info("poll_aborted reason=live_removal")
                self.trigger_poll()
                return []

        def _commit_posts(posts: list[IncidentPost]) -> None:
            self._emit_incident_posts(
                posts, discord_status=discord_status, status_cache=status_cache
            )

        # State changes and outbox inserts commit together; a failed enqueue rolls both back.
        posts = self._tracker.process_poll(
            observation,
            now=now,
            utc_now=utc_now,
            on_posts=_commit_posts,
        )
        self._store.purge_expired(utc_now)
        if self._on_poll_complete is not None:
            await self._on_poll_complete()
        return posts


def _note_gateway_state_change(runtime: WatcherRuntime | None) -> None:
    if runtime is not None:
        note = getattr(runtime, "note_gateway_state_change", None)
        if callable(note):
            note()


def _map_channel_kind(channel: discord.abc.GuildChannel) -> ChannelKind:
    if isinstance(channel, discord.TextChannel):
        if channel.is_news():
            return ChannelKind.ANNOUNCEMENT
        return ChannelKind.TEXT
    return ChannelKind.OTHER


def _map_message_kind(msg_type: discord.MessageType) -> MessageKind:
    if msg_type is discord.MessageType.default:
        return MessageKind.DEFAULT
    if msg_type is discord.MessageType.reply:
        return MessageKind.REPLY
    if msg_type is discord.MessageType.chat_input_command:
        return MessageKind.CHAT_INPUT_COMMAND
    if msg_type is discord.MessageType.context_menu_command:
        return MessageKind.CONTEXT_MENU_COMMAND
    return MessageKind.OTHER


def convert_discord_message(msg: discord.Message) -> ChannelMessage:
    """Extract ONLY metadata from a discord.Message (never touches content/embeds/attachments)."""
    interaction_uid: str | None = None
    meta = getattr(msg, "interaction_metadata", None)
    if meta is not None and getattr(meta, "user", None) is not None:
        interaction_uid = str(meta.user.id)

    webhook_id = None if msg.webhook_id is None else str(msg.webhook_id)
    author_name = getattr(msg.author, "display_name", "") or getattr(msg.author, "name", "")
    is_crosspost = bool(msg.flags.is_crossposted)
    server_id = str(msg.guild.id) if msg.guild is not None else ""

    return ChannelMessage(
        message_id=str(msg.id),
        channel_id=str(msg.channel.id),
        server_id=server_id,
        created_at=msg.created_at.astimezone(dt.UTC),
        kind=_map_message_kind(msg.type),
        author_id=str(msg.author.id),
        author_is_bot=bool(msg.author.bot),
        author_name=author_name,
        webhook_id=webhook_id,
        webhook_name=author_name if webhook_id is not None else None,
        is_crosspost=is_crosspost,
        interaction_user_id=interaction_uid,
    )


def _extract_id_from_account(raw_acc: object) -> str | None:
    if raw_acc is None:
        return None
    if isinstance(raw_acc, Mapping):
        val = cast(Mapping[object, object], raw_acc).get("id")
        return None if val is None else str(val)
    val = getattr(raw_acc, "id", None)
    return None if val is None else str(val)


def _extract_audit_roles(diff: object) -> tuple[AuditRoleChange, ...]:
    raw_roles = getattr(diff, "roles", ())
    if not isinstance(raw_roles, Iterable) or isinstance(raw_roles, (str, bytes)):
        return ()
    roles: list[AuditRoleChange] = []
    for role in cast(Iterable[object], raw_roles):
        role_id = getattr(role, "id", None)
        if role_id is None:
            continue
        name = getattr(role, "name", "")
        roles.append(
            AuditRoleChange(
                role_id=str(role_id),
                role_name=name if isinstance(name, str) else "",
            )
        )
    return tuple(roles)


def convert_audit_entry(
    entry: discord.AuditLogEntry, *, include_other: bool = False
) -> AuditEntry | None:
    """Convert an AuditLogEntry to plain AuditEntry, preserving user_id & account dicts."""
    action_name = _WATCHED_AUDIT_ACTIONS.get(entry.action)
    if action_name is None:
        if not include_other:
            return None
        # Only its ID is used, to move the cursor. Its details stay unread: discord.py builds
        # them on access and raises on some entries (an invite edit without all its fields).
        return AuditEntry(
            entry_id=str(entry.id),
            action="other",
            target_id="",
            created_at=entry.created_at.astimezone(dt.UTC),
        )
    try:
        return _convert_watched_audit_entry(entry, action_name)
    except Exception as exc:
        # Raising would fail the whole read, and with it every other entry on the page.
        return _unreadable_audit_entry(entry.guild.id, entry.id, action_name, exc)


def _unreadable_audit_entry(
    server_id: int, entry_id: int, action_name: str, exc: Exception
) -> AuditEntry:
    logger.warning(
        "audit_entry_unreadable server=%s entry=%s action=%s error=%s",
        server_id,
        entry_id,
        action_name,
        type(exc).__name__,
    )
    return AuditEntry(
        entry_id=str(entry_id),
        action=action_name,
        target_id="",
        created_at=discord.utils.snowflake_time(entry_id),
        unreadable=True,
    )


def _convert_raw_audit_entry(
    guild: discord.Guild, raw: Mapping[str, Any], *, include_other: bool
) -> AuditEntry | None:
    """Convert one entry as Discord sent it, for a page discord.py failed on as a whole."""
    if raw["action_type"] is None:  # discord.py skips these too
        return None
    entry_id = int(raw["id"])
    action = discord.enums.try_enum(discord.AuditLogAction, raw["action_type"])
    action_name = _WATCHED_AUDIT_ACTIONS.get(action)
    if action_name is None:
        if not include_other:
            return None
        return AuditEntry(
            entry_id=str(entry_id),
            action="other",
            target_id="",
            created_at=discord.utils.snowflake_time(entry_id),
        )
    try:
        if action_name == "integration_delete":
            # Which bot it was is in the page's list of integrations, which isn't read here.
            raise LookupError("integration details not read")
        entry = discord.AuditLogEntry(
            data=cast(Any, raw),
            users={},
            integrations={},
            app_commands={},
            automod_rules={},
            webhooks={},
            guild=guild,
        )
    except Exception as exc:
        return _unreadable_audit_entry(guild.id, entry_id, action_name, exc)
    return convert_audit_entry(entry)


def _convert_watched_audit_entry(entry: discord.AuditLogEntry, action_name: str) -> AuditEntry:
    target = entry.target
    target_id = str(getattr(target, "id", "")) if target is not None else ""
    target_name = str(getattr(target, "name", "")) if target is not None else ""
    actor = entry.user
    raw_user_id = getattr(entry, "user_id", None)
    actor_id = (
        str(actor.id)
        if actor is not None
        else (str(raw_user_id) if raw_user_id is not None else None)
    )
    actor_name = (
        (getattr(actor, "display_name", "") or getattr(actor, "name", ""))
        if actor is not None
        else ""
    )

    app_id: str | None = None
    account_id: str | None = None
    if action_name == "integration_delete":
        before = entry.before
        raw_app = getattr(before, "application_id", None) or getattr(target, "application_id", None)
        if raw_app is not None:
            app_id = str(raw_app)
        account_id = _extract_id_from_account(
            getattr(before, "account", None)
        ) or _extract_id_from_account(getattr(target, "account", None))

    roles_added: tuple[AuditRoleChange, ...] = ()
    roles_removed: tuple[AuditRoleChange, ...] = ()
    if action_name == "member_role_update":
        roles_added = _extract_audit_roles(entry.after)
        roles_removed = _extract_audit_roles(entry.before)

    permissions_before = permissions_after = 0
    channel_id: str | None = None
    follows_channel = False
    if action_name in _ACCESS_ACTIONS:
        # As Discord sent them, and only these: discord.py builds all changes or none, so an odd
        # colour would hide a permission, and a webhook's changes can hold its token.
        changes = {str(change["key"]): change for change in cast(Any, entry)._changes}
        if not target_name:
            target_name = str(changes.get("name", {}).get("new_value") or "")
        permissions = changes.get("permissions", {})
        permissions_before = int(permissions.get("old_value") or 0)
        permissions_after = int(permissions.get("new_value") or 0)
        if action_name in _WEBHOOK_ACTIONS:
            raw_channel = changes.get("channel_id", {}).get("new_value")
            channel_id = str(raw_channel) if raw_channel else None
            follows_channel = (
                changes.get("type", {}).get("new_value")
                == discord.WebhookType.channel_follower.value
            )

    return AuditEntry(
        entry_id=str(entry.id),
        action=action_name,
        target_id=target_id,
        target_name=target_name,
        actor_id=actor_id,
        actor_name=actor_name,
        application_id=app_id,
        account_id=account_id,
        created_at=entry.created_at.astimezone(dt.UTC),
        roles_added=roles_added,
        roles_removed=roles_removed,
        permissions_before=permissions_before,
        permissions_after=permissions_after,
        channel_id=channel_id,
        follows_channel=follows_channel,
    )


def convert_member_details(member: discord.Member) -> MemberDetails:
    """Convert a REST-fetched discord.Member, preserving raw uncached role IDs."""
    everyone_id = str(member.guild.id)
    role_ids = _extract_raw_role_ids(member, everyone_id)
    non_everyone = [r for r in member.roles if r.id != member.guild.id]
    non_everyone.sort(key=lambda r: r.position, reverse=True)
    return MemberDetails(
        user_id=str(member.id),
        username=member.name,
        display_name=member.display_name,
        is_bot=bool(member.bot),
        role_ids=role_ids,
        role_names=tuple(r.name for r in non_everyone),
        joined_at=member.joined_at.astimezone(dt.UTC) if member.joined_at is not None else None,
    )


def _hide_channels(
    channels: Sequence[ChannelSnapshot], hidden_ids: Collection[str]
) -> tuple[ChannelSnapshot, ...]:
    return tuple(replace(ch, hidden=True) if ch.channel_id in hidden_ids else ch for ch in channels)


def _convert_channel_snapshots(
    guild_id: str,
    raw_channels: Sequence[discord.abc.GuildChannel],
    hidden_ids: Collection[int] = (),
) -> tuple[ChannelSnapshot, ...]:
    channels: list[ChannelSnapshot] = []
    for ch in raw_channels:
        overwrites: list[PermissionOverwrite] = []
        for target, ow in ch.overwrites.items():
            allow, deny = ow.pair()
            is_role = isinstance(target, discord.Role) or (
                isinstance(target, discord.Object) and target.type is discord.Role
            )
            overwrites.append(
                PermissionOverwrite(
                    target_id=str(target.id),
                    target_type="role" if is_role else "member",
                    allow=allow.value,
                    deny=deny.value,
                )
            )
        last_msg_raw = getattr(ch, "last_message_id", None)
        channels.append(
            ChannelSnapshot(
                channel_id=str(ch.id),
                server_id=guild_id,
                name=ch.name,
                kind=_map_channel_kind(ch),
                overwrites=tuple(overwrites),
                last_message_id=None if last_msg_raw is None else str(last_msg_raw),
                hidden=ch.id in hidden_ids,
            )
        )
    return tuple(channels)


async def _detect_guild_bots(
    guild: discord.Guild,
    watcher_uid: str,
) -> tuple[tuple[DiscoveredBot, ...], tuple[DiscoveredBot, ...]]:
    """Detect preset and other bots in `guild` via role tags + REST (zero Members intent).

    Only Discord's "not found" means a bot isn't here. Any other error is raised: a list
    without the bots that couldn't be checked would look complete.
    """
    presets = load_presets()
    candidate_ids: set[str] = {p.user_id for p in presets.values()}
    for role in guild.roles:
        tags = role.tags
        if tags is not None and tags.bot_id is not None:
            candidate_ids.add(str(tags.bot_id))
    candidate_ids.discard(watcher_uid)

    found_presets: list[DiscoveredBot] = []
    found_others: list[DiscoveredBot] = []
    for cid in sorted(candidate_ids):
        try:
            member = await guild.fetch_member(int(cid))
        except discord.NotFound as exc:
            if exc.code == _UNKNOWN_GUILD:  # the watcher itself was removed meanwhile
                raise
            continue
        if not member.bot:
            continue
        preset = preset_by_user_id(cid)
        if preset is not None:
            found_presets.append(
                DiscoveredBot(user_id=cid, name=preset.name, preset_key=preset.key)
            )
        else:
            display = member.display_name or member.name or f"Bot {cid}"
            found_others.append(DiscoveredBot(user_id=cid, name=display, preset_key=None))

    found_presets.sort(key=lambda b: b.preset_key or b.user_id)
    found_others.sort(key=lambda b: b.user_id)
    return tuple(found_presets), tuple(found_others)


async def _detect_for_reply(
    interaction: discord.Interaction, guild: discord.Guild, watcher_uid: str
) -> tuple[tuple[DiscoveredBot, ...], tuple[DiscoveredBot, ...]] | None:
    """Detect bots for a deferred `/setup` reply; on an error answer it and return None."""
    try:
        return await _detect_guild_bots(guild, watcher_uid)
    except (discord.DiscordException, aiohttp.ClientError, TimeoutError, OSError) as exc:
        logger.warning("bot_detect_failed server=%s error=%s", guild.id, type(exc).__name__)
        await interaction.followup.send(
            "Discord had an error while the bots in this server were being checked, so nothing "
            "was changed. Try again in a few minutes.",
            ephemeral=True,
            allowed_mentions=discord.AllowedMentions.none(),
        )
        return None


class _SetupStatusView(discord.ui.View):
    """Owner-only quick action buttons attached to `/setup status`."""

    def __init__(self, client: DiscordPyClient, *, guild_id: int) -> None:
        super().__init__(timeout=300)
        self._client = client
        self._guild_id = guild_id

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        guild = interaction.guild
        if guild is None or guild.id != self._guild_id:
            await interaction.response.send_message(
                "Run `/setup` inside the matching Discord server.",
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return False
        live_owner_id = str(guild.owner_id) if guild.owner_id is not None else None
        if not is_server_owner(str(interaction.user.id), live_owner_id):
            await interaction.response.send_message(
                "Only the server owner can use `/setup` controls.",
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return False
        if not self._client.is_trusted_guild(str(guild.id), live_owner_id):
            await interaction.response.send_message(
                "This watcher isn't set up to trust this server.",
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return False
        return True

    @discord.ui.button(label="Auto-detect bots", style=discord.ButtonStyle.primary)
    async def detect_bots_btn(
        self,
        interaction: discord.Interaction,
        _button: discord.ui.Button[_SetupStatusView],
    ) -> None:
        ctrl = self._client.setup_controller
        if ctrl is None:
            await interaction.response.send_message(
                "Running in YAML config mode. Remove `config.yaml` / `CONFIG_PATH` / "
                "`CONFIG_YAML` to manage settings with `/setup`.",
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return
        guild = interaction.guild
        if guild is None:
            await interaction.response.send_message(
                "Run `/setup` inside a Discord server.",
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        detected = await _detect_for_reply(interaction, guild, self._client.watcher_user_id)
        if detected is None:
            return
        preset_bots, _ = detected
        preset_keys = tuple(b.preset_key for b in preset_bots if b.preset_key is not None)

        def _mutate(controller: SetupController) -> tuple[AppConfig, str]:
            return controller.apply_detected_bots(str(guild.id), preset_keys=preset_keys)

        summary = await self._client.apply_setup_mutation(
            guild=guild,
            actor_id=str(interaction.user.id),
            mutate=_mutate,
        )
        await interaction.followup.send(
            summary[:1950],
            ephemeral=True,
            allowed_mentions=discord.AllowedMentions.none(),
        )

    @discord.ui.button(label="Send test alerts", style=discord.ButtonStyle.secondary)
    async def test_alerts_btn(
        self,
        interaction: discord.Interaction,
        _button: discord.ui.Button[_SetupStatusView],
    ) -> None:
        msg = self._client.trigger_setup_test_alerts()
        await interaction.response.send_message(
            msg,
            ephemeral=True,
            allowed_mentions=discord.AllowedMentions.none(),
        )


class _SetupGroup(app_commands.Group):
    """Server-owner-only `/setup` slash command group (no secrets ever enter Discord)."""

    def __init__(self, client: DiscordPyClient) -> None:
        super().__init__(
            name="setup",
            description="Configure community-watcher (server owner only)",
            guild_only=True,
            default_permissions=discord.Permissions(administrator=True),
        )
        self._client = client

    async def _require_owner(self, interaction: discord.Interaction) -> discord.Guild | None:
        guild = interaction.guild
        if guild is None:
            await interaction.response.send_message(
                "Run `/setup` inside a Discord server.",
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return None
        owner_id = str(guild.owner_id) if guild.owner_id is not None else None
        if not is_server_owner(str(interaction.user.id), owner_id):
            await interaction.response.send_message(
                "Only the server owner can run `/setup`.",
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return None
        if not self._client.is_trusted_guild(str(guild.id), owner_id):
            if self._client.operator_lookup_pending:
                await interaction.response.send_message(
                    "This watcher couldn't verify who owns its Discord application yet "
                    "(Discord didn't answer). It retries on its own; try `/setup` again "
                    "in a few minutes.",
                    ephemeral=True,
                    allowed_mentions=discord.AllowedMentions.none(),
                )
                return None
            await interaction.response.send_message(
                "This watcher isn't set up to trust this server. Whoever hosts it must add "
                "this server's ID to `WATCH_SERVERS` (or to `servers:` in the YAML config).",
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return None
        return guild

    def _autocomplete_guild(self, interaction: discord.Interaction) -> discord.Guild | None:
        guild = interaction.guild
        owner_id = str(guild.owner_id) if guild is not None and guild.owner_id is not None else None
        if (
            guild is None
            or not is_server_owner(str(interaction.user.id), owner_id)
            or not self._client.is_trusted_guild(str(guild.id), owner_id)
        ):
            return None
        return guild

    async def _run_setup_change(
        self,
        interaction: discord.Interaction,
        guild: discord.Guild,
        mutate: Callable[[SetupController], tuple[AppConfig, str]],
        *,
        invalid_prefix: str | None = None,
    ) -> None:
        """Defer, then commit mutation + audit atomically and hot-reload the running config."""
        await interaction.response.defer(ephemeral=True, thinking=True)
        try:
            summary = await self._client.apply_setup_mutation(
                guild=guild,
                actor_id=str(interaction.user.id),
                mutate=mutate,
            )
        except ValueError as exc:
            if invalid_prefix is None:
                raise
            await interaction.followup.send(
                f"{invalid_prefix}: {exc}",
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return
        await interaction.followup.send(
            summary[:1950],
            ephemeral=True,
            allowed_mentions=discord.AllowedMentions.none(),
        )

    async def _require_writable(
        self, interaction: discord.Interaction
    ) -> tuple[discord.Guild, SetupController] | None:
        guild = await self._require_owner(interaction)
        if guild is None:
            return None
        ctrl = self._client.setup_controller
        if ctrl is None:
            await interaction.response.send_message(
                "Watcher is running in YAML config mode. Remove `config.yaml`, "
                "`CONFIG_PATH`, and `CONFIG_YAML` to manage settings with `/setup`.",
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return None
        return guild, ctrl

    @app_commands.command(name="status", description="Show current watcher setup for this server")
    async def status(self, interaction: discord.Interaction) -> None:
        guild = await self._require_owner(interaction)
        if guild is None:
            return
        sid = str(guild.id)
        runtime = self._client.runtime
        channels = runtime.channel_counts(sid) if runtime is not None else ChannelCounts()
        all_catchup_failing = runtime.catchup_failing() if runtime is not None else ()
        catchup_failing = tuple((s, ts) for s, ts in all_catchup_failing if s == sid)
        audit_log_problem = runtime.audit_log_problem(sid) if runtime else "not running yet"
        if audit_log_problem == AUDIT_LOG_MISSING:
            catchup_failing = ()  # this is why
        ctrl = self._client.setup_controller
        if ctrl is not None:
            text = ctrl.format_status_summary(
                sid,
                guild_name=guild.name,
                watched_channel_count=channels.readable,
                channel_gaps=channels.gaps(),
                catchup_failing=catchup_failing,
                audit_log_problem=audit_log_problem,
                active_modules=self._client.current_config.modules,
            )
            view = _SetupStatusView(self._client, guild_id=guild.id)
            await interaction.response.send_message(
                text,
                view=view,
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
        else:
            text = format_config_status_summary(
                self._client.current_config,
                server_id=sid,
                guild_name=guild.name,
                watched_channel_count=channels.readable,
                channel_gaps=channels.gaps(),
                yaml_mode=True,
                catchup_failing=catchup_failing,
                audit_log_problem=audit_log_problem,
            )
            await interaction.response.send_message(
                text,
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )

    @app_commands.command(name="modules", description="Toggle monitoring modules and offline timer")
    @app_commands.describe(
        bot_watch="Watch security bots for removal (true/false)",
        offline="Also alert when watched bots go offline (requires Guild Presences intent)",
        offline_after_minutes="Minutes a bot must stay offline before alerting (4-60)",
        bot_added="Alert when any new bot is added to the server",
        channel_watch="Alert on unusual senders in read-only/announcement channels",
        people_watch="Alert on watched people kicked, banned, leaving, or having roles changed",
        access_watch="Alert on new or moved webhooks and on dangerous roles made or given",
        this_server="Monitor this server (set false in a backup DM-only server)",
    )
    async def modules(
        self,
        interaction: discord.Interaction,
        bot_watch: bool | None = None,
        offline: bool | None = None,
        offline_after_minutes: app_commands.Range[int, 4, 60] | None = None,
        bot_added: bool | None = None,
        channel_watch: bool | None = None,
        people_watch: bool | None = None,
        access_watch: bool | None = None,
        this_server: bool | None = None,
    ) -> None:
        ctx = await self._require_writable(interaction)
        if ctx is None:
            return
        guild, _ = ctx
        if all(
            v is None
            for v in (
                bot_watch,
                offline,
                offline_after_minutes,
                bot_added,
                channel_watch,
                people_watch,
                access_watch,
                this_server,
            )
        ):
            await interaction.response.send_message(
                "Specify at least one module option (`bot_watch`, `offline`, "
                "`offline_after_minutes`, `bot_added`, `channel_watch`, `people_watch`, "
                "`access_watch`, or `this_server`).",
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return

        def _mutate(controller: SetupController) -> tuple[AppConfig, str]:
            summaries: list[str] = []
            new_cfg = controller.current_config()
            if any(
                v is not None
                for v in (
                    bot_watch,
                    offline,
                    offline_after_minutes,
                    bot_added,
                    channel_watch,
                    people_watch,
                    access_watch,
                )
            ):
                new_cfg, msg = controller.update_modules(
                    bot_watch=bot_watch,
                    offline=offline,
                    offline_after_minutes=offline_after_minutes,
                    bot_added=bot_added,
                    channel_watch=channel_watch,
                    people_watch=people_watch,
                    access_watch=access_watch,
                )
                summaries.append(msg)
            if this_server is not None:
                new_cfg, msg = controller.set_server_enabled(str(guild.id), enabled=this_server)
                summaries.append(msg)
            summary = " ".join(summaries)
            needs_restart = bool(build_intents(new_cfg.modules).value & ~self._client.intents.value)
            if needs_restart:
                summary += (
                    "\nSaved. Restart the watcher to apply: a saved module needs a gateway intent "
                    "this running client did not connect with, so it stays off until restart."
                )
            return new_cfg, summary

        await self._run_setup_change(interaction, guild, _mutate, invalid_prefix="Invalid option")

    @app_commands.command(name="bot-add", description="Add a security bot to watch in this server")
    @app_commands.describe(
        preset="Built-in security bot preset (e.g. wick, beemo, carl-bot)",
        bot="Pick a bot member in this server",
        bot_id="Optional numeric bot user ID (if not choosing preset or member)",
        name="Optional friendly name for a custom bot",
    )
    async def bot_add(
        self,
        interaction: discord.Interaction,
        preset: str | None = None,
        bot: discord.Member | None = None,
        bot_id: str | None = None,
        name: str | None = None,
    ) -> None:
        ctx = await self._require_writable(interaction)
        if ctx is None:
            return
        guild, _ = ctx

        ref: str | None = None
        custom_name = name
        if preset is not None and preset.strip():
            ref = preset.strip()
        elif bot is not None:
            if not bot.bot:
                await interaction.response.send_message(
                    "Selected member is not a Discord bot account.",
                    ephemeral=True,
                    allowed_mentions=discord.AllowedMentions.none(),
                )
                return
            if str(bot.id) == self._client.watcher_user_id:
                await interaction.response.send_message(
                    "Cannot watch the watcher bot itself.",
                    ephemeral=True,
                    allowed_mentions=discord.AllowedMentions.none(),
                )
                return
            ref = str(bot.id)
            if not custom_name:
                custom_name = bot.display_name or bot.name
        elif bot_id is not None and bot_id.strip():
            if bot_id.strip() == self._client.watcher_user_id:
                await interaction.response.send_message(
                    "Cannot watch the watcher bot itself.",
                    ephemeral=True,
                    allowed_mentions=discord.AllowedMentions.none(),
                )
                return
            ref = bot_id.strip()
        else:
            await interaction.response.send_message(
                "Provide `preset`, `bot`, or `bot_id` to add a watched bot.",
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return

        def _mutate(controller: SetupController) -> tuple[AppConfig, str]:
            return controller.add_bot(str(guild.id), ref=ref, custom_name=custom_name)

        await self._run_setup_change(
            interaction, guild, _mutate, invalid_prefix="Could not add bot"
        )

    @bot_add.autocomplete("preset")
    async def _preset_autocomplete(
        self,
        interaction: discord.Interaction,
        current: str,
    ) -> list[app_commands.Choice[str]]:
        guild = interaction.guild
        owner_id = str(guild.owner_id) if guild is not None and guild.owner_id is not None else None
        if (
            guild is None
            or not is_server_owner(str(interaction.user.id), owner_id)
            or not self._client.is_trusted_guild(str(guild.id), owner_id)
        ):
            return []
        needle = current.strip().lower()
        choices: list[app_commands.Choice[str]] = []
        for key, preset in sorted(load_presets().items()):
            if not needle or needle in key.lower() or needle in preset.name.lower():
                choices.append(app_commands.Choice(name=f"{preset.name} ({key})", value=key))
        return choices[:25]

    @app_commands.command(name="bot-remove", description="Stop watching a bot in this server")
    @app_commands.describe(bot="Watched bot preset key or user ID to remove")
    async def bot_remove(
        self,
        interaction: discord.Interaction,
        bot: str,
    ) -> None:
        ctx = await self._require_writable(interaction)
        if ctx is None:
            return
        guild, _ = ctx

        def _mutate(controller: SetupController) -> tuple[AppConfig, str]:
            return controller.remove_bot(str(guild.id), ref=bot)

        await self._run_setup_change(interaction, guild, _mutate)

    @bot_remove.autocomplete("bot")
    async def _watched_bot_autocomplete(
        self,
        interaction: discord.Interaction,
        current: str,
    ) -> list[app_commands.Choice[str]]:
        guild = interaction.guild
        owner_id = str(guild.owner_id) if guild is not None and guild.owner_id is not None else None
        if (
            guild is None
            or not is_server_owner(str(interaction.user.id), owner_id)
            or not self._client.is_trusted_guild(str(guild.id), owner_id)
        ):
            return []
        srv = next((s for s in self._client.current_config.servers if s.id == str(guild.id)), None)
        if srv is None:
            return []
        needle = current.strip().lower()
        choices: list[app_commands.Choice[str]] = []
        for b in srv.bots:
            val = b.preset_key or b.user_id
            label = f"{b.name} ({val})"
            if not needle or needle in label.lower() or needle in b.user_id:
                choices.append(app_commands.Choice(name=label[:100], value=val))
        return choices[:25]

    @app_commands.command(
        name="bot-detect",
        description="Scan this server for security bots and add them automatically",
    )
    @app_commands.describe(
        include_other_bots="Also add non-preset bots found via managed bot roles (default: false)",
    )
    async def bot_detect(
        self,
        interaction: discord.Interaction,
        include_other_bots: bool = False,
    ) -> None:
        ctx = await self._require_writable(interaction)
        if ctx is None:
            return
        guild, _ = ctx
        await interaction.response.defer(ephemeral=True, thinking=True)
        detected = await _detect_for_reply(interaction, guild, self._client.watcher_user_id)
        if detected is None:
            return
        preset_bots, other_bots = detected
        preset_keys = tuple(b.preset_key for b in preset_bots if b.preset_key is not None)
        extra_pairs = tuple((b.user_id, b.name) for b in other_bots) if include_other_bots else ()

        def _mutate(controller: SetupController) -> tuple[AppConfig, str]:
            return controller.apply_detected_bots(
                str(guild.id),
                preset_keys=preset_keys,
                other_bots=extra_pairs,
            )

        summary = await self._client.apply_setup_mutation(
            guild=guild,
            actor_id=str(interaction.user.id),
            mutate=_mutate,
        )
        await interaction.followup.send(
            summary[:1950],
            ephemeral=True,
            allowed_mentions=discord.AllowedMentions.none(),
        )

    @app_commands.command(
        name="people",
        description="Watch people for kicks, bans, leaves, and role changes in this server",
    )
    @app_commands.describe(
        add="Member to watch (non-members and bots are refused; use /setup bot-add for bots)",
        remove="Watched person's user ID from this server",
    )
    async def people(
        self,
        interaction: discord.Interaction,
        add: discord.User | None = None,
        remove: str | None = None,
    ) -> None:
        ctx = await self._require_writable(interaction)
        if ctx is None:
            return
        guild, _ = ctx
        if add is None and remove is None:
            await interaction.response.send_message(
                "Specify `add` (a member to watch) or `remove` (a watched person's user ID).",
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return
        add_user_id: str | None = None
        add_name = ""
        if add is not None:
            if not isinstance(add, discord.Member):
                await interaction.response.send_message(
                    "That person isn't in this server.",
                    ephemeral=True,
                    allowed_mentions=discord.AllowedMentions.none(),
                )
                return
            if str(add.guild.id) != str(guild.id):
                await interaction.response.send_message(
                    "That person isn't in this server.",
                    ephemeral=True,
                    allowed_mentions=discord.AllowedMentions.none(),
                )
                return
            if add.bot:
                await interaction.response.send_message(
                    "Bots can't be watched as people. Use `/setup bot-add` to watch a bot.",
                    ephemeral=True,
                    allowed_mentions=discord.AllowedMentions.none(),
                )
                return
            add_user_id = str(add.id)
            add_name = _member_display_name(add)
        remove_name = ""
        if remove is not None:
            cleaned_remove = remove.strip(_SETUP_STRIP_CHARS)
            getter = getattr(guild, "get_member", None)
            if cleaned_remove.isascii() and cleaned_remove.isdigit():
                if callable(getter):
                    cached_member = getter(int(cleaned_remove))
                    if cached_member is not None:
                        remove_name = _member_display_name(cached_member)
                if not remove_name:
                    runtime = getattr(self._client, "runtime", None)
                    name_getter = getattr(runtime, "person_display_name", None)
                    if callable(name_getter):
                        cached_name = name_getter(str(guild.id), cleaned_remove)
                        if isinstance(cached_name, str):
                            remove_name = cached_name

        def _mutate(controller: SetupController) -> tuple[AppConfig, str]:
            summaries: list[str] = []
            new_cfg = controller.current_config()
            if add_user_id is not None:
                new_cfg, msg = controller.add_person(
                    str(guild.id),
                    user_id=add_user_id,
                    display_name=add_name,
                )
                summaries.append(msg)
            if remove is not None:
                new_cfg, msg = controller.remove_person(
                    str(guild.id),
                    user_id=remove,
                    display_name=remove_name,
                )
                summaries.append(msg)
            return new_cfg, " ".join(summaries)

        await self._run_setup_change(
            interaction, guild, _mutate, invalid_prefix="Invalid people option"
        )

    @people.autocomplete("remove")
    async def _watched_person_autocomplete(
        self,
        interaction: discord.Interaction,
        current: str,
    ) -> list[app_commands.Choice[str]]:
        guild = self._autocomplete_guild(interaction)
        if guild is None:
            return []
        srv = next((s for s in self._client.current_config.servers if s.id == str(guild.id)), None)
        if srv is None:
            return []
        needle = current.strip().lower()
        choices: list[app_commands.Choice[str]] = []
        getter = getattr(guild, "get_member", None)
        runtime = getattr(self._client, "runtime", None)
        name_getter = getattr(runtime, "person_display_name", None)
        for person_id in srv.people:
            name = ""
            if callable(getter):
                member = getter(int(person_id))
                if member is not None:
                    raw_name = _member_display_name(member)
                    if _sanitize_gateway_label(raw_name):
                        name = raw_name
            if not name and callable(name_getter):
                cached_name = name_getter(str(guild.id), person_id)
                if isinstance(cached_name, str) and _sanitize_gateway_label(cached_name):
                    name = cached_name
            label = (
                _autocomplete_label(name, person_id) if name else f"Watched person ({person_id})"
            )
            if not needle or needle in label.lower() or needle in person_id:
                choices.append(app_commands.Choice(name=label[:100], value=person_id))
        return choices[:25]

    @app_commands.command(
        name="channels",
        description="Configure watched read-only and announcement channels in this server",
    )
    @app_commands.describe(
        auto="Automatically watch read-only and announcement channels (true/false)",
        member_role="Role that ordinary members receive (for read-only detection)",
        clear_member_role="Clear the configured member_role",
        include_channel="Force-watch a specific text/announcement channel",
        exclude_channel="Exclude a specific channel from channel watch",
        remove_override="Channel ID from this server's include/exclude overrides",
    )
    async def channels(
        self,
        interaction: discord.Interaction,
        auto: bool | None = None,
        member_role: discord.Role | None = None,
        clear_member_role: bool = False,
        include_channel: discord.TextChannel | None = None,
        exclude_channel: discord.TextChannel | None = None,
        remove_override: str | None = None,
    ) -> None:
        ctx = await self._require_writable(interaction)
        if ctx is None:
            return
        guild, _ = ctx
        if (
            auto is None
            and member_role is None
            and not clear_member_role
            and include_channel is None
            and exclude_channel is None
            and remove_override is None
        ):
            await interaction.response.send_message(
                "Specify at least one channel option (`auto`, `member_role`, "
                "`clear_member_role`, `include_channel`, `exclude_channel`, or `remove_override`).",
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return

        def _mutate(controller: SetupController) -> tuple[AppConfig, str]:
            new_cfg, summary = controller.update_channels(
                str(guild.id),
                auto=auto,
                member_role=str(member_role.id) if member_role is not None else None,
                clear_member_role=clear_member_role,
                include_add=str(include_channel.id) if include_channel is not None else None,
                exclude_add=str(exclude_channel.id) if exclude_channel is not None else None,
                remove_override=remove_override,
            )
            if remove_override is not None:
                cleaned_id = remove_override.strip(_SETUP_STRIP_CHARS)
                channel = guild.get_channel(int(cleaned_id))
                if channel is None:
                    summary += f" Removed deleted channel override ({cleaned_id})."
                else:
                    name = _sanitize_gateway_label(channel.name)
                    if name:
                        summary += (
                            f" Removed channel override #{escape_discord(name)} ({cleaned_id})."
                        )
                    else:
                        summary += f" Removed channel override ({cleaned_id})."
            return new_cfg, summary

        await self._run_setup_change(
            interaction, guild, _mutate, invalid_prefix="Invalid channel option"
        )

    @channels.autocomplete("remove_override")
    async def _channel_override_autocomplete(
        self,
        interaction: discord.Interaction,
        current: str,
    ) -> list[app_commands.Choice[str]]:
        guild = self._autocomplete_guild(interaction)
        if guild is None:
            return []
        srv = next((s for s in self._client.current_config.servers if s.id == str(guild.id)), None)
        if srv is None:
            return []
        saved_ids: list[str] = []
        for channel_id in (*srv.channels.include, *srv.channels.exclude):
            if channel_id not in saved_ids:
                saved_ids.append(channel_id)
        needle = current.strip().lower()
        choices: list[app_commands.Choice[str]] = []
        for channel_id in saved_ids:
            channel = guild.get_channel(int(channel_id))
            if channel is None:
                label = f"Deleted channel ({channel_id})"
            else:
                label = (
                    _autocomplete_label(channel.name, channel_id, prefix="#")
                    if _sanitize_gateway_label(channel.name)
                    else f"Channel ({channel_id})"
                )
            if not needle or needle in label.lower() or needle in channel_id:
                choices.append(app_commands.Choice(name=label[:100], value=channel_id))
        return choices[:25]

    @app_commands.command(
        name="alerts",
        description="Configure non-secret alert options (tokens/webhooks stay in env vars)",
    )
    @app_commands.describe(
        dm_add="Add a Discord user to receive alert DMs",
        dm_remove="Remove a Discord user from alert DMs",
        telegram_chat_id="Numeric Telegram chat ID (requires TELEGRAM_BOT_TOKEN env var)",
        webhook_mention_role="Role ID to ping on HIGH alerts via Discord alert webhook",
        clear_webhook_mention_role="Clear the Discord webhook mention role",
        slack_mention="Slack mention string for HIGH alerts (e.g. <!here>, or 'none' to clear)",
        telegram_mention="Telegram mention string for HIGH alerts (or 'none' to clear)",
        destination="Destination type to apply min_severity to (omit for all)",
        min_severity="Minimum alert severity (low, medium, high)",
    )
    async def alerts(
        self,
        interaction: discord.Interaction,
        dm_add: discord.User | None = None,
        dm_remove: discord.User | None = None,
        telegram_chat_id: str | None = None,
        webhook_mention_role: str | None = None,
        clear_webhook_mention_role: bool = False,
        slack_mention: str | None = None,
        telegram_mention: str | None = None,
        destination: Literal["slack", "telegram", "discord_webhook", "discord_dm"] | None = None,
        min_severity: Literal["low", "medium", "high"] | None = None,
    ) -> None:
        ctx = await self._require_writable(interaction)
        if ctx is None:
            return
        guild, _ = ctx
        if (
            all(
                v is None
                for v in (
                    dm_add,
                    dm_remove,
                    telegram_chat_id,
                    webhook_mention_role,
                    slack_mention,
                    telegram_mention,
                    min_severity,
                )
            )
            and not clear_webhook_mention_role
        ):
            await interaction.response.send_message(
                "Specify an alert option (`dm_add`, `dm_remove`, `telegram_chat_id`, "
                "`webhook_mention_role`, `slack_mention`, `telegram_mention`, or `min_severity`).\n"
                "Webhook URLs and bot tokens stay strictly in Railway / host env vars "
                "(`SLACK_WEBHOOK_URL`, `TELEGRAM_BOT_TOKEN`, `DISCORD_ALERT_WEBHOOK`).",
                ephemeral=True,
                allowed_mentions=discord.AllowedMentions.none(),
            )
            return

        def _mutate(controller: SetupController) -> tuple[AppConfig, str]:
            summaries: list[str] = []
            new_cfg = controller.current_config()
            if dm_add is not None:
                new_cfg, msg = controller.add_dm_user(str(dm_add.id))
                summaries.append(msg)
            if dm_remove is not None:
                new_cfg, msg = controller.remove_dm_user(str(dm_remove.id))
                summaries.append(msg)
            if (
                telegram_chat_id is not None
                or webhook_mention_role is not None
                or clear_webhook_mention_role
                or slack_mention is not None
                or telegram_mention is not None
                or min_severity is not None
            ):
                new_cfg, msg = controller.update_alert_options(
                    telegram_chat_id=telegram_chat_id,
                    discord_mention_role=webhook_mention_role,
                    clear_discord_mention_role=clear_webhook_mention_role,
                    slack_mention=slack_mention,
                    telegram_mention=telegram_mention,
                    dest_type=destination,
                    min_severity=min_severity,
                    server_id=str(guild.id),
                )
                summaries.append(msg)
                if webhook_mention_role is not None and not clear_webhook_mention_role:
                    cleaned_role = webhook_mention_role.strip(_SETUP_STRIP_CHARS)
                    role = guild.get_role(int(cleaned_role))
                    if role is None:
                        summaries.append(
                            f"Role ID {cleaned_role} isn't in this server, so it can't be "
                            "checked from here; real HIGH alerts sent through the Discord "
                            "alert webhook will ping it if that webhook's server has the role. "
                            "`/setup test-alerts` sends [TEST] samples without mentions, so it "
                            "doesn't show the ping."
                        )
                    else:
                        name = _sanitize_gateway_label(role.name)
                        if name:
                            summaries.append(f"Role: {escape_discord(name)} ({cleaned_role}).")
            return new_cfg, " ".join(summaries)

        await self._run_setup_change(
            interaction, guild, _mutate, invalid_prefix="Invalid alert option"
        )

    @alerts.autocomplete("webhook_mention_role")
    async def _webhook_mention_role_autocomplete(
        self,
        interaction: discord.Interaction,
        current: str,
    ) -> list[app_commands.Choice[str]]:
        guild = self._autocomplete_guild(interaction)
        if guild is None:
            return []
        guild_id = str(guild.id)
        needle = current.strip().lower()
        choices: list[app_commands.Choice[str]] = []
        for role in guild.roles:
            role_id = str(role.id)
            if role_id == guild_id:
                continue
            label = (
                _autocomplete_label(role.name, role_id)
                if _sanitize_gateway_label(role.name)
                else f"Role ({role_id})"
            )
            if not needle or needle in label.lower() or needle in role_id:
                choices.append(app_commands.Choice(name=label[:100], value=role_id))
        return choices[:25]

    @app_commands.command(
        name="test-alerts",
        description="Send marked [TEST] sample alerts (no pings) to every active destination",
    )
    async def test_alerts(self, interaction: discord.Interaction) -> None:
        guild = await self._require_owner(interaction)
        if guild is None:
            return
        msg = self._client.trigger_setup_test_alerts()
        await interaction.response.send_message(
            msg,
            ephemeral=True,
            allowed_mentions=discord.AllowedMentions.none(),
        )


async def _send_discord_dm(client: discord.Client | None, *, user_id: str, content: str) -> None:
    """Send a Discord DM with mentions disabled, translating failures to DmSendError."""
    if client is None or client.user is None or client.is_closed():
        raise DmSendError(status=0)
    try:
        user = await client.fetch_user(int(user_id))
        await user.send(
            content=content,
            allowed_mentions=discord.AllowedMentions.none(),
        )
    except discord.RateLimited as exc:
        raise DmSendError(status=429, retry_after=float(exc.retry_after)) from None
    except discord.HTTPException as exc:
        retry_after: float | None = None
        raw_ra = getattr(exc, "retry_after", None)
        if isinstance(raw_ra, (int, float)):
            retry_after = float(raw_ra)
        raise DmSendError(
            status=exc.status,
            error_code=exc.code,
            retry_after=retry_after,
        ) from None
    except (aiohttp.ClientError, TimeoutError, OSError):
        raise DmSendError(status=0) from None


class DiscordPyClient(discord.Client):
    """Thin discord.py gateway adapter implementing DiscordBackend (no member-list chunking)."""

    def __init__(
        self,
        *,
        config: AppConfig,
        on_ready_callback: Callable[[DiscordPyClient], Awaitable[None]] | None = None,
        setup_controller: SetupController | None = None,
        on_config_updated: Callable[[AppConfig], Awaitable[None]] | None = None,
        enqueue_test_alerts: Callable[[], tuple[int, int]] | None = None,
        enqueue_audit_alert: Callable[[Alert], object] | None = None,
    ) -> None:
        super().__init__(
            intents=build_intents(config.modules),
            member_cache_flags=discord.MemberCacheFlags.none(),
            chunk_guilds_at_startup=False,
            max_messages=None,
            max_ratelimit_timeout=30.0,
        )
        self._config = mask_config_for_intents(config, self.intents)
        self._on_ready_callback = on_ready_callback
        self._setup_controller = setup_controller
        self._on_config_updated = on_config_updated
        self._enqueue_test_alerts = enqueue_test_alerts
        self._enqueue_audit_alert = enqueue_audit_alert
        self.apply_lock = asyncio.Lock()
        self.runtime: WatcherRuntime | None = None
        self._ready_once = False
        self._gateway_connected = False
        self._synced_guild_ids: set[int] = set()
        self._syncing_guild_ids: set[int] = set()
        self._untrusted_owners: dict[str, str | None] = {}  # by server ID
        self._sync_failures: dict[int, tuple[int, float]] = {}  # how many, when to retry
        self.operator_ids: frozenset[str] = frozenset()
        self._operator_lookup_failures = 0
        self._operator_retry_at = 0.0
        self._operator_loaded_at: float | None = None
        self._operator_is_team = False
        self._operator_lookup_in_flight = False
        self._enroll_retry_ids: set[int] = set()
        self._mono_clock: Callable[[], float] = time.monotonic
        self._last_test_alerts_at: float | None = None
        self._hidden_channel_ids: set[int] = set()
        self._note_hidden_channels()

        self.tree: app_commands.CommandTree[DiscordPyClient] = app_commands.CommandTree(self)
        self._setup_group = _SetupGroup(self)
        self.tree.add_command(self._setup_group)
        self.tree.on_error = self._on_app_command_error  # type: ignore[method-assign]

    def _note_hidden_channels(self) -> None:
        """Read the flag of channels the watcher can't view, before discord.py drops it.

        discord.py 2.7 keeps no flags of a server's channels and has no event with the raw data,
        so this wraps the three handlers of its event table that receive whole channels.
        """

        def _wrap(handler: Callable[[Any], None]) -> Callable[[Any], None]:
            def _handle(data: Any) -> None:
                for channel in data.get("channels", (data,)):
                    if int(channel.get("flags") or 0) & CHANNEL_OBFUSCATED_FLAG:
                        self._hidden_channel_ids.add(int(channel["id"]))
                    else:
                        self._hidden_channel_ids.discard(int(channel["id"]))
                handler(data)

            return _handle

        parsers = cast(Any, self)._connection.parsers
        for event in ("GUILD_CREATE", "CHANNEL_CREATE", "CHANNEL_UPDATE"):
            parsers[event] = _wrap(parsers[event])

    @property
    def current_config(self) -> AppConfig:
        return self._config

    @property
    def setup_controller(self) -> SetupController | None:
        return self._setup_controller

    def is_trusted_guild(self, server_id: str, owner_id: str | None) -> bool:
        """Whether `/setup` may be used in this server (see SetupController.is_trusted_guild)."""
        ctrl = self._setup_controller
        if ctrl is None:
            return any(srv.id == server_id for srv in self._config.servers)
        return ctrl.is_trusted_guild(server_id, owner_id=owner_id, operator_ids=self.operator_ids)

    @property
    def operator_lookup_pending(self) -> bool:
        """Whether the trust gate is closed only because the owner lookup hasn't succeeded."""
        ctrl = self._setup_controller
        return ctrl is not None and not self.operator_ids and ctrl.trusts_by_operator()

    def _operator_team_refresh_due(self) -> bool:
        return (
            self._operator_is_team
            and self._operator_loaded_at is not None
            and self._mono_clock() - self._operator_loaded_at >= OPERATOR_REFRESH_INTERVAL_SECONDS
        )

    async def retry_operator_lookup(self) -> None:
        """After each poll: set up servers that aren't yet, then retry the owner lookup.

        A server is left over when its bot scan failed or it was unavailable at startup.
        A failed lookup is retried once its backoff has passed; team membership is refreshed.
        """
        for guild in list(self.guilds):
            if not guild.unavailable:
                _, sync_retry_at = self._sync_failures.get(guild.id, (0, 0.0))
                if self._mono_clock() >= sync_retry_at:
                    await self._sync_setup_commands_for_guild(guild)
                await self._auto_enroll_guild(guild)
        if self.operator_ids:
            if self._operator_team_refresh_due():
                await self._lookup_operators()
            return
        if self._operator_lookup_failures == 0 or self._mono_clock() < self._operator_retry_at:
            return
        await self._lookup_operators()

    def _has_untrusted_owner(self, server_id: str) -> bool:
        """Whether this server's owner, or the last one seen of a left-out server, isn't trusted."""
        guild = super().get_guild(int(server_id))
        if guild is not None and not guild.unavailable:
            owner_id = str(guild.owner_id) if guild.owner_id is not None else None
        elif server_id in self._untrusted_owners:
            owner_id = self._untrusted_owners[server_id]
        else:
            return False
        if self.is_trusted_guild(server_id, owner_id):
            self._untrusted_owners.pop(server_id, None)
            return False
        self._untrusted_owners[server_id] = owner_id
        return True

    def without_untrusted_servers(self, config: AppConfig) -> AppConfig:
        """What may be watched of `config`: not the servers whose owner the host doesn't trust."""
        if self._setup_controller is None or self.operator_lookup_pending:
            return config
        kept = tuple(s for s in config.servers if not self._has_untrusted_owner(s.id))
        return config if len(kept) == len(config.servers) else replace(config, servers=kept)

    async def stop_watching_untrusted_servers(self, *, refresh: bool = True) -> None:
        """Turn off joined servers that lost host trust (handed over, or a team removal).

        They are left out at once. Turning them off is saved and lasts until an owner turns them
        on again, so that takes a new operator lookup: the new owner may have joined the team
        since the last one. Until a lookup works they stay left out.
        """
        ctrl = self._setup_controller
        if ctrl is None:
            return
        saved = mask_config_for_intents(ctrl.current_config(), self.intents)
        if self.without_untrusted_servers(self._config) is not self._config:
            await self._apply_config(saved)
        if self.without_untrusted_servers(saved) is saved:
            return
        if refresh and not await self._refresh_operators():
            return
        saved = ctrl.current_config()
        kept = {s.id for s in self.without_untrusted_servers(saved).servers}
        for srv in saved.servers:
            if srv.id not in kept:
                ctrl.set_server_enabled(srv.id, enabled=False)
                self._untrusted_owners.pop(srv.id, None)
                self._forget_command_sync(int(srv.id))
                logger.info("guild_trust_revoked server=%s", srv.id)
        # Brings back those the lookup cleared and forgets where the others' audit logs were.
        await self._apply_config(mask_config_for_intents(ctrl.current_config(), self.intents))

    async def _apply_config(self, config: AppConfig) -> None:
        self._config = self.without_untrusted_servers(config)
        if self._on_config_updated is not None:
            await self._on_config_updated(config)

    async def _check_owners(self, *, refresh: bool = True) -> None:
        try:
            await self.stop_watching_untrusted_servers(refresh=refresh)
        except Exception as exc:  # the other servers must not wait for this
            logger.warning("owner_check_failed error=%s retry=next_poll", type(exc).__name__)

    async def _refresh_operators(self) -> bool:
        """Look up the operators now, unless a lookup is running or a failed one has to wait."""
        ctrl = self._setup_controller
        if ctrl is None or not ctrl.trusts_by_operator():
            return True
        waiting = self._operator_lookup_failures and self._mono_clock() < self._operator_retry_at
        if self._operator_lookup_in_flight or waiting:
            return False
        self._operator_lookup_in_flight = True
        try:
            return await self._load_operator_ids()
        finally:
            self._operator_lookup_in_flight = False

    def _forget_command_sync(self, guild_id: int) -> None:
        self._synced_guild_ids.discard(guild_id)
        self._sync_failures.pop(guild_id, None)
        self.tree.clear_commands(guild=discord.Object(guild_id))

    async def _lookup_operators(self) -> None:
        """Look up the application's owner; after an earlier failure, enrol what it skipped."""
        if self._operator_lookup_in_flight:
            return
        self._operator_lookup_in_flight = True
        try:
            recovering = self._operator_lookup_failures > 0
            if await self._load_operator_ids():
                await self._check_owners(refresh=False)
                if recovering:
                    for guild in list(self.guilds):
                        if not guild.unavailable:
                            await self._sync_setup_commands_for_guild(guild)
                            await self._auto_enroll_guild(guild)
        finally:
            self._operator_lookup_in_flight = False

    async def _load_operator_ids(self) -> bool:
        """Record who owns the Discord application (its owner, or non-read-only team members)."""
        try:
            async with asyncio.timeout(OPERATOR_LOOKUP_TIMEOUT_SECONDS):  # polls wait for this
                app_info = await self.application_info()
        except Exception as exc:
            self._operator_lookup_failures += 1
            failures = self._operator_lookup_failures
            delay = min(
                OPERATOR_RETRY_INITIAL_SECONDS * (2 ** min(failures - 1, 4)),
                OPERATOR_RETRY_MAX_SECONDS,
            )
            self._operator_retry_at = self._mono_clock() + delay
            # Warn once per outage; the retries that follow log at debug.
            log = logger.warning if failures == 1 else logger.debug
            log(
                "operator_lookup_failed error=%s attempt=%d retry_in=%.0fs",
                type(exc).__name__,
                failures,
                delay,
            )
            return False
        team = app_info.team
        if team is not None:
            ids = {
                str(member.id)
                for member in team.members
                if member.membership_state is discord.TeamMembershipState.accepted
                and getattr(member, "role", None) != discord.TeamMemberRole.read_only
            }
            if team.owner_id is not None:
                ids.add(str(team.owner_id))
            self._operator_is_team = True
        else:
            ids = {str(app_info.owner.id)}
            self._operator_is_team = False
        self.operator_ids = frozenset(ids)
        self._operator_loaded_at = self._mono_clock()
        if self._operator_lookup_failures:
            logger.info("operator_lookup_recovered failures=%d", self._operator_lookup_failures)
            self._operator_lookup_failures = 0
        return True

    def update_config(self, new_config: AppConfig) -> None:
        """Update cached config reference after a `/setup` change."""
        self._config = mask_config_for_intents(new_config, self.intents)

    async def _on_app_command_error(
        self,
        interaction: discord.Interaction,
        error: app_commands.AppCommandError,
    ) -> None:
        logger.error("slash_command_error error=%s", type(error).__name__)
        try:
            if not interaction.response.is_done():
                await interaction.response.send_message(
                    "Setup command failed; check watcher logs.",
                    ephemeral=True,
                    allowed_mentions=discord.AllowedMentions.none(),
                )
            else:
                await interaction.followup.send(
                    "Setup command failed; check watcher logs.",
                    ephemeral=True,
                    allowed_mentions=discord.AllowedMentions.none(),
                )
        except Exception:
            return

    def _enqueue_setup_alert(self, *, guild: discord.Guild, actor_id: str, summary: str) -> None:
        if self._enqueue_audit_alert is None:
            return
        # Enqueue BEFORE swapping destinations/min_severity so a change that disables
        # destinations or raises min_severity still alerts the pre-change destinations.
        self._enqueue_audit_alert(
            Alert(
                severity=Severity.LOW,
                title=f"Watcher setup updated in {guild.name}",
                lines=(
                    f"Updated by server owner ({actor_id}).",
                    summary,
                ),
                mention=False,
                bypass_min_severity=True,
            )
        )

    async def apply_setup_change(
        self,
        *,
        guild: discord.Guild,
        actor_id: str,
        new_config: AppConfig,
        summary: str,
    ) -> None:
        """Emit an un-suppressible audit trail alert before applying hot-reloaded config."""
        async with self.apply_lock:
            logger.info("setup_updated server=%s actor=%s", guild.id, actor_id)
            if self._setup_controller is not None:
                new_config = self._setup_controller.current_config()
            new_config = mask_config_for_intents(new_config, self.intents)
            self._enqueue_setup_alert(guild=guild, actor_id=actor_id, summary=summary)
            self._config = new_config
            if self._on_config_updated is not None:
                await self._on_config_updated(new_config)

    async def apply_setup_mutation(
        self,
        *,
        guild: discord.Guild,
        actor_id: str,
        mutate: Callable[[SetupController], tuple[AppConfig, str]],
    ) -> str:
        """Commit a `/setup` mutation and its audit alert atomically, then hot-reload.

        A failed mutation or audit write rolls back the transaction before anything is
        reloaded. If the running hot reload fails after commit, restore the saved state,
        remove the audit alert written for it, and restore the previous running config.
        If the saved state can't be restored either, the change stands: say so, and leave
        applying it to the retry after the next poll.
        What was saved meanwhile by something else, such as turning off a server that lost its
        trust, is kept.
        """
        controller = self._setup_controller
        if controller is None:
            raise RuntimeError("Setup is unavailable in YAML config mode")
        async with self.apply_lock:
            # The server may have been handed over while this waited for its turn.
            owner_id = str(guild.owner_id) if guild.owner_id is not None else None
            if not is_server_owner(actor_id, owner_id) or not self.is_trusted_guild(
                str(guild.id), owner_id
            ):
                raise PermissionError("not the owner of a trusted server any more")
            logger.info("setup_updated server=%s actor=%s", guild.id, actor_id)
            old_config = self._config
            saved_snapshot = controller.snapshot_state()
            outbox_before = controller.max_audit_outbox_id()
            with controller.transaction():
                new_config, summary = mutate(controller)
                new_config = mask_config_for_intents(new_config, self.intents)
                self._enqueue_setup_alert(guild=guild, actor_id=actor_id, summary=summary)
            outbox_through = controller.max_audit_outbox_id()
            changed_snapshot = controller.snapshot_state()
            try:
                self._config = new_config
                if self._on_config_updated is not None:
                    await self._on_config_updated(new_config)
            except BaseException as exc:
                try:
                    controller.rollback_state(
                        saved_snapshot,
                        changed_snapshot,
                        outbox_after=outbox_before,
                        outbox_through=outbox_through,
                    )
                except Exception as rollback_exc:
                    logger.warning(
                        "setup_apply_failed server=%s error=%s rollback_error=%s retry=next_poll",
                        guild.id,
                        type(exc).__name__,
                        type(rollback_exc).__name__,
                    )
                    if isinstance(exc, Exception):
                        return f"{SETUP_NOT_ACTIVE_YET}\n{summary}"
                    raise exc from None
                self._config = old_config
                # If this fails too, the saved settings are applied after the next poll.
                with contextlib.suppress(Exception):
                    await self._apply_config(
                        mask_config_for_intents(controller.current_config(), self.intents)
                    )
                raise
            return summary

    def trigger_setup_test_alerts(self) -> str:
        """Queue `[TEST]` sample alerts and return a short ephemeral status message."""
        if self._enqueue_test_alerts is None:
            return "Test alert delivery is not available in this mode."
        now = time.monotonic()
        last = self._last_test_alerts_at
        if last is not None and now - last < TEST_ALERTS_COOLDOWN_SECONDS:
            wait = int(TEST_ALERTS_COOLDOWN_SECONDS - (now - last)) + 1
            return f"Test alerts were sent a moment ago. Try again in {wait} s."
        sample_count, dest_count = self._enqueue_test_alerts()
        if dest_count:
            self._last_test_alerts_at = now
        if dest_count == 0:
            return (
                "No alert destinations are active yet. Add a DM user via "
                "`/setup alerts dm_add:@you` or set `SLACK_WEBHOOK_URL` / "
                "`TELEGRAM_BOT_TOKEN` / `DISCORD_ALERT_WEBHOOK` in your host environment."
            )
        return (
            f"Queued {sample_count} `[TEST]` sample alert(s) (no pings) to "
            f"{dest_count} destination(s)."
        )

    async def discover_joined_guilds_for_setup(
        self,
        *,
        skip_server_ids: Collection[str] = (),
    ) -> list[tuple[str, str | None, tuple[str, ...]]]:
        """Detect preset security bots in newly seen joined guilds for Zero-YAML auto-enroll.

        A server whose scan fails is left out, and enrolled after a later poll instead.
        """
        skip = set(skip_server_ids)
        found: list[tuple[discord.Guild, tuple[str, ...]]] = []
        for guild in self.guilds:
            sid = str(guild.id)
            if guild.unavailable or sid in skip:
                continue
            owner_id = str(guild.owner_id) if guild.owner_id is not None else None
            if not self.is_trusted_guild(sid, owner_id):
                continue
            try:
                preset_bots, _ = await _detect_guild_bots(guild, self.watcher_user_id)
            except Exception as exc:
                self._note_enroll_failure(guild.id, exc)
                continue
            preset_keys = tuple(b.preset_key for b in preset_bots if b.preset_key is not None)
            found.append((guild, preset_keys))
        # The owners as they are now: a server may have been handed over during the scans.
        return [
            (str(g.id), str(g.owner_id) if g.owner_id is not None else None, keys)
            for g, keys in found
        ]

    async def _sync_setup_commands_for_guild(self, guild: discord.Guild) -> None:
        if guild.id in self._synced_guild_ids or guild.id in self._syncing_guild_ids:
            return
        raw_owner = getattr(guild, "owner_id", None)
        owner_id = str(raw_owner) if raw_owner is not None else None
        if not self.is_trusted_guild(str(guild.id), owner_id):
            return
        self._syncing_guild_ids.add(guild.id)
        try:
            self.tree.copy_global_to(guild=guild)
            async with asyncio.timeout(COMMAND_SYNC_TIMEOUT_SECONDS):  # polls wait for this
                await self.tree.sync(guild=guild)
            self._synced_guild_ids.add(guild.id)
            if self._sync_failures.pop(guild.id, None) is not None:
                logger.info("slash_command_sync_recovered server=%s", guild.id)
        except Exception as exc:
            failures = self._sync_failures.get(guild.id, (0, 0.0))[0] + 1
            delay = min(
                COMMAND_SYNC_RETRY_INITIAL_SECONDS * (2 ** min(failures - 1, 4)),
                COMMAND_SYNC_RETRY_MAX_SECONDS,
            )
            self._sync_failures[guild.id] = (failures, self._mono_clock() + delay)
            # Warn once per outage; the retries that follow log at debug.
            log = logger.warning if failures == 1 else logger.debug
            log(
                "slash_command_sync_failed server=%s error=%s",
                guild.id,
                type(exc).__name__,
            )
        finally:
            self._syncing_guild_ids.discard(guild.id)

    @property
    def watcher_user_id(self) -> str:
        return str(self.user.id) if self.user is not None else ""

    def is_connected(self) -> bool:
        ws = getattr(self, "ws", None)
        ws_open = bool(ws is not None and getattr(ws, "open", False))
        return self.is_ready() and not self.is_closed() and self._gateway_connected and ws_open

    def get_guild(self, server_id: str) -> GuildSnapshot | None:  # type: ignore[override]
        guild = super().get_guild(int(server_id))
        if guild is None:
            return None
        role_perms = {str(r.id): r.permissions.value for r in guild.roles}
        return GuildSnapshot(
            guild_id=str(guild.id),
            name=guild.name,
            available=not guild.unavailable,
            # @everyone's role ID is always the guild ID; unavailable guilds carry no roles.
            everyone_role_id=str(guild.id),
            role_permissions=role_perms,
            channels=_convert_channel_snapshots(
                str(guild.id), guild.channels, self._hidden_channel_ids
            ),
            bot_by_role={
                str(r.id): str(r.tags.bot_id) for r in guild.roles if r.tags and r.tags.bot_id
            },
        )

    def role(self, server_id: str, role_id: str) -> RoleSnapshot | None:
        """One role only, for the same reason as guild_name()."""
        guild = super().get_guild(int(server_id))
        role = None if guild is None else guild.get_role(int(role_id))
        if role is None:
            return None
        bot_id = role.tags.bot_id if role.tags else None
        return RoleSnapshot(role.permissions.value, str(bot_id) if bot_id else None)

    def guild_name(self, server_id: str) -> str | None:
        """Name only: get_guild() converts every role and channel overwrite of the server."""
        guild = super().get_guild(int(server_id))
        return None if guild is None else guild.name

    def channel_name(self, server_id: str, channel_id: str) -> str | None:
        guild = super().get_guild(int(server_id))
        channel = None if guild is None else guild.get_channel(int(channel_id))
        if channel is None or channel.id in self._hidden_channel_ids:
            return None
        return channel.name

    async def shared_guild_ids_for_user(self, user_id: str) -> set[str]:
        """Return cached guild IDs where `user_id` is a member (checks unwatched guilds first)."""
        shared: set[str] = set()
        uid = int(user_id)
        watched_ids = {s.id for s in self._config.servers}
        ordered_guilds = sorted(self.guilds, key=lambda g: str(g.id) in watched_ids)
        for guild in ordered_guilds:
            if guild.unavailable:
                continue
            try:
                await guild.fetch_member(uid)
            except (discord.NotFound, discord.Forbidden):
                continue
            except discord.HTTPException as exc:
                logger.warning(
                    "dm_shared_guild_check server=%s status=%d",
                    guild.id,
                    exc.status,
                )
                continue
            except (aiohttp.ClientError, TimeoutError, OSError) as exc:
                logger.warning(
                    "dm_shared_guild_check server=%s error=%s",
                    guild.id,
                    type(exc).__name__,
                )
                continue
            gid = str(guild.id)
            shared.add(gid)
            if gid not in watched_ids:
                break
        return shared

    async def fetch_self_member(self, server_id: str) -> SelfMemberSnapshot:
        guild = super().get_guild(int(server_id))
        if guild is None or self.user is None:
            raise RuntimeError("guild or bot user unavailable")
        me = await guild.fetch_member(self.user.id)
        return SelfMemberSnapshot(
            user_id=str(me.id),
            role_ids=_extract_raw_role_ids(me, str(guild.id)),
            is_owner=(guild.owner_id == me.id),
        )

    async def query_members_with_presences(
        self, server_id: str, user_ids: Sequence[str]
    ) -> dict[str, PresenceState]:
        guild = super().get_guild(int(server_id))
        if guild is None or guild.unavailable:
            raise RuntimeError("guild unavailable")
        int_ids = [int(uid) for uid in user_ids]
        if not int_ids:
            return {}
        result: dict[str, PresenceState] = {}
        for start in range(0, len(int_ids), QUERY_MEMBERS_BATCH_SIZE):
            batch = int_ids[start : start + QUERY_MEMBERS_BATCH_SIZE]
            members = await guild.query_members(
                user_ids=batch,
                limit=len(batch),
                presences=True,
                cache=False,
            )
            for mem in members:
                status = getattr(mem, "status", discord.Status.offline)
                result[str(mem.id)] = (
                    PresenceState.OFFLINE
                    if status in {discord.Status.offline, discord.Status.invisible}
                    else PresenceState.ONLINE
                )
        return result

    async def fetch_member(self, server_id: str, user_id: str) -> MemberLookupOutcome:
        guild = super().get_guild(int(server_id))
        if guild is None or guild.unavailable:
            return MemberLookupOutcome(status=MemberLookupStatus.ERROR, error="guild unavailable")
        try:
            mem = await guild.fetch_member(int(user_id))
        except discord.NotFound:
            return MemberLookupOutcome(status=MemberLookupStatus.NOT_FOUND)
        except discord.HTTPException as exc:
            return MemberLookupOutcome(status=MemberLookupStatus.ERROR, error=f"HTTP {exc.status}")
        except Exception as exc:
            return MemberLookupOutcome(status=MemberLookupStatus.ERROR, error=type(exc).__name__)
        return MemberLookupOutcome(
            status=MemberLookupStatus.FOUND, member=convert_member_details(mem)
        )

    async def fetch_user_name(self, user_id: str) -> str | None:
        """Look up a user's display name over REST (works after a kick/leave)."""
        try:
            user = await self.fetch_user(int(user_id))
        except discord.NotFound:
            return None
        except discord.HTTPException as exc:
            logger.warning("user_name_fetch server=global target=%s status=%d", user_id, exc.status)
            return None
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            logger.warning(
                "user_name_fetch server=global target=%s error=%s", user_id, type(exc).__name__
            )
            return None
        name = getattr(user, "display_name", "") or getattr(user, "name", "")
        return name if isinstance(name, str) and name else None

    async def fetch_audit_logs(
        self,
        server_id: str,
        *,
        after_id: str | None = None,
        after_time: dt.datetime | None = None,
        actions: Sequence[str] | None = None,
        limit: int = 50,
    ) -> list[AuditEntry]:
        guild = super().get_guild(int(server_id))
        if guild is None or guild.unavailable:
            raise RuntimeError("guild unavailable")

        action_arg: discord.AuditLogAction = discord.utils.MISSING
        if actions is not None and len(actions) == 1:
            reverse_map = {name: action for action, name in _WATCHED_AUDIT_ACTIONS.items()}
            found_action = reverse_map.get(actions[0])
            if found_action is not None:
                action_arg = found_action

        after_arg: discord.abc.Snowflake = discord.utils.MISSING
        if after_id is not None:
            after_arg = discord.Object(id=int(after_id))
        elif after_time is not None:
            after_arg = discord.Object(id=discord.utils.time_snowflake(after_time, high=True))

        results: list[AuditEntry] = []
        action_filter = None if actions is None else set(actions)
        include_other = actions is None
        bounded = after_arg is not discord.utils.MISSING

        def _keep(converted: AuditEntry | None) -> bool:
            """Add a wanted entry to the results; return whether they are full."""
            if converted is not None and (
                action_filter is None or converted.action in action_filter
            ):
                results.append(converted)
            return len(results) >= limit

        while True:
            try:
                async for raw_entry in guild.audit_logs(
                    # discord.py counts entries with no action type against `limit` but skips
                    # them, so after a bound read until `limit` are kept: a short list means
                    # the end.
                    limit=None if bounded else limit,
                    after=after_arg,
                    action=action_arg,
                    # Catch-up (an `after` bound) reads the oldest entries first, so a capped
                    # read never skips entries between the cursor and the ones returned.
                    oldest_first=bounded,
                ):
                    if _keep(convert_audit_entry(raw_entry, include_other=include_other)):
                        return results
                    if bounded:
                        after_arg = raw_entry
                return results
            except (discord.DiscordException, aiohttp.ClientError, TimeoutError, OSError):
                raise
            except Exception as exc:
                # discord.py can't build one of the page's entries, or what comes with them.
                # Read that page entry by entry, so the odd one doesn't take the rest with it.
                logger.warning(
                    "audit_page_unreadable server=%s error=%s", server_id, type(exc).__name__
                )
            page = await self.http.get_audit_logs(
                guild.id,
                limit=100,
                after=after_arg.id if bounded else None,
                action_type=None if action_arg is discord.utils.MISSING else action_arg.value,
            )
            if not bounded:
                results.clear()  # a short read, done again from the newest entry
            raw_page = page["audit_log_entries"]
            for raw in raw_page:
                if _keep(_convert_raw_audit_entry(guild, raw, include_other=include_other)):
                    return results
            if not bounded or not raw_page:
                return results
            after_arg = discord.Object(id=int(raw_page[-1]["id"]))

    async def fetch_channel_history_first_read(
        self,
        server_id: str,
        channel_id: str,
        *,
        now: dt.datetime,
    ) -> list[ChannelMessage]:
        guild = super().get_guild(int(server_id))
        if guild is None or guild.unavailable:
            raise RuntimeError("guild unavailable")
        channel = guild.get_channel(int(channel_id))
        if not isinstance(channel, discord.TextChannel):
            raise RuntimeError("channel not text or announcement")
        collected: list[ChannelMessage] = []
        async for raw_msg in channel.history(limit=None, oldest_first=False):
            converted = convert_discord_message(raw_msg)
            collected.append(converted)
            if not should_continue_first_read(len(collected), converted.created_at, now=now):
                break
        return collected

    async def fetch_channel_messages_after(
        self,
        server_id: str,
        channel_id: str,
        *,
        after_id: str,
    ) -> list[ChannelMessage]:
        guild = super().get_guild(int(server_id))
        if guild is None or guild.unavailable:
            raise RuntimeError("guild unavailable")
        channel = guild.get_channel(int(channel_id))
        if not isinstance(channel, discord.TextChannel):
            raise RuntimeError("channel not text or announcement")
        after_obj = discord.Object(id=int(after_id)) if int(after_id) > 0 else None
        collected: list[ChannelMessage] = []
        async for raw_msg in channel.history(limit=None, after=after_obj, oldest_first=True):
            collected.append(convert_discord_message(raw_msg))
            if len(collected) >= SWEEP_MAX_MESSAGES:
                break
        return collected

    async def send_dm(
        self, user_id: str, content: str, allowed_mentions: dict[str, list[str]]
    ) -> None:
        """Send a Discord DM with mentions strictly disabled, raising DmSendError on failure."""
        _ = allowed_mentions
        await _send_discord_dm(self, user_id=user_id, content=content)

    async def on_error(self, event_method: str, /, *args: object, **kwargs: object) -> None:
        """Log only event name and exception class name (never exception text or secrets)."""
        _ = (args, kwargs)
        import sys

        exc_type = sys.exc_info()[0]
        err_name = exc_type.__name__ if exc_type is not None else "UnknownError"
        logger.error("discord_event_error event=%s error=%s", event_method, err_name)

    async def on_ready(self) -> None:
        self._gateway_connected = True
        _note_gateway_state_change(self.runtime)
        logger.info("gateway_ready user_id=%s guilds=%d", self.watcher_user_id, len(self.guilds))
        if self._setup_controller is not None and (
            not self.operator_ids or self._operator_team_refresh_due()
        ):
            await self._lookup_operators()
        if self.runtime is not None:
            self.runtime.mark_catchup_pending()
        if not self._ready_once and self._on_ready_callback is not None:
            try:
                await self._on_ready_callback(self)
                self._ready_once = True
            except Exception as exc:
                logger.error("on_ready_callback_failed error=%s", type(exc).__name__)
        for guild in self.guilds:
            if not guild.unavailable:
                await self._sync_setup_commands_for_guild(guild)
        # Before the catch-up: no event says which servers changed hands during a disconnect.
        await self._check_owners()
        if self.runtime is not None:
            for srv in self._config.servers:
                await self.runtime.run_audit_catchup(srv.id)
            self.runtime.trigger_poll()

    async def on_guild_join(self, guild: discord.Guild) -> None:
        if self.runtime is not None:
            self.runtime.forget_enroll_failure(str(guild.id))  # from an earlier stay
        await self._sync_setup_commands_for_guild(guild)
        await self._auto_enroll_guild(guild)
        sid = str(guild.id)
        if self.runtime is not None and any(s.id == sid for s in self._config.servers):
            self.runtime.mark_catchup_pending((sid,))
            await self.runtime.run_audit_catchup(sid)

    async def _auto_enroll_guild(self, guild: discord.Guild) -> None:
        ctrl = self._setup_controller
        sid = str(guild.id)
        if ctrl is not None and not ctrl.has_guild_setup(sid):
            owner_id = str(guild.owner_id) if guild.owner_id is not None else None
            if not self.is_trusted_guild(sid, owner_id):
                return
            try:
                preset_bots, _ = await _detect_guild_bots(guild, self.watcher_user_id)
                preset_keys = tuple(b.preset_key for b in preset_bots if b.preset_key is not None)
                # Not while a `/setup` change may still be undone: that restores all settings.
                async with self.apply_lock:
                    new_cfg, enrolled = ctrl.auto_enroll_guild(
                        sid,
                        # Asked again: the server may have been handed over since the scan began.
                        owner_id=str(guild.owner_id) if guild.owner_id is not None else None,
                        operator_ids=self.operator_ids,
                        detected_presets=preset_keys,
                    )
                    self._enroll_retry_ids.discard(guild.id)
                    if enrolled:
                        logger.info(
                            "guild_auto_enrolled server=%s presets=%d", guild.id, len(preset_keys)
                        )
                        new_cfg = mask_config_for_intents(new_cfg, self.intents)
                        self._config = new_cfg
                        if self._on_config_updated is not None:
                            await self._on_config_updated(new_cfg)
                if enrolled and self.runtime is not None:
                    await self.runtime.run_audit_catchup(sid)
            except Exception as exc:
                self._note_enroll_failure(guild.id, exc)

    def _note_enroll_failure(self, guild_id: int, exc: Exception) -> None:
        """Have it tried again after each poll. Warn once per outage; the retries log at debug."""
        log = logger.debug if guild_id in self._enroll_retry_ids else logger.warning
        log(
            "guild_auto_enroll_failed server=%s error=%s retry=next_poll",
            guild_id,
            type(exc).__name__,
        )
        self._enroll_retry_ids.add(guild_id)
        if self.runtime is not None:
            self.runtime.note_enroll_failure(str(guild_id))

    async def on_guild_update(self, before: discord.Guild, after: discord.Guild) -> None:
        if before.owner_id == after.owner_id or self._setup_controller is None:
            return
        sid = str(after.id)
        new_owner = str(after.owner_id) if after.owner_id is not None else None
        if self.is_trusted_guild(sid, new_owner):
            await self._sync_setup_commands_for_guild(after)
            return
        if self.operator_lookup_pending:
            return
        self._forget_command_sync(after.id)
        await self.stop_watching_untrusted_servers()
        await self._sync_setup_commands_for_guild(after)  # if that found the owner to be trusted

    async def on_guild_channel_update(
        self, before: discord.abc.GuildChannel, after: discord.abc.GuildChannel
    ) -> None:
        if self.runtime is not None and before.overwrites != after.overwrites:
            self.runtime.clear_readable_channels(str(after.guild.id), channel_id=str(after.id))

    # Discord sends no messages for a channel the watcher can't view, so after a permission
    # change live messages wait for a sweep: some may have been posted unseen.
    async def on_guild_role_update(self, before: discord.Role, after: discord.Role) -> None:
        if self.runtime is not None and before.permissions != after.permissions:
            self.runtime.clear_readable_channels(str(after.guild.id))

    async def on_guild_role_delete(self, role: discord.Role) -> None:
        if self.runtime is not None:
            self.runtime.clear_readable_channels(str(role.guild.id))

    async def on_member_update(self, before: discord.Member, after: discord.Member) -> None:
        # Without the Server Members intent, Discord sends this only for the watcher itself.
        if self.runtime is not None and before.roles != after.roles:
            self.runtime.clear_readable_channels(str(after.guild.id))

    async def on_resumed(self) -> None:
        self._gateway_connected = True
        logger.info("gateway_resumed user_id=%s", self.watcher_user_id)
        _note_gateway_state_change(self.runtime)
        if self.runtime is not None:
            self.runtime.mark_catchup_pending()
            for srv in self._config.servers:
                await self.runtime.run_audit_catchup(srv.id)
            self.runtime.trigger_poll()

    async def on_disconnect(self) -> None:
        self._gateway_connected = False
        if self.runtime is not None:
            self.runtime.clear_readable_channels()
            self.runtime.mark_catchup_pending()
        _note_gateway_state_change(self.runtime)
        logger.warning("gateway_disconnected")

    async def on_guild_unavailable(self, guild: discord.Guild) -> None:
        if self.runtime is not None:
            self.runtime.clear_readable_channels(str(guild.id))
            self.runtime.mark_catchup_pending((str(guild.id),))
        _note_gateway_state_change(self.runtime)

    async def on_guild_available(self, guild: discord.Guild) -> None:
        if self.runtime is not None:
            self.runtime.mark_catchup_pending((str(guild.id),))
        _note_gateway_state_change(self.runtime)
        if self._gateway_connected:  # while connecting, on_ready does this for every server
            await self._check_owners()
            if self.runtime is not None and (
                self.operator_lookup_pending or not self._has_untrusted_owner(str(guild.id))
            ):
                await self.runtime.handle_guild_available(str(guild.id))
            await self._sync_setup_commands_for_guild(guild)
            await self._auto_enroll_guild(guild)

    async def on_guild_remove(self, guild: discord.Guild) -> None:
        self._forget_command_sync(guild.id)
        if self.runtime is not None:
            self.runtime.forget_enroll_failure(str(guild.id))
            await self.runtime.handle_guild_remove(str(guild.id), server_name=guild.name)

    async def on_audit_log_entry_create(self, entry: discord.AuditLogEntry) -> None:
        if self.runtime is None:
            return
        converted = convert_audit_entry(entry, include_other=True)
        if converted is None:
            return
        server_id = str(entry.guild.id)

        async def _enrich(live: AuditEntry) -> AuditEntry:
            # Live integration_delete omits Discord's REST integrations sideload; fetch via REST.
            if (
                live.action != "integration_delete"
                or live.application_id is not None
                or live.account_id is not None
            ):
                return live
            recent = await self.fetch_audit_logs(
                server_id,
                actions=("integration_delete",),
                limit=5,
            )
            for candidate in recent:
                if candidate.entry_id == live.entry_id:
                    return candidate
            # Without its details the entry matches no watched bot and would count as
            # handled. Fail it instead (as a failed read does): catch-up reads it in full.
            raise LookupError("integration_delete details not read")

        await self.runtime.handle_audit_log_entry(server_id, converted, enrich=_enrich)

    async def on_message(self, message: discord.Message) -> None:
        if self.runtime is None or message.guild is None:
            return
        await self.runtime.handle_live_message(convert_discord_message(message))


def map_discord_fatal_error(exc: BaseException) -> str | None:
    """Return canonical fatal reason for token/intent refusal exceptions, else None."""
    if isinstance(exc, discord.LoginFailure):
        return "token_rejected"
    if isinstance(exc, discord.PrivilegedIntentsRequired):
        return "privileged_intent_refused"
    if isinstance(exc, discord.ConnectionClosed):
        if exc.code == 4004:
            return "token_rejected"
        if exc.code == 4014:
            return "privileged_intent_refused"
    return None


class DiscordAuthError(RuntimeError):
    """Raised when Discord rejects the configured bot token during REST commands."""


@dataclass(frozen=True, slots=True)
class BotAccountStatus:
    """REST verification result for a configured watched bot user ID."""

    user_id: str
    found: bool
    is_bot: bool
    username: str = ""
    check_error: str = ""


@dataclass(frozen=True, slots=True)
class GuildCheckInfo:
    """REST permission and channel readiness check for one configured server."""

    guild_id: str
    name: str
    present: bool
    has_audit_log: bool
    unreadable_channels: tuple[tuple[str, str], ...]
    watched_channel_count: int
    invalid_included_channels: tuple[str, ...] = ()
    error: str = ""


@dataclass(frozen=True, slots=True)
class LiveCheckReport:
    """Aggregate Discord REST inspection result used by `community-watcher check`."""

    application_id: str
    presence_intent_enabled: bool
    guilds: tuple[GuildCheckInfo, ...]
    watched_bots: tuple[BotAccountStatus, ...]
    shared_guilds_by_user: dict[str, set[str]]


@dataclass(frozen=True, slots=True)
class DiscoveredBot:
    """Bot found in a Discord server during `discover`."""

    user_id: str
    name: str
    preset_key: str | None


@dataclass(frozen=True, slots=True)
class DiscoveredGuild:
    """Guild metadata, bots, and automatic watched channels found during `discover`."""

    guild_id: str
    name: str
    owner_id: str | None
    preset_bots: tuple[DiscoveredBot, ...]
    other_bots: tuple[DiscoveredBot, ...]
    auto_channels: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class DiscoveryReport:
    """Aggregate REST discovery result used by `community-watcher discover`."""

    application_id: str
    owner_id: str | None
    guilds: tuple[DiscoveredGuild, ...]


async def _login_rest_client(token: str) -> discord.Client:
    """Log into Discord REST only (no gateway connection, Intents.none())."""
    client = discord.Client(
        intents=discord.Intents.none(),
        member_cache_flags=discord.MemberCacheFlags.none(),
        chunk_guilds_at_startup=False,
        max_messages=None,
    )
    try:
        await client.login(token)
    except discord.LoginFailure:
        await client.close()
        raise DiscordAuthError("Discord rejected the configured bot token") from None
    except discord.HTTPException as exc:
        await client.close()
        if exc.status == 401:
            raise DiscordAuthError("Discord rejected the configured bot token") from None
        raise RuntimeError(f"Discord API error (HTTP {exc.status})") from None
    except Exception as exc:
        await client.close()
        raise RuntimeError(f"Discord REST connection failed ({type(exc).__name__})") from None
    return client


async def inspect_live_check(config: AppConfig) -> LiveCheckReport:
    """Inspect intents, per-server permissions, watched bots, and DM guilds over Discord REST."""
    client = await _login_rest_client(config.discord_token.get_secret_value())
    try:
        app_info = await client.application_info()
        presence_enabled = bool(
            app_info.flags.gateway_presence or app_info.flags.gateway_presence_limited
        )
        watcher_uid = client.user.id if client.user is not None else 0

        bot_guilds: list[discord.Guild] = [g async for g in client.fetch_guilds(limit=None)]
        bot_guild_map: dict[str, discord.Guild] = {str(g.id): g for g in bot_guilds}

        guild_reports: list[GuildCheckInfo] = []
        for srv in config.servers:
            if srv.id not in bot_guild_map:
                guild_reports.append(
                    GuildCheckInfo(
                        guild_id=srv.id,
                        name=srv.id,
                        present=False,
                        has_audit_log=False,
                        unreadable_channels=(),
                        watched_channel_count=0,
                        error="watcher bot is not in this server",
                    )
                )
                continue
            try:
                full_guild = await client.fetch_guild(int(srv.id))
                raw_channels = (
                    await full_guild.fetch_channels() if config.modules.channel_watch else ()
                )
                me = await full_guild.fetch_member(watcher_uid)
            except discord.HTTPException as exc:
                guild_reports.append(
                    GuildCheckInfo(
                        guild_id=srv.id,
                        name=bot_guild_map[srv.id].name,
                        present=False,
                        has_audit_log=False,
                        unreadable_channels=(),
                        watched_channel_count=0,
                        error=f"Discord API error (HTTP {exc.status})",
                    )
                )
                continue

            everyone_id = str(full_guild.id)
            role_perms = {str(r.id): r.permissions.value for r in full_guild.roles}
            watcher_roles = _extract_raw_role_ids(me, everyone_id)
            is_owner = full_guild.owner_id == me.id
            has_audit = watcher_has_audit_log(
                role_permissions=role_perms,
                everyone_role_id=everyone_id,
                watcher_role_ids=watcher_roles,
                is_owner=is_owner,
            )
            unreadable: tuple[tuple[str, str], ...] = ()
            invalid_included: tuple[str, ...] = ()
            watched_channel_count = 0
            if config.modules.channel_watch:
                ch_snaps = _convert_channel_snapshots(everyone_id, raw_channels)
                everyone_perms = role_perms.get(everyone_id, 0)
                member_role_perms = (
                    role_perms.get(srv.channels.member_role)
                    if srv.channels.member_role is not None
                    else None
                )
                watched_res = compute_watched_channels(
                    ch_snaps,
                    everyone_role_id=everyone_id,
                    everyone_permissions=everyone_perms,
                    member_role_permissions=member_role_perms,
                    config=srv.channels,
                )
                watched_chs = watched_res.watched
                invalid_included = watched_res.invalid_included
                watched_channel_count = len(watched_chs)
                unreadable = tuple(
                    (ch.channel_id, ch.name)
                    for ch in watched_chs
                    if not watcher_can_read_channel(
                        ch,
                        role_permissions=role_perms,
                        everyone_role_id=everyone_id,
                        watcher_user_id=str(me.id),
                        watcher_role_ids=watcher_roles,
                        is_owner=is_owner,
                    )
                )
            guild_reports.append(
                GuildCheckInfo(
                    guild_id=srv.id,
                    name=full_guild.name,
                    present=True,
                    has_audit_log=has_audit,
                    unreadable_channels=unreadable,
                    watched_channel_count=watched_channel_count,
                    invalid_included_channels=invalid_included,
                )
            )

        watched_bot_statuses: list[BotAccountStatus] = []
        seen_bot_ids: set[str] = set()
        for srv in config.servers:
            for bot in srv.bots:
                if bot.user_id in seen_bot_ids:
                    continue
                seen_bot_ids.add(bot.user_id)
                try:
                    user = await client.fetch_user(int(bot.user_id))
                except discord.NotFound:
                    watched_bot_statuses.append(
                        BotAccountStatus(user_id=bot.user_id, found=False, is_bot=False)
                    )
                except discord.HTTPException as exc:
                    watched_bot_statuses.append(
                        BotAccountStatus(
                            user_id=bot.user_id,
                            found=False,
                            is_bot=False,
                            check_error=f"HTTP {exc.status}",
                        )
                    )
                else:
                    watched_bot_statuses.append(
                        BotAccountStatus(
                            user_id=bot.user_id,
                            found=True,
                            is_bot=bool(user.bot),
                            username=user.name,
                        )
                    )

        watched_ids = {s.id for s in config.servers}
        dm_users: list[str] = []
        seen_dm_users: set[str] = set()
        for dest in config.alerts:
            if isinstance(dest, DiscordDmAlertConfig):
                for uid in dest.users:
                    if uid not in seen_dm_users:
                        seen_dm_users.add(uid)
                        dm_users.append(uid)

        # Check unwatched guilds first so we stop as soon as a safe shared guild is confirmed.
        ordered_guilds = sorted(bot_guilds, key=lambda g: str(g.id) in watched_ids)
        shared_by_user: dict[str, set[str]] = {}
        for uid in dm_users:
            shared: set[str] = set()
            for guild in ordered_guilds:
                try:
                    await guild.fetch_member(int(uid))
                except (discord.NotFound, discord.Forbidden, discord.HTTPException):
                    continue
                gid = str(guild.id)
                shared.add(gid)
                if gid not in watched_ids:
                    break
            shared_by_user[uid] = shared

        return LiveCheckReport(
            application_id=str(app_info.id),
            presence_intent_enabled=presence_enabled,
            guilds=tuple(guild_reports),
            watched_bots=tuple(watched_bot_statuses),
            shared_guilds_by_user=shared_by_user,
        )
    finally:
        await client.close()


async def inspect_for_discover(token: str) -> DiscoveryReport:
    """Discover servers, preset/other bots, and automatic channels over REST (no Members intent)."""
    client = await _login_rest_client(token)
    try:
        app_info = await client.application_info()
        team = getattr(app_info, "team", None)
        team_owner_id = getattr(team, "owner_id", None) if team is not None else None
        raw_owner = getattr(app_info, "owner", None)
        if team_owner_id is not None:
            app_owner_id: str | None = str(team_owner_id)
        elif raw_owner is not None:
            app_owner_id = str(raw_owner.id)
        else:
            app_owner_id = None
        watcher_uid = str(client.user.id) if client.user is not None else ""

        discovered_guilds: list[DiscoveredGuild] = []
        async for partial_guild in client.fetch_guilds(limit=None):
            try:
                full_guild = await client.fetch_guild(partial_guild.id)
                raw_channels = await full_guild.fetch_channels()
                found_presets, found_others = await _detect_guild_bots(full_guild, watcher_uid)
            except discord.HTTPException as exc:
                logger.warning(
                    "discover_guild_failed server=%s status=%d", partial_guild.id, exc.status
                )
                continue

            guild_id = str(full_guild.id)
            ch_snaps = _convert_channel_snapshots(guild_id, raw_channels)
            role_perms = {str(r.id): r.permissions.value for r in full_guild.roles}
            auto_res = compute_watched_channels(
                ch_snaps,
                everyone_role_id=guild_id,
                everyone_permissions=role_perms.get(guild_id, 0),
                member_role_permissions=None,
                config=ChannelWatchConfig(auto=True),
            )
            auto_pairs: tuple[tuple[str, str], ...] = tuple(
                sorted(
                    ((ch.channel_id, ch.name) for ch in auto_res.watched),
                    key=lambda pair: (pair[1], pair[0]),
                )
            )
            owner_id = str(full_guild.owner_id) if full_guild.owner_id is not None else None
            discovered_guilds.append(
                DiscoveredGuild(
                    guild_id=guild_id,
                    name=full_guild.name,
                    owner_id=owner_id,
                    preset_bots=found_presets,
                    other_bots=found_others,
                    auto_channels=auto_pairs,
                )
            )

        discovered_guilds.sort(key=lambda g: g.guild_id)
        return DiscoveryReport(
            application_id=str(app_info.id),
            owner_id=app_owner_id,
            guilds=tuple(discovered_guilds),
        )
    finally:
        await client.close()


class RestDmTransport:
    """REST-only Discord DM sender context manager (used by `test-alerts` without gateway)."""

    def __init__(self, token: str) -> None:
        self._token = token
        self._client: discord.Client | None = None

    async def __aenter__(self) -> RestDmTransport:
        self._client = await _login_rest_client(self._token)
        return self

    async def __aexit__(self, *_exc: object) -> None:
        if self._client is not None:
            await self._client.close()
            self._client = None

    async def send_dm(
        self,
        user_id: str,
        content: str,
        allowed_mentions: dict[str, list[str]],
    ) -> None:
        _ = allowed_mentions
        await _send_discord_dm(self._client, user_id=user_id, content=content)

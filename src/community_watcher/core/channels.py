"""Channel watch core: automatic channel set, sender keys, watermark, and per-channel locking."""

from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import weakref
from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Literal

from community_watcher.config import ChannelWatchConfig
from community_watcher.core.grading import ADMINISTRATOR_BIT
from community_watcher.store import Store

# Discord permission bits verified against discord.Permissions in tests
VIEW_AUDIT_LOG_BIT = 1 << 7  # 128
VIEW_CHANNEL_BIT = 1 << 10  # 1024
SEND_MESSAGES_BIT = 1 << 11  # 2048
READ_MESSAGE_HISTORY_BIT = 1 << 16  # 65536

FIRST_READ_LOOKBACK = dt.timedelta(days=183)
FIRST_READ_MIN_MESSAGES = 50
FIRST_READ_MAX_MESSAGES = 5_000
FIRST_READ_CHECK_WINDOW = dt.timedelta(hours=24)
SWEEP_MAX_MESSAGES = 5_000


class ChannelKind(Enum):
    """Discord channel categories relevant to channel watch."""

    TEXT = 0
    ANNOUNCEMENT = 5
    OTHER = -1


class MessageKind(Enum):
    """Discord message types: only the first four count toward sender checks."""

    DEFAULT = "default"
    REPLY = "reply"
    CHAT_INPUT_COMMAND = "chat_input_command"
    CONTEXT_MENU_COMMAND = "context_menu_command"
    OTHER = "other"


COUNTED_MESSAGE_KINDS = frozenset(
    {
        MessageKind.DEFAULT,
        MessageKind.REPLY,
        MessageKind.CHAT_INPUT_COMMAND,
        MessageKind.CONTEXT_MENU_COMMAND,
    }
)


class SenderKind(Enum):
    """Classification of a resolved message sender."""

    USER = "user"
    BOT = "bot"
    WEBHOOK = "webhook"
    INTERACTION_USER = "interaction_user"


@dataclass(frozen=True, slots=True)
class PermissionOverwrite:
    """Role or member permission overwrite on a channel."""

    target_id: str
    target_type: Literal["role", "member"]
    allow: int
    deny: int


@dataclass(frozen=True, slots=True)
class ChannelSnapshot:
    """Plain channel metadata (no Discord SDK types)."""

    channel_id: str
    server_id: str
    name: str
    kind: ChannelKind
    overwrites: tuple[PermissionOverwrite, ...] = ()
    last_message_id: str | None = None
    # The watcher can't view it. Discord then sends a stand-in: only its ID and kind are real.
    hidden: bool = False


@dataclass(frozen=True, slots=True)
class WatchedChannelsResult:
    """Resolved watched channels plus any explicitly included IDs that are missing or wrong type.

    `hidden_unknown` are the channels hidden from the watcher that weren't watched before: it
    can't tell whether they are announcement or read-only channels, or simply private ones.
    """

    watched: tuple[ChannelSnapshot, ...]
    invalid_included: tuple[str, ...]
    hidden_unknown: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ChannelCounts:
    """How many channels are watched, and what the watcher knows it can't see."""

    readable: int = 0
    unreadable: int = 0
    unchecked: int = 0
    hidden_unknown: int = 0

    def __add__(self, other: ChannelCounts) -> ChannelCounts:
        return ChannelCounts(
            self.readable + other.readable,
            self.unreadable + other.unreadable,
            self.unchecked + other.unchecked,
            self.hidden_unknown + other.hidden_unknown,
        )

    def gaps(self) -> tuple[str, ...]:
        """One sentence for each thing the number of readable channels leaves out."""
        lines: list[str] = []
        if self.unreadable:
            lines.append(f"Channels that should be watched but can't be read: {self.unreadable}.")
        if self.unchecked:
            lines.append(f"Channels to watch that aren't checked yet: {self.unchecked}.")
        if self.hidden_unknown:
            lines.append(
                f"Channels hidden from the watcher: {self.hidden_unknown}. It can't tell if any of "
                "them is an announcement or read-only channel. To watch one, give the watcher "
                "View Channel there."
            )
        return tuple(lines)


@dataclass(frozen=True, slots=True)
class ChannelMessage:
    """Minimal message metadata for channel watch (never stores content, embeds, or attachments)."""

    message_id: str
    channel_id: str
    server_id: str
    created_at: dt.datetime
    kind: MessageKind
    author_id: str
    author_is_bot: bool = False
    author_name: str = ""
    webhook_id: str | None = None
    webhook_name: str | None = None
    is_crosspost: bool = False
    interaction_user_id: str | None = None


@dataclass(frozen=True, slots=True)
class ResolvedSender:
    """Normalized sender identity for a counted message."""

    kind: SenderKind
    key: str
    user_id: str | None = None
    webhook_id: str | None = None
    via_bot_id: str | None = None


@dataclass(frozen=True, slots=True)
class UnusualSenderFinding:
    """Alert-worthy unusual poster detected during first read, sweep, or live check."""

    message: ChannelMessage
    sender: ResolvedSender
    found_on_first_read: bool


@dataclass(frozen=True, slots=True)
class FirstReadOutcome:
    """Result of the initial history read for a channel."""

    failed_empty_read: bool
    findings: tuple[UnusualSenderFinding, ...]


FindingsCommit = Callable[[tuple[UnusualSenderFinding, ...]], None]
PrepareFindings = Callable[
    [tuple[UnusualSenderFinding, ...]],
    Awaitable[FindingsCommit],
]


def resolve_sender(msg: ChannelMessage, *, watcher_user_id: str) -> ResolvedSender | None:
    """Compute the sender key for a message, or None if ignored per spec section 3."""
    if msg.author_id == watcher_user_id and msg.webhook_id is None:
        return None
    if msg.kind not in COUNTED_MESSAGE_KINDS:
        return None
    if msg.interaction_user_id is not None:
        if msg.interaction_user_id == watcher_user_id:
            return None
        return ResolvedSender(
            kind=SenderKind.INTERACTION_USER,
            key=f"user:{msg.interaction_user_id}",
            user_id=msg.interaction_user_id,
            via_bot_id=msg.author_id,
        )
    if msg.webhook_id is not None:
        return ResolvedSender(
            kind=SenderKind.WEBHOOK,
            key=f"webhook:{msg.webhook_id}",
            webhook_id=msg.webhook_id,
        )
    return ResolvedSender(
        kind=SenderKind.BOT if msg.author_is_bot else SenderKind.USER,
        key=f"user:{msg.author_id}",
        user_id=msg.author_id,
    )


def _member_role_channel_perms(
    channel: ChannelSnapshot,
    *,
    everyone_role_id: str,
    everyone_permissions: int,
    member_role_id: str | None,
    member_role_permissions: int | None,
) -> int:
    perms = everyone_permissions
    effective_member = member_role_id if member_role_id != everyone_role_id else None
    if effective_member is not None and member_role_permissions is not None:
        perms |= member_role_permissions
    if perms & ADMINISTRATOR_BIT:
        return perms | VIEW_CHANNEL_BIT | SEND_MESSAGES_BIT

    role_overwrites = {ow.target_id: ow for ow in channel.overwrites if ow.target_type == "role"}
    ev_ow = role_overwrites.get(everyone_role_id)
    if ev_ow is not None:
        perms = (perms & ~ev_ow.deny) | ev_ow.allow
    if effective_member is not None:
        mr_ow = role_overwrites.get(effective_member)
        if mr_ow is not None:
            perms = (perms & ~mr_ow.deny) | mr_ow.allow
    return perms


def compute_watched_channels(
    channels: Sequence[ChannelSnapshot],
    *,
    everyone_role_id: str,
    everyone_permissions: int,
    member_role_permissions: int | None,
    config: ChannelWatchConfig,
    watched_before: Collection[str] = (),
) -> WatchedChannelsResult:
    """Compute watched channels from the automatic set plus include/exclude overrides.

    A hidden channel stays in the automatic set if it is in `watched_before`.
    """
    by_id = {ch.channel_id: ch for ch in channels}
    exclude_set = set(config.exclude)
    selected_ids: set[str] = set()
    hidden_unknown: list[str] = []

    if config.auto:
        for ch in channels:
            if ch.channel_id in exclude_set:
                continue
            if ch.kind not in {ChannelKind.TEXT, ChannelKind.ANNOUNCEMENT}:
                continue
            if ch.hidden:
                if ch.channel_id in watched_before:
                    selected_ids.add(ch.channel_id)
                elif ch.channel_id not in config.include:
                    hidden_unknown.append(ch.channel_id)
                continue
            perms = _member_role_channel_perms(
                ch,
                everyone_role_id=everyone_role_id,
                everyone_permissions=everyone_permissions,
                member_role_id=config.member_role,
                member_role_permissions=member_role_permissions,
            )
            can_view = bool(perms & VIEW_CHANNEL_BIT)
            can_send = bool(perms & SEND_MESSAGES_BIT)
            if can_view and (
                ch.kind is ChannelKind.ANNOUNCEMENT
                or (ch.kind is ChannelKind.TEXT and not can_send)
            ):
                selected_ids.add(ch.channel_id)

    invalid_included: list[str] = []
    for inc_id in config.include:
        ch = by_id.get(inc_id)
        if ch is None or ch.kind not in {ChannelKind.TEXT, ChannelKind.ANNOUNCEMENT}:
            invalid_included.append(inc_id)
        else:
            selected_ids.add(inc_id)

    watched = tuple(ch for ch in channels if ch.channel_id in selected_ids)
    return WatchedChannelsResult(
        watched=watched,
        invalid_included=tuple(invalid_included),
        hidden_unknown=tuple(hidden_unknown),
    )


def watcher_has_audit_log(
    *,
    watcher_role_ids: Sequence[str],
    everyone_role_id: str,
    role_permissions: Mapping[str, int],
    is_owner: bool = False,
) -> bool:
    """Return True if the watcher's own roles grant View Audit Log (or Administrator/owner)."""
    if is_owner:
        return True
    combined = role_permissions.get(everyone_role_id, 0)
    for rid in watcher_role_ids:
        combined |= role_permissions.get(rid, 0)
    return bool(combined & (ADMINISTRATOR_BIT | VIEW_AUDIT_LOG_BIT))


def watcher_can_read_channel(
    channel: ChannelSnapshot,
    *,
    watcher_user_id: str,
    watcher_role_ids: Sequence[str],
    everyone_role_id: str,
    role_permissions: Mapping[str, int],
    is_owner: bool = False,
    needed: int = VIEW_CHANNEL_BIT | READ_MESSAGE_HISTORY_BIT,
) -> bool:
    """Compute whether the watcher has View Channel + Read Message History on `channel`."""
    if channel.kind not in {ChannelKind.TEXT, ChannelKind.ANNOUNCEMENT} or channel.hidden:
        return False
    if is_owner:
        return True

    perms = role_permissions.get(everyone_role_id, 0)
    non_everyone_roles: list[str] = []
    for rid in watcher_role_ids:
        perms |= role_permissions.get(rid, 0)
        if rid != everyone_role_id:
            non_everyone_roles.append(rid)

    if perms & ADMINISTRATOR_BIT:
        return True

    role_overwrites = {ow.target_id: ow for ow in channel.overwrites if ow.target_type == "role"}
    member_overwrites = {
        ow.target_id: ow for ow in channel.overwrites if ow.target_type == "member"
    }

    ev_ow = role_overwrites.get(everyone_role_id)
    if ev_ow is not None:
        perms = (perms & ~ev_ow.deny) | ev_ow.allow

    role_deny = 0
    role_allow = 0
    for rid in non_everyone_roles:
        ow = role_overwrites.get(rid)
        if ow is not None:
            role_deny |= ow.deny
            role_allow |= ow.allow
    perms = (perms & ~role_deny) | role_allow

    mem_ow = member_overwrites.get(watcher_user_id)
    if mem_ow is not None:
        perms = (perms & ~mem_ow.deny) | mem_ow.allow

    return perms & needed == needed


def should_continue_first_read(
    fetched_count: int,
    oldest_seen_at: dt.datetime,
    *,
    now: dt.datetime,
) -> bool:
    """Return True while the first-read fetch should keep reading older messages."""
    if fetched_count >= FIRST_READ_MAX_MESSAGES:
        return False
    if fetched_count < FIRST_READ_MIN_MESSAGES:
        return True
    return oldest_seen_at >= now - FIRST_READ_LOOKBACK


def _select_first_read_window(
    messages: Sequence[ChannelMessage], *, now: dt.datetime
) -> list[ChannelMessage]:
    by_id: dict[int, ChannelMessage] = {}
    for msg in messages:
        by_id[int(msg.message_id)] = msg
    newest_first = [by_id[mid] for mid in sorted(by_id, reverse=True)]

    lookback_cutoff = now - FIRST_READ_LOOKBACK
    selected: list[ChannelMessage] = []
    for msg in newest_first:
        if len(selected) >= FIRST_READ_MAX_MESSAGES:
            break
        if len(selected) >= FIRST_READ_MIN_MESSAGES and msg.created_at < lookback_cutoff:
            break
        selected.append(msg)
    return selected


class ChannelWatcher:
    """Manages per-channel watermarks, usual-sender learning/checking, and async locking."""

    def __init__(
        self,
        *,
        store: Store,
        watcher_user_id: str | Callable[[], str],
    ) -> None:
        self._store = store
        self._watcher_user_id_fn: Callable[[], str] = (
            (lambda: watcher_user_id) if isinstance(watcher_user_id, str) else watcher_user_id
        )
        self._locks: weakref.WeakValueDictionary[str, asyncio.Lock] = weakref.WeakValueDictionary()
        self._needs_sweep: set[str] = set(store.list_channels_needing_sweep())

    def _clear_needs_sweep(self, channel_id: str) -> None:
        self._needs_sweep.discard(channel_id)
        self._store.set_channel_needs_sweep(channel_id, False)

    def _current_watcher_user_id(self) -> str:
        return self._watcher_user_id_fn()

    def lock_for(self, channel_id: str) -> asyncio.Lock:
        """Return the per-channel asyncio lock shared by first-read, sweep, and live paths."""
        lock = self._locks.get(channel_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[channel_id] = lock
        return lock

    def reconcile_watched_channels(
        self,
        server_id: str,
        active_channel_ids: set[str],
        *,
        now: dt.datetime,
    ) -> None:
        """Mark channels that left the watched set as unwatched, and clear flag if they return."""
        with self._store.transaction():
            for row in self._store.list_channels(server_id=server_id):
                if row.channel_id in active_channel_ids:
                    if row.unwatched_since is not None:
                        self._store.mark_channel_watched(row.channel_id)
                else:
                    self._store.mark_channel_unwatched(row.channel_id, now)

    def process_first_read(
        self,
        channel: ChannelSnapshot,
        messages_newest_first: Sequence[ChannelMessage],
        *,
        now: dt.datetime,
        commit_findings: FindingsCommit | None = None,
    ) -> FirstReadOutcome:
        """Execute first-read learning (>24h) and checking (last 24h, oldest first) atomically."""
        for msg in messages_newest_first:
            if msg.channel_id != channel.channel_id:
                raise ValueError(
                    f"message {msg.message_id} belongs to channel {msg.channel_id}, "
                    f"expected {channel.channel_id}"
                )

        if not messages_newest_first:
            with self._store.transaction():
                if self._store.get_channel(channel.channel_id) is not None:
                    raise ValueError(f"channel {channel.channel_id} already has a stored watermark")
                if channel.last_message_id is not None:
                    return FirstReadOutcome(failed_empty_read=True, findings=())
                self._store.upsert_channel(
                    channel.channel_id,
                    channel.server_id,
                    watermark="0",
                    first_watched_at=now,
                    unwatched_since=None,
                )
            return FirstReadOutcome(failed_empty_read=False, findings=())

        selected = _select_first_read_window(messages_newest_first, now=now)
        newest_id = str(max(int(m.message_id) for m in selected))
        check_cutoff = now - FIRST_READ_CHECK_WINDOW
        lookback_cutoff = now - FIRST_READ_LOOKBACK

        to_learn = [m for m in selected if m.created_at < check_cutoff]
        to_check = sorted(
            (m for m in selected if m.created_at >= check_cutoff),
            key=lambda m: int(m.message_id),
        )

        # Aggregate the newest learned timestamp per sender so an older >183d post from the
        # 50-message floor never overwrites a real within-183d post timestamp with `now`.
        watcher_uid = self._current_watcher_user_id()
        latest_learned: dict[str, dt.datetime] = {}
        for msg in to_learn:
            sender = resolve_sender(msg, watcher_user_id=watcher_uid)
            if sender is None:
                continue
            prev = latest_learned.get(sender.key)
            if prev is None or msg.created_at > prev:
                latest_learned[sender.key] = msg.created_at

        findings: list[UnusualSenderFinding] = []
        with self._store.transaction():
            if self._store.get_channel(channel.channel_id) is not None:
                raise ValueError(f"channel {channel.channel_id} already has a stored watermark")

            self._store.upsert_channel(
                channel.channel_id,
                channel.server_id,
                watermark=newest_id,
                first_watched_at=now,
                unwatched_since=None,
            )
            for sender_key, latest_ts in latest_learned.items():
                # Approved build decision A3: senders whose latest learned post is at/beyond 183d
                # (pulled in by the 50-message floor) are retained for 183d from first-read;
                # messages strictly within 183d keep their actual message.created_at.
                effective_ts = now if latest_ts <= lookback_cutoff else latest_ts
                self._store.upsert_usual_sender(channel.channel_id, sender_key, effective_ts)

            for msg in to_check:
                sender = resolve_sender(msg, watcher_user_id=watcher_uid)
                if sender is None:
                    continue
                if not self._store.is_usual_sender(channel.channel_id, sender.key, now=now):
                    findings.append(
                        UnusualSenderFinding(
                            message=msg,
                            sender=sender,
                            found_on_first_read=True,
                        )
                    )
                self._store.upsert_usual_sender(channel.channel_id, sender.key, msg.created_at)

            if commit_findings is not None and findings:
                commit_findings(tuple(findings))

        return FirstReadOutcome(failed_empty_read=False, findings=tuple(findings))

    def process_new_messages(
        self,
        channel_id: str,
        messages: Sequence[ChannelMessage],
        *,
        now: dt.datetime,
        commit_findings: FindingsCommit | None = None,
        sweep_more: bool | None = None,
    ) -> tuple[UnusualSenderFinding, ...]:
        """Check messages strictly after the stored watermark; never learn silently.

        `sweep_more` is set only by sweeps: True keeps the persisted backlog flag until
        another page is read, False clears it once the sweep read less than one full page.
        """
        for msg in messages:
            if msg.channel_id != channel_id:
                raise ValueError(
                    f"message {msg.message_id} belongs to channel {msg.channel_id}, "
                    f"expected {channel_id}"
                )

        findings: list[UnusualSenderFinding] = []
        with self._store.transaction():
            row = self._store.get_channel(channel_id)
            if row is None or row.unwatched_since is not None:
                if sweep_more is False:
                    self._store.set_channel_needs_sweep(channel_id, False)
                elif sweep_more is None:
                    self._needs_sweep.add(channel_id)
                return ()

            current_wm = int(row.watermark)
            by_id: dict[int, ChannelMessage] = {}
            for msg in messages:
                mid = int(msg.message_id)
                if mid > current_wm:
                    by_id[mid] = msg

            if not by_id:
                if sweep_more is not None:
                    self._store.set_channel_needs_sweep(channel_id, sweep_more)
                return ()

            ordered = [by_id[mid] for mid in sorted(by_id)]
            new_wm = str(max(by_id))

            alerted_in_batch: set[str] = set()
            latest_ts_by_sender: dict[str, dt.datetime] = {}

            watcher_uid = self._current_watcher_user_id()
            for msg in ordered:
                sender = resolve_sender(msg, watcher_user_id=watcher_uid)
                if sender is None:
                    continue
                if sender.key not in alerted_in_batch and not self._store.is_usual_sender(
                    channel_id, sender.key, now=now
                ):
                    findings.append(
                        UnusualSenderFinding(
                            message=msg,
                            sender=sender,
                            found_on_first_read=False,
                        )
                    )
                    alerted_in_batch.add(sender.key)

                prev = latest_ts_by_sender.get(sender.key)
                if prev is None or msg.created_at > prev:
                    latest_ts_by_sender[sender.key] = msg.created_at

            for sender_key, latest_ts in latest_ts_by_sender.items():
                self._store.upsert_usual_sender(channel_id, sender_key, latest_ts)

            self._store.upsert_channel(
                channel_id,
                row.server_id,
                watermark=new_wm,
                first_watched_at=row.first_watched_at,
                unwatched_since=None,
            )
            if sweep_more is not None:
                self._store.set_channel_needs_sweep(channel_id, sweep_more)

            if commit_findings is not None and findings:
                commit_findings(tuple(findings))

        return tuple(findings)

    def _preview_first_read_candidates(
        self,
        channel: ChannelSnapshot,
        messages_newest_first: Sequence[ChannelMessage],
        *,
        now: dt.datetime,
    ) -> tuple[UnusualSenderFinding, ...]:
        """Read-only preview of first-read findings, used to pre-resolve member lookups."""
        if not messages_newest_first:
            return ()
        for msg in messages_newest_first:
            if msg.channel_id != channel.channel_id:
                raise ValueError(
                    f"message {msg.message_id} belongs to channel {msg.channel_id}, "
                    f"expected {channel.channel_id}"
                )

        selected = _select_first_read_window(messages_newest_first, now=now)
        check_cutoff = now - FIRST_READ_CHECK_WINDOW
        to_learn = [m for m in selected if m.created_at < check_cutoff]
        to_check = sorted(
            (m for m in selected if m.created_at >= check_cutoff),
            key=lambda m: int(m.message_id),
        )
        watcher_uid = self._current_watcher_user_id()
        learned_keys = {
            sender.key
            for msg in to_learn
            if (sender := resolve_sender(msg, watcher_user_id=watcher_uid)) is not None
        }
        candidates: list[UnusualSenderFinding] = []
        seen_keys: set[str] = set()
        for msg in to_check:
            sender = resolve_sender(msg, watcher_user_id=watcher_uid)
            if sender is None:
                continue
            if sender.key in learned_keys or sender.key in seen_keys:
                continue
            seen_keys.add(sender.key)
            if self._store.is_usual_sender(channel.channel_id, sender.key, now=now):
                continue
            candidates.append(
                UnusualSenderFinding(message=msg, sender=sender, found_on_first_read=True)
            )
        return tuple(candidates)

    def _preview_new_messages_candidates(
        self,
        channel_id: str,
        messages: Sequence[ChannelMessage],
        *,
        now: dt.datetime,
    ) -> tuple[UnusualSenderFinding, ...]:
        """Read-only preview of sweep/live findings, used to pre-resolve member lookups."""
        for msg in messages:
            if msg.channel_id != channel_id:
                raise ValueError(
                    f"message {msg.message_id} belongs to channel {msg.channel_id}, "
                    f"expected {channel_id}"
                )
        row = self._store.get_channel(channel_id)
        if row is None or row.unwatched_since is not None:
            return ()
        current_wm = int(row.watermark)
        by_id: dict[int, ChannelMessage] = {}
        for msg in messages:
            mid = int(msg.message_id)
            if mid > current_wm:
                by_id[mid] = msg
        if not by_id:
            return ()
        ordered = [by_id[mid] for mid in sorted(by_id)]
        watcher_uid = self._current_watcher_user_id()
        alerted_in_batch: set[str] = set()
        candidates: list[UnusualSenderFinding] = []
        for msg in ordered:
            sender = resolve_sender(msg, watcher_user_id=watcher_uid)
            if sender is None:
                continue
            if sender.key not in alerted_in_batch and not self._store.is_usual_sender(
                channel_id, sender.key, now=now
            ):
                candidates.append(
                    UnusualSenderFinding(
                        message=msg,
                        sender=sender,
                        found_on_first_read=False,
                    )
                )
                alerted_in_batch.add(sender.key)
        return tuple(candidates)

    async def handle_first_read(
        self,
        channel: ChannelSnapshot,
        fetch_history: Callable[[], Awaitable[Sequence[ChannelMessage]]],
        *,
        now: dt.datetime,
        prepare_alerts: PrepareFindings | None = None,
    ) -> FirstReadOutcome:
        """Locked async entry point for initial channel learning/check."""
        async with self.lock_for(channel.channel_id):
            if self._store.get_channel(channel.channel_id) is not None:
                return FirstReadOutcome(failed_empty_read=False, findings=())
            # Left from before the row was purged. Without a row, live moves nothing anyway.
            self._clear_needs_sweep(channel.channel_id)
            history = await fetch_history()
            commit: FindingsCommit | None = None
            if prepare_alerts is not None:
                candidates = self._preview_first_read_candidates(channel, history, now=now)
                commit = await prepare_alerts(candidates)
            return self.process_first_read(channel, history, now=now, commit_findings=commit)

    async def handle_sweep(
        self,
        channel: ChannelSnapshot,
        fetch_after: Callable[[str], Awaitable[Sequence[ChannelMessage]]],
        *,
        now: dt.datetime,
        prepare_alerts: PrepareFindings | None = None,
    ) -> tuple[UnusualSenderFinding, ...]:
        """Locked async entry point for per-poll channel sweeps after watermark."""
        async with self.lock_for(channel.channel_id):
            try:
                row = self._store.get_channel(channel.channel_id)
                if row is None:
                    self._clear_needs_sweep(channel.channel_id)
                    return ()
                if row.unwatched_since is not None:
                    return ()
                messages = await fetch_after(row.watermark)
                more_pages = len(messages) >= SWEEP_MAX_MESSAGES
                commit: FindingsCommit | None = None
                if prepare_alerts is not None:
                    candidates = self._preview_new_messages_candidates(
                        channel.channel_id, messages, now=now
                    )
                    commit = await prepare_alerts(candidates)
                findings = self.process_new_messages(
                    channel.channel_id,
                    messages,
                    now=now,
                    commit_findings=commit,
                    sweep_more=more_pages,
                )
                if more_pages:
                    self._needs_sweep.add(channel.channel_id)
                else:
                    self._needs_sweep.discard(channel.channel_id)
                return findings
            except BaseException:
                self._needs_sweep.add(channel.channel_id)
                with contextlib.suppress(Exception):
                    self._store.set_channel_needs_sweep(channel.channel_id, True)
                raise

    async def handle_live_message(
        self,
        msg: ChannelMessage,
        *,
        now: dt.datetime,
        readable: bool = True,
        prepare_alerts: PrepareFindings | None = None,
    ) -> tuple[UnusualSenderFinding, ...]:
        """Locked async entry point for live gateway message events.

        A message left unread (`readable` False, or the channel not watched right now) makes
        later live messages wait for a sweep: they would move the watermark past it. Kept in
        memory only, as after a restart every channel is swept before it takes live messages.
        """
        channel_id = msg.channel_id
        try:
            async with self.lock_for(channel_id):
                if channel_id in self._needs_sweep:
                    return ()
                row = self._store.get_channel(channel_id)
                if row is None:
                    return ()  # The first read is still to come and will include it.
                if not readable:
                    if int(msg.message_id) > int(row.watermark):
                        self._needs_sweep.add(channel_id)
                    return ()
                commit: FindingsCommit | None = None
                if prepare_alerts is not None:
                    candidates = self._preview_new_messages_candidates(channel_id, (msg,), now=now)
                    commit = await prepare_alerts(candidates)
                return self.process_new_messages(
                    channel_id, (msg,), now=now, commit_findings=commit
                )
        except BaseException:
            self._needs_sweep.add(channel_id)
            with contextlib.suppress(Exception):
                self._store.set_channel_needs_sweep(channel_id, True)
            raise

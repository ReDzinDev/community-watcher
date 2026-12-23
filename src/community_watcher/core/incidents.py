"""Incident state machine, timing/suppression/grouping rules, and persistence."""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import Enum
from typing import TypeVar, cast

from community_watcher.config import MIN_OFFLINE_AFTER_SECONDS, Severity
from community_watcher.store import IncidentRow, Store

CANT_CHECK_OPEN_SECONDS = 900.0  # 15 min
CHANNEL_UNWATCHABLE_OPEN_SECONDS = 300.0  # 5 min
FORGET_WINDOW_SECONDS = 300.0  # 5 min
LONG_CLEAR_GRACE_SECONDS = 600.0  # 10 min (offline & cant_check)
CHANNEL_CLEAR_GRACE_SECONDS = 300.0  # 5 min
MAX_HOLD_SECONDS = 240.0  # 4 min (quiet-poll max hold)

_T = TypeVar("_T")


class InvalidTransitionError(ValueError):
    """Raised when an invalid (state, event) transition is attempted."""


class IncidentState(Enum):
    """Single lifecycle state enum for every incident."""

    PENDING = "pending"
    OPEN = "open"
    CLEARING = "clearing"
    CLOSED = "closed"
    DROPPED = "dropped"


class IncidentEvent(Enum):
    """Events fed into the incident transition function."""

    OBSERVED = "observed"
    ABSENT = "absent"
    SUPPRESSED = "suppressed"


class IncidentEffect(Enum):
    """Side effects returned by a state transition."""

    OPENED = "opened"
    RESOLVED = "resolved"


class IncidentKind(Enum):
    """Tracked incident categories."""

    WATCHER_REMOVED = "watcher_removed"
    CANT_CHECK_SERVER = "cant_check_server"
    LOST_AUDIT_LOG = "lost_audit_log"
    BOT_REMOVED = "bot_removed"
    BOT_OFFLINE = "bot_offline"
    CHANNEL_UNWATCHABLE = "channel_unwatchable"
    PERSON_REMOVED = "person_removed"
    PERSON_LEFT = "person_left"


PERSON_LEFT_DETAIL = "left"
PERSON_LEFT_UNAVAILABLE_DETAIL = "left|audit_unavailable"


@dataclass(frozen=True, slots=True)
class PersonRemovalDetail:
    """Decoded detail of a kick/ban incident (keeps the audit entry ID it came from)."""

    action: str
    entry_id: str
    actor_id: str | None
    occurred_utc: str
    catchup: bool


def encode_person_removal_detail(
    *,
    action: str,
    entry_id: str,
    actor_id: str | None,
    occurred_at: dt.datetime,
    catchup: bool,
) -> str:
    """Encode a person-removal incident detail without names or secrets."""
    if occurred_at.tzinfo is None:
        occurred_at = occurred_at.replace(tzinfo=dt.UTC)
    occurred = occurred_at.astimezone(dt.UTC).strftime("%Y-%m-%d %H:%M")
    mode = "catchup" if catchup else "live"
    return f"{action}|{entry_id}|{actor_id or ''}|{occurred}|{mode}"


def decode_person_removal_detail(detail: str) -> PersonRemovalDetail | None:
    parts = detail.split("|")
    if len(parts) != 5:
        return None
    action, entry_id, actor_id, occurred, mode = parts
    if action not in {"kick", "ban"} or not entry_id:
        return None
    return PersonRemovalDetail(
        action=action,
        entry_id=entry_id,
        actor_id=actor_id or None,
        occurred_utc=occurred,
        catchup=mode == "catchup",
    )


def _entry_id_is_newer(incoming: str, existing: str) -> bool:
    try:
        return int(incoming) > int(existing)
    except ValueError:
        return incoming > existing


@dataclass(frozen=True, slots=True)
class TimingPolicy:
    """Timing windows (seconds) governing an incident kind."""

    open_after: float
    forget_after: float
    clear_grace: float


@dataclass(frozen=True, slots=True)
class IncidentKey:
    """Unique identity of a stateful incident."""

    kind: IncidentKind
    server_id: str
    target_id: str

    def serialize(self) -> str:
        return f"{self.kind.value}:{self.server_id}:{self.target_id}"


@dataclass(frozen=True, slots=True)
class IncidentRecord:
    """Immutable snapshot of a single incident's state."""

    key: IncidentKey
    severity: Severity
    state: IncidentState
    first_seen: float
    absent_since: float | None = None
    opened_at: float | None = None
    clearing_since: float | None = None
    flapped: bool = False
    on_and_off: bool = False
    detail: str = ""
    posted: bool = False
    opened_at_utc: dt.datetime | None = None
    clearing_since_utc: dt.datetime | None = None


@dataclass(frozen=True, slots=True)
class IncidentPost:
    """One grouped outbound post for a single kind (either opening or resolving)."""

    kind: IncidentKind
    severity: Severity
    mention: bool
    resolved: bool
    items: tuple[IncidentRecord, ...]


@dataclass(frozen=True, slots=True)
class ServerPollObservation:
    """Plain poll snapshot for one configured server."""

    server_id: str
    watcher_removed: bool = False
    cant_check_reason: str | None = None
    lost_audit_log: bool = False
    bots_online: tuple[str, ...] = ()
    bots_offline: tuple[str, ...] = ()
    bots_removed: tuple[str, ...] = ()
    bot_removal_details: tuple[tuple[str, str], ...] = ()
    people_online: tuple[str, ...] = ()
    people_removed: tuple[tuple[str, str | None], ...] = ()
    people_left: tuple[tuple[str, str | None], ...] = ()
    channels_ok: tuple[str, ...] = ()
    channels_unwatchable: tuple[str, ...] = ()
    channel_errors: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class PollObservation:
    """Plain poll snapshot across all watched servers."""

    servers: tuple[ServerPollObservation, ...]


def severity_for_kind(kind: IncidentKind) -> Severity:
    """Return the fixed spec severity for an incident kind."""
    if kind in {
        IncidentKind.WATCHER_REMOVED,
        IncidentKind.BOT_REMOVED,
        IncidentKind.PERSON_REMOVED,
    }:
        return Severity.HIGH
    return Severity.MEDIUM


def timing_for_kind(kind: IncidentKind, *, offline_after_seconds: int) -> TimingPolicy:
    """Return timing windows for `kind` per spec sections 2 and 3."""
    if kind in {
        IncidentKind.WATCHER_REMOVED,
        IncidentKind.BOT_REMOVED,
        IncidentKind.PERSON_REMOVED,
        IncidentKind.PERSON_LEFT,
    }:
        return TimingPolicy(open_after=0.0, forget_after=0.0, clear_grace=0.0)
    if kind is IncidentKind.LOST_AUDIT_LOG:
        return TimingPolicy(open_after=0.0, forget_after=FORGET_WINDOW_SECONDS, clear_grace=0.0)
    if kind is IncidentKind.BOT_OFFLINE:
        return TimingPolicy(
            open_after=float(offline_after_seconds),
            forget_after=FORGET_WINDOW_SECONDS,
            clear_grace=LONG_CLEAR_GRACE_SECONDS,
        )
    if kind is IncidentKind.CANT_CHECK_SERVER:
        return TimingPolicy(
            open_after=CANT_CHECK_OPEN_SECONDS,
            forget_after=FORGET_WINDOW_SECONDS,
            clear_grace=LONG_CLEAR_GRACE_SECONDS,
        )
    if kind is IncidentKind.CHANNEL_UNWATCHABLE:
        return TimingPolicy(
            open_after=CHANNEL_UNWATCHABLE_OPEN_SECONDS,
            forget_after=FORGET_WINDOW_SECONDS,
            clear_grace=CHANNEL_CLEAR_GRACE_SECONDS,
        )
    raise InvalidTransitionError(f"unknown incident kind: {kind!r}")


def transition(
    record: IncidentRecord,
    event: IncidentEvent,
    now: float,
    *,
    policy: TimingPolicy,
    detail: str | None = None,
) -> tuple[IncidentRecord, tuple[IncidentEffect, ...]]:
    """Pure transition function `(record, event, now) -> (record, effects)`.

    Raises `InvalidTransitionError` for unknown or terminal `(state, event)` pairs.
    """
    state = record.state
    next_detail = record.detail if detail is None else detail

    if state is IncidentState.PENDING:
        if event is IncidentEvent.OBSERVED:
            first_seen = record.first_seen
            flapped = record.flapped
            if record.absent_since is not None:
                if now - record.absent_since >= policy.forget_after:
                    first_seen = now
                    flapped = False
                else:
                    flapped = True
            if now - first_seen >= policy.open_after:
                opened = replace(
                    record,
                    state=IncidentState.OPEN,
                    first_seen=first_seen,
                    absent_since=None,
                    opened_at=now,
                    clearing_since=None,
                    flapped=flapped,
                    on_and_off=flapped,
                    detail=next_detail,
                )
                return opened, (IncidentEffect.OPENED,)
            still_pending = replace(
                record,
                first_seen=first_seen,
                absent_since=None,
                flapped=flapped,
                detail=next_detail,
            )
            return still_pending, ()

        if event is IncidentEvent.ABSENT:
            if policy.forget_after <= 0.0:
                return replace(record, state=IncidentState.DROPPED, absent_since=now), ()
            absent_since = now if record.absent_since is None else record.absent_since
            if now - absent_since >= policy.forget_after:
                return replace(record, state=IncidentState.DROPPED, absent_since=absent_since), ()
            return replace(record, absent_since=absent_since, flapped=True), ()

        if event is IncidentEvent.SUPPRESSED:
            return replace(record, state=IncidentState.DROPPED), ()

    elif state is IncidentState.OPEN:
        if event is IncidentEvent.OBSERVED:
            return replace(record, detail=next_detail), ()

        if event is IncidentEvent.ABSENT:
            clearing = replace(
                record,
                state=IncidentState.CLEARING,
                clearing_since=now,
            )
            if policy.clear_grace <= 0.0:
                return transition(clearing, IncidentEvent.ABSENT, now, policy=policy)
            return clearing, ()

        if event is IncidentEvent.SUPPRESSED:
            return record, ()

    elif state is IncidentState.CLEARING:
        if event is IncidentEvent.OBSERVED:
            return (
                replace(
                    record,
                    state=IncidentState.OPEN,
                    clearing_since=None,
                    clearing_since_utc=None,
                    detail=next_detail,
                ),
                (),
            )

        if event is IncidentEvent.ABSENT:
            clearing_since = now if record.clearing_since is None else record.clearing_since
            if now - clearing_since >= policy.clear_grace:
                return (
                    replace(record, state=IncidentState.CLOSED, clearing_since=clearing_since),
                    (IncidentEffect.RESOLVED,),
                )
            return replace(record, clearing_since=clearing_since), ()

        if event is IncidentEvent.SUPPRESSED:
            return (
                replace(
                    record,
                    state=IncidentState.OPEN,
                    clearing_since=None,
                    clearing_since_utc=None,
                ),
                (),
            )

    raise InvalidTransitionError(f"invalid transition: ({state!r}, {event!r})")


@dataclass
class _HoldBucket:
    """Holds MEDIUM open or resolved items for one quiet poll (up to MAX_HOLD_SECONDS)."""

    first_added_at: float
    added_this_poll: bool
    items: dict[IncidentKey, IncidentRecord]

    def copy(self) -> _HoldBucket:
        return _HoldBucket(
            first_added_at=self.first_added_at,
            added_this_poll=self.added_this_poll,
            items=dict(self.items),
        )


class IncidentTracker:
    """Stateful coordinator applying timing, suppression, grouping, and SQLite persistence."""

    def __init__(
        self,
        *,
        offline_after_seconds: int = 600,
        store: Store | None = None,
    ) -> None:
        if offline_after_seconds < MIN_OFFLINE_AFTER_SECONDS:
            raise ValueError(
                f"offline_after_seconds must be >= {MIN_OFFLINE_AFTER_SECONDS}, "
                f"got {offline_after_seconds}"
            )
        self._offline_after_seconds = offline_after_seconds
        self._store = store
        self._active: dict[IncidentKey, IncidentRecord] = {}
        self._open_hold: dict[IncidentKind, _HoldBucket] = {}
        self._resolved_hold: dict[IncidentKind, _HoldBucket] = {}

    def _run_atomic(self, fn: Callable[[], _T]) -> _T:
        if self._store is None:
            return fn()
        snap_active = dict(self._active)
        snap_open = {k: b.copy() for k, b in self._open_hold.items()}
        snap_resolved = {k: b.copy() for k, b in self._resolved_hold.items()}
        try:
            with self._store.transaction():
                return fn()
        except BaseException:
            self._active = snap_active
            self._open_hold = snap_open
            self._resolved_hold = snap_resolved
            raise

    def set_offline_after_seconds(self, seconds: int) -> None:
        """Update the offline confirmation window for subsequent polls."""
        if seconds < MIN_OFFLINE_AFTER_SECONDS:
            raise ValueError(
                f"offline_after_seconds must be >= {MIN_OFFLINE_AFTER_SECONDS}, got {seconds}"
            )
        self._offline_after_seconds = seconds

    def prune_unmonitored(self, is_monitored: Callable[[IncidentKind, str, str], bool]) -> None:
        """Drop active, buffered, and persisted incidents that are no longer monitored."""

        def _work() -> None:
            for key in list(self._active):
                if not is_monitored(key.kind, key.server_id, key.target_id):
                    self._active.pop(key, None)
                    self._remove_from_open_hold(key)
                    self._pop_from_resolved_hold(key)
                    self._delete_persisted(key)
            for kind in list(self._resolved_hold):
                bucket = self._resolved_hold[kind]
                for key in list(bucket.items):
                    if not is_monitored(key.kind, key.server_id, key.target_id):
                        bucket.items.pop(key, None)
                        self._delete_persisted(key)
                if not bucket.items:
                    del self._resolved_hold[kind]
            if self._store is not None:
                for row in self._store.list_incidents():
                    try:
                        kind = IncidentKind(row.kind)
                    except ValueError:
                        self._store.delete_incident(row.incident_key)
                        continue
                    if not is_monitored(kind, row.server_id, row.target_id):
                        self._store.delete_incident(row.incident_key)

        self._run_atomic(_work)

    def active_records(self) -> tuple[IncidentRecord, ...]:
        """Return currently active (pending, open, or clearing) incident records."""
        return tuple(self._active.values())

    def carried_over_incidents(self) -> tuple[IncidentRecord, ...]:
        """Return currently posted (open or clearing) incidents."""
        return tuple(rec for rec in self._active.values() if rec.posted)

    def is_incident_posted(self, key: IncidentKey) -> bool:
        """Return True if `key` is currently an active posted (open or clearing) incident."""
        rec = self._active.get(key)
        return rec is not None and rec.posted

    def load_from_store(self, *, now: float, utc_now: dt.datetime) -> list[IncidentRecord]:
        """Load persisted open and clearing incidents after a restart without posting anything."""
        self._active.clear()
        self._open_hold.clear()
        self._resolved_hold.clear()
        if self._store is None:
            return []
        loaded: list[IncidentRecord] = []
        for row in self._store.list_incidents():
            try:
                kind = IncidentKind(row.kind)
                state = IncidentState(row.state)
                severity = Severity(row.severity)
            except ValueError:
                self._store.delete_incident(row.incident_key)
                continue
            key = IncidentKey(kind=kind, server_id=row.server_id, target_id=row.target_id)
            payload = _decode_payload(row.payload_json)

            opened_elapsed = max(0.0, (utc_now - row.opened_at).total_seconds())
            opened_mono = now - opened_elapsed

            clearing_mono: float | None = None
            if row.clearing_since is not None:
                clearing_elapsed = max(0.0, (utc_now - row.clearing_since).total_seconds())
                clearing_mono = now - clearing_elapsed

            rec = IncidentRecord(
                key=key,
                severity=severity,
                state=state,
                first_seen=opened_mono,
                opened_at=opened_mono,
                clearing_since=clearing_mono,
                on_and_off=bool(payload.get("on_and_off", False)),
                detail=str(payload.get("detail", "")),
                posted=True,
                opened_at_utc=row.opened_at,
                clearing_since_utc=row.clearing_since,
            )
            self._active[key] = rec
            loaded.append(rec)
        return loaded

    def _build_row(
        self,
        rec: IncidentRecord,
        *,
        state_value: str,
        clearing_since_utc: dt.datetime | None,
    ) -> IncidentRow:
        opened_at_utc = rec.opened_at_utc
        if opened_at_utc is None:
            raise ValueError("posted incident missing opened_at_utc")
        payload_json = json.dumps(
            {"on_and_off": rec.on_and_off, "detail": rec.detail},
            sort_keys=True,
        )
        return IncidentRow(
            incident_key=rec.key.serialize(),
            kind=rec.key.kind.value,
            server_id=rec.key.server_id,
            target_id=rec.key.target_id,
            severity=rec.severity.value,
            state=state_value,
            opened_at=opened_at_utc,
            clearing_since=clearing_since_utc,
            payload_json=payload_json,
        )

    def _persist_record(self, rec: IncidentRecord) -> None:
        if self._store is None or not rec.posted:
            return
        if rec.state not in {IncidentState.OPEN, IncidentState.CLEARING}:
            return
        self._store.upsert_incident(
            self._build_row(
                rec,
                state_value=rec.state.value,
                clearing_since_utc=rec.clearing_since_utc,
            )
        )

    def _persist_clearing_placeholder(self, rec: IncidentRecord, utc_now: dt.datetime) -> None:
        """Keep a closed-but-unflushed resolved incident in SQLite as clearing until emitted."""
        if self._store is None or not rec.posted:
            return
        self._store.upsert_incident(
            self._build_row(
                rec,
                state_value=IncidentState.CLEARING.value,
                clearing_since_utc=rec.clearing_since_utc or utc_now,
            )
        )

    def _delete_persisted(self, key: IncidentKey) -> None:
        if self._store is not None:
            self._store.delete_incident(key.serialize())

    def _drop_incident(self, key: IncidentKey) -> None:
        """Discard an incident in every state without emitting a resolved post."""
        self._active.pop(key, None)
        self._remove_from_open_hold(key)
        self._pop_from_resolved_hold(key)
        self._delete_persisted(key)

    def _remove_from_open_hold(self, key: IncidentKey) -> None:
        bucket = self._open_hold.get(key.kind)
        if bucket is None:
            return
        bucket.items.pop(key, None)
        if not bucket.items:
            del self._open_hold[key.kind]

    def _pop_from_resolved_hold(self, key: IncidentKey) -> IncidentRecord | None:
        bucket = self._resolved_hold.get(key.kind)
        if bucket is None:
            return None
        popped = bucket.items.pop(key, None)
        if not bucket.items:
            del self._resolved_hold[key.kind]
        return popped

    def _buffer_open(self, rec: IncidentRecord, now: float) -> None:
        bucket = self._open_hold.get(rec.key.kind)
        if bucket is None:
            self._open_hold[rec.key.kind] = _HoldBucket(
                first_added_at=now,
                added_this_poll=True,
                items={rec.key: rec},
            )
        else:
            bucket.items[rec.key] = rec
            bucket.added_this_poll = True

    def _buffer_resolved(self, rec: IncidentRecord, now: float) -> None:
        bucket = self._resolved_hold.get(rec.key.kind)
        if bucket is None:
            self._resolved_hold[rec.key.kind] = _HoldBucket(
                first_added_at=now,
                added_this_poll=True,
                items={rec.key: rec},
            )
        else:
            bucket.items[rec.key] = rec
            bucket.added_this_poll = True

    def _apply_event(
        self,
        key: IncidentKey,
        event: IncidentEvent,
        *,
        now: float,
        utc_now: dt.datetime,
        detail: str | None,
        immediate_posts: dict[tuple[IncidentKind, bool], list[IncidentRecord]],
    ) -> None:
        policy = timing_for_kind(key.kind, offline_after_seconds=self._offline_after_seconds)
        existing = self._active.get(key)

        if existing is None:
            if event is not IncidentEvent.OBSERVED:
                return
            existing = IncidentRecord(
                key=key,
                severity=severity_for_kind(key.kind),
                state=IncidentState.PENDING,
                first_seen=now,
                detail="" if detail is None else detail,
            )

        prev_state = existing.state
        updated, effects = transition(existing, event, now, policy=policy, detail=detail)

        if event is IncidentEvent.SUPPRESSED and not updated.posted:
            self._remove_from_open_hold(key)
            self._active.pop(key, None)
            return

        if updated.state is IncidentState.DROPPED:
            self._remove_from_open_hold(key)
            self._active.pop(key, None)
            return

        if IncidentEffect.OPENED in effects:
            updated = replace(updated, opened_at_utc=utc_now)
            if updated.severity is Severity.HIGH:
                prior_res = self._pop_from_resolved_hold(key)
                if prior_res is not None:
                    self._delete_persisted(key)
                    immediate_posts.setdefault((key.kind, True), []).append(prior_res)
                updated = replace(updated, posted=True)
                self._active[key] = updated
                self._persist_record(updated)
                immediate_posts.setdefault((key.kind, False), []).append(updated)
            else:
                self._active[key] = updated
                self._buffer_open(updated, now)
            return

        if IncidentEffect.RESOLVED in effects:
            self._active.pop(key, None)
            if updated.posted:
                self._persist_clearing_placeholder(updated, utc_now)
                self._buffer_resolved(updated, now)
            else:
                self._remove_from_open_hold(key)
            return

        if updated.state is IncidentState.CLEARING and prev_state is not IncidentState.CLEARING:
            updated = replace(updated, clearing_since_utc=utc_now)
        elif updated.state is IncidentState.OPEN and prev_state is IncidentState.CLEARING:
            updated = replace(updated, clearing_since_utc=None)

        self._active[key] = updated
        if updated.posted:
            if updated != existing:
                self._persist_record(updated)
        elif key.kind in self._open_hold and key in self._open_hold[key.kind].items:
            self._open_hold[key.kind].items[key] = updated

    def record_live_bot_removed(
        self,
        *,
        server_id: str,
        bot_id: str,
        detail: str,
        now: float,
        utc_now: dt.datetime,
        on_posts: Callable[[list[IncidentPost]], None] | None = None,
    ) -> list[IncidentPost]:
        """Handle a live audit-log removal event (posts HIGH immediately)."""

        def _work() -> list[IncidentPost]:
            key = IncidentKey(IncidentKind.BOT_REMOVED, server_id, bot_id)
            immediate: dict[tuple[IncidentKind, bool], list[IncidentRecord]] = {}
            self._apply_event(
                key,
                IncidentEvent.OBSERVED,
                now=now,
                utc_now=utc_now,
                detail=detail or None,
                immediate_posts=immediate,
            )
            self._drop_incident(IncidentKey(IncidentKind.BOT_OFFLINE, server_id, bot_id))
            posts = self._build_posts(immediate)
            if on_posts is not None:
                on_posts(posts)
            return posts

        return self._run_atomic(_work)

    def _newer_person_removal_detail(self, existing_detail: str, incoming_detail: str) -> bool:
        incoming = decode_person_removal_detail(incoming_detail)
        if incoming is None:
            return False
        existing = decode_person_removal_detail(existing_detail)
        if existing is None:
            return True
        return _entry_id_is_newer(incoming.entry_id, existing.entry_id)

    def _replace_with_person_removed(
        self,
        *,
        server_id: str,
        person_id: str,
        detail: str,
        now: float,
        utc_now: dt.datetime,
        immediate_posts: dict[tuple[IncidentKind, bool], list[IncidentRecord]],
    ) -> bool:
        removed_key = IncidentKey(IncidentKind.PERSON_REMOVED, server_id, person_id)
        left_key = IncidentKey(IncidentKind.PERSON_LEFT, server_id, person_id)
        existing = self._active.get(removed_key)
        if existing is not None:
            if not self._newer_person_removal_detail(existing.detail, detail):
                return False
            self._drop_incident(removed_key)
        else:
            resolved_bucket = self._resolved_hold.get(IncidentKind.PERSON_REMOVED)
            held = None if resolved_bucket is None else resolved_bucket.items.get(removed_key)
            if held is not None and not self._newer_person_removal_detail(held.detail, detail):
                return False
        left_rec = self._active.get(left_key)
        if left_rec is not None:
            self._drop_incident(left_key)
        self._apply_event(
            removed_key,
            IncidentEvent.OBSERVED,
            now=now,
            utc_now=utc_now,
            detail=detail,
            immediate_posts=immediate_posts,
        )
        return True

    def record_live_person_removed(
        self,
        *,
        server_id: str,
        person_id: str,
        detail: str,
        now: float,
        utc_now: dt.datetime,
        on_posts: Callable[[list[IncidentPost]], None] | None = None,
    ) -> list[IncidentPost]:
        """Handle a live or catch-up kick/ban audit entry for a watched person."""

        def _work() -> list[IncidentPost]:
            immediate: dict[tuple[IncidentKind, bool], list[IncidentRecord]] = {}
            self._replace_with_person_removed(
                server_id=server_id,
                person_id=person_id,
                detail=detail,
                now=now,
                utc_now=utc_now,
                immediate_posts=immediate,
            )
            posts = self._build_posts(immediate)
            if on_posts is not None:
                on_posts(posts)
            return posts

        return self._run_atomic(_work)

    def record_live_watcher_removed(
        self,
        *,
        server_id: str,
        now: float,
        utc_now: dt.datetime,
        on_posts: Callable[[list[IncidentPost]], None] | None = None,
    ) -> list[IncidentPost]:
        """Handle a live guild-remove event for the watcher itself (posts HIGH immediately)."""

        def _work() -> list[IncidentPost]:
            immediate: dict[tuple[IncidentKind, bool], list[IncidentRecord]] = {}
            wr_key = IncidentKey(IncidentKind.WATCHER_REMOVED, server_id, server_id)
            self._apply_event(
                wr_key,
                IncidentEvent.OBSERVED,
                now=now,
                utc_now=utc_now,
                detail="watcher removed from server",
                immediate_posts=immediate,
            )
            for key in list(self._active):
                if key.server_id == server_id and key.kind is not IncidentKind.WATCHER_REMOVED:
                    self._apply_event(
                        key,
                        IncidentEvent.SUPPRESSED,
                        now=now,
                        utc_now=utc_now,
                        detail=None,
                        immediate_posts=immediate,
                    )
            posts = self._build_posts(immediate)
            if on_posts is not None:
                on_posts(posts)
            return posts

        return self._run_atomic(_work)

    def process_poll(
        self,
        observation: PollObservation,
        *,
        now: float,
        utc_now: dt.datetime,
        on_posts: Callable[[list[IncidentPost]], None] | None = None,
    ) -> list[IncidentPost]:
        """Process one full poll across all configured servers and flush ready posts."""

        def _work() -> list[IncidentPost]:
            posts = self._process_poll_inner(observation, now=now, utc_now=utc_now)
            if on_posts is not None:
                on_posts(posts)
            return posts

        return self._run_atomic(_work)

    def _process_poll_inner(
        self,
        observation: PollObservation,
        *,
        now: float,
        utc_now: dt.datetime,
    ) -> list[IncidentPost]:
        for bucket in self._open_hold.values():
            bucket.added_this_poll = False
        for bucket in self._resolved_hold.values():
            bucket.added_this_poll = False

        immediate: dict[tuple[IncidentKind, bool], list[IncidentRecord]] = {}

        for srv in observation.servers:
            sid = srv.server_id
            wr_key = IncidentKey(IncidentKind.WATCHER_REMOVED, sid, sid)
            cc_key = IncidentKey(IncidentKind.CANT_CHECK_SERVER, sid, sid)
            al_key = IncidentKey(IncidentKind.LOST_AUDIT_LOG, sid, sid)

            if srv.watcher_removed:
                self._apply_event(
                    wr_key,
                    IncidentEvent.OBSERVED,
                    now=now,
                    utc_now=utc_now,
                    detail="watcher removed from server",
                    immediate_posts=immediate,
                )
                for key in list(self._active):
                    if key.server_id == sid and key.kind is not IncidentKind.WATCHER_REMOVED:
                        self._apply_event(
                            key,
                            IncidentEvent.SUPPRESSED,
                            now=now,
                            utc_now=utc_now,
                            detail=None,
                            immediate_posts=immediate,
                        )
                continue

            if srv.cant_check_reason is not None:
                # A server the watcher was removed from is not also "can't check".
                if wr_key not in self._active:
                    self._apply_event(
                        cc_key,
                        IncidentEvent.OBSERVED,
                        now=now,
                        utc_now=utc_now,
                        detail=srv.cant_check_reason or None,
                        immediate_posts=immediate,
                    )
                for key in list(self._active):
                    if key.server_id == sid and key.kind not in {
                        IncidentKind.WATCHER_REMOVED,
                        IncidentKind.CANT_CHECK_SERVER,
                    }:
                        self._apply_event(
                            key,
                            IncidentEvent.SUPPRESSED,
                            now=now,
                            utc_now=utc_now,
                            detail=None,
                            immediate_posts=immediate,
                        )
                continue

            # Only a checkable server confirms the watcher is back; cant_check proves nothing.
            self._apply_event(
                wr_key,
                IncidentEvent.ABSENT,
                now=now,
                utc_now=utc_now,
                detail=None,
                immediate_posts=immediate,
            )

            self._apply_event(
                cc_key,
                IncidentEvent.ABSENT,
                now=now,
                utc_now=utc_now,
                detail=None,
                immediate_posts=immediate,
            )

            self._apply_event(
                al_key,
                IncidentEvent.OBSERVED if srv.lost_audit_log else IncidentEvent.ABSENT,
                now=now,
                utc_now=utc_now,
                detail="lost View Audit Log permission" if srv.lost_audit_log else None,
                immediate_posts=immediate,
            )

            removal_details = dict(srv.bot_removal_details)
            removed_set = set(srv.bots_removed)
            offline_set = set(srv.bots_offline) - removed_set
            online_set = set(srv.bots_online) - removed_set - offline_set

            for bot_id in sorted(removed_set):
                self._apply_event(
                    IncidentKey(IncidentKind.BOT_REMOVED, sid, bot_id),
                    IncidentEvent.OBSERVED,
                    now=now,
                    utc_now=utc_now,
                    detail=removal_details.get(bot_id) or None,
                    immediate_posts=immediate,
                )
                self._drop_incident(IncidentKey(IncidentKind.BOT_OFFLINE, sid, bot_id))

            for bot_id in sorted(offline_set):
                self._apply_event(
                    IncidentKey(IncidentKind.BOT_REMOVED, sid, bot_id),
                    IncidentEvent.ABSENT,
                    now=now,
                    utc_now=utc_now,
                    detail=None,
                    immediate_posts=immediate,
                )
                self._apply_event(
                    IncidentKey(IncidentKind.BOT_OFFLINE, sid, bot_id),
                    IncidentEvent.OBSERVED,
                    now=now,
                    utc_now=utc_now,
                    detail=None,
                    immediate_posts=immediate,
                )

            for bot_id in sorted(online_set):
                self._apply_event(
                    IncidentKey(IncidentKind.BOT_REMOVED, sid, bot_id),
                    IncidentEvent.ABSENT,
                    now=now,
                    utc_now=utc_now,
                    detail=None,
                    immediate_posts=immediate,
                )
                self._apply_event(
                    IncidentKey(IncidentKind.BOT_OFFLINE, sid, bot_id),
                    IncidentEvent.ABSENT,
                    now=now,
                    utc_now=utc_now,
                    detail=None,
                    immediate_posts=immediate,
                )

            removed_people = dict(srv.people_removed)
            left_people = {
                person_id: detail
                for person_id, detail in srv.people_left
                if person_id not in removed_people
            }
            online_people = set(srv.people_online) - set(removed_people) - set(left_people)

            for person_id in sorted(removed_people):
                detail = removed_people[person_id]
                if detail is None:
                    # Preserve the existing incident; the poll did not find a newer entry.
                    continue
                self._replace_with_person_removed(
                    server_id=sid,
                    person_id=person_id,
                    detail=detail,
                    now=now,
                    utc_now=utc_now,
                    immediate_posts=immediate,
                )
            for person_id in sorted(left_people):
                removed_key = IncidentKey(IncidentKind.PERSON_REMOVED, sid, person_id)
                if removed_key in self._active:
                    continue
                left_key = IncidentKey(IncidentKind.PERSON_LEFT, sid, person_id)
                existing_left = self._active.get(left_key)
                if existing_left is not None and existing_left.posted:
                    # Preserve the already posted incident and its detail.
                    continue
                detail = left_people[person_id] or PERSON_LEFT_DETAIL
                self._apply_event(
                    left_key,
                    IncidentEvent.OBSERVED,
                    now=now,
                    utc_now=utc_now,
                    detail=detail,
                    immediate_posts=immediate,
                )
            for person_id in sorted(online_people):
                self._apply_event(
                    IncidentKey(IncidentKind.PERSON_REMOVED, sid, person_id),
                    IncidentEvent.ABSENT,
                    now=now,
                    utc_now=utc_now,
                    detail=None,
                    immediate_posts=immediate,
                )
                self._apply_event(
                    IncidentKey(IncidentKind.PERSON_LEFT, sid, person_id),
                    IncidentEvent.ABSENT,
                    now=now,
                    utc_now=utc_now,
                    detail=None,
                    immediate_posts=immediate,
                )

            channel_errors = dict(srv.channel_errors)
            unwatchable_set = set(srv.channels_unwatchable)
            ok_channels = set(srv.channels_ok) - unwatchable_set

            for ch_id in sorted(unwatchable_set):
                self._apply_event(
                    IncidentKey(IncidentKind.CHANNEL_UNWATCHABLE, sid, ch_id),
                    IncidentEvent.OBSERVED,
                    now=now,
                    utc_now=utc_now,
                    detail=channel_errors.get(ch_id) or None,
                    immediate_posts=immediate,
                )
            for ch_id in sorted(ok_channels):
                self._apply_event(
                    IncidentKey(IncidentKind.CHANNEL_UNWATCHABLE, sid, ch_id),
                    IncidentEvent.ABSENT,
                    now=now,
                    utc_now=utc_now,
                    detail=None,
                    immediate_posts=immediate,
                )

        self._flush_hold_buckets(now=now, out=immediate)
        return self._build_posts(immediate)

    def _flush_hold_buckets(
        self,
        *,
        now: float,
        out: dict[tuple[IncidentKind, bool], list[IncidentRecord]],
    ) -> None:
        for kind in list(self._resolved_hold):
            bucket = self._resolved_hold[kind]
            if not bucket.added_this_poll or (now - bucket.first_added_at >= MAX_HOLD_SECONDS):
                del self._resolved_hold[kind]
                for key, rec in bucket.items.items():
                    self._delete_persisted(key)
                    out.setdefault((kind, True), []).append(rec)

        for kind in list(self._open_hold):
            bucket = self._open_hold[kind]
            if bucket.added_this_poll and (now - bucket.first_added_at < MAX_HOLD_SECONDS):
                continue
            for key, rec in list(bucket.items.items()):
                current = self._active.get(key, rec)
                if current.state is not IncidentState.OPEN:
                    # The episode cleared before it was ever posted: discard it silently.
                    bucket.items.pop(key, None)
                    if current.state is IncidentState.CLEARING and not current.posted:
                        self._active.pop(key, None)
                    continue
                bucket.items.pop(key, None)
                prior_res = self._pop_from_resolved_hold(key)
                if prior_res is not None:
                    self._delete_persisted(key)
                    out.setdefault((kind, True), []).append(prior_res)
                posted_rec = replace(current, posted=True)
                self._active[key] = posted_rec
                self._persist_record(posted_rec)
                out.setdefault((kind, False), []).append(posted_rec)
            if not bucket.items:
                del self._open_hold[kind]

    def pending_quote_targets(
        self, observation: PollObservation, *, now: float
    ) -> tuple[bool, tuple[tuple[str, str], ...]]:
        """Return (needs_discord_status, bot keys) for open MEDIUM posts emitted this poll.

        Mirrors the open-hold flush and observation rules without mutating state so status
        text can be prefetched before the poll transaction commits.
        """
        obs_by_server = {srv.server_id: srv for srv in observation.servers}
        offline_posts: list[tuple[str, str]] = []
        needs_discord_status = False
        for kind in (IncidentKind.BOT_OFFLINE, IncidentKind.CANT_CHECK_SERVER):
            bucket = self._open_hold.get(kind)
            if bucket is None:
                continue
            policy = timing_for_kind(kind, offline_after_seconds=self._offline_after_seconds)
            open_keys: set[IncidentKey] = set()
            for key, bucket_rec in bucket.items.items():
                srv = obs_by_server.get(key.server_id)
                if srv is None or srv.watcher_removed:
                    continue
                rec = self._active.get(key, bucket_rec)
                if rec.state is IncidentState.PENDING:
                    continue
                if kind is IncidentKind.CANT_CHECK_SERVER:
                    if srv.cant_check_reason is not None:
                        open_keys.add(key)
                    continue
                if srv.cant_check_reason is not None:
                    continue
                removed = set(srv.bots_removed)
                offline = set(srv.bots_offline) - removed
                online = set(srv.bots_online) - removed - offline
                if key.target_id in offline:
                    open_keys.add(key)
                elif key.target_id in online or key.target_id in removed:
                    continue
                elif rec.state is IncidentState.OPEN:
                    open_keys.add(key)
            new_opens = False
            for key, rec in self._active.items():
                if key.kind is not kind or rec.state is not IncidentState.PENDING:
                    continue
                first_seen = rec.first_seen
                if rec.absent_since is not None and now - rec.absent_since >= policy.forget_after:
                    first_seen = now
                if now - first_seen < policy.open_after:
                    continue
                srv = obs_by_server.get(key.server_id)
                if srv is None or srv.watcher_removed:
                    continue
                if kind is IncidentKind.CANT_CHECK_SERVER:
                    if srv.cant_check_reason is None:
                        continue
                else:
                    if srv.cant_check_reason is not None:
                        continue
                    offline = set(srv.bots_offline) - set(srv.bots_removed)
                    if key.target_id not in offline:
                        continue
                new_opens = True
                open_keys.add(key)
            flush_due = (now - bucket.first_added_at) >= MAX_HOLD_SECONDS
            if new_opens and not flush_due:
                continue
            if not open_keys:
                continue
            needs_discord_status = True
            if kind is IncidentKind.BOT_OFFLINE:
                for key in open_keys:
                    offline_posts.append((key.server_id, key.target_id))
        return needs_discord_status, tuple(dict.fromkeys(offline_posts))

    @staticmethod
    def _build_posts(
        grouped: dict[tuple[IncidentKind, bool], list[IncidentRecord]],
    ) -> list[IncidentPost]:
        posts: list[IncidentPost] = []
        ordered_keys = sorted(
            grouped.keys(),
            key=lambda pair: (not pair[1], -severity_for_kind(pair[0]).rank, pair[0].value),
        )
        for kind, resolved in ordered_keys:
            items = grouped[(kind, resolved)]
            if not items:
                continue
            sev = severity_for_kind(kind)
            posts.append(
                IncidentPost(
                    kind=kind,
                    severity=sev,
                    mention=(sev is Severity.HIGH and not resolved),
                    resolved=resolved,
                    items=tuple(items),
                )
            )
        return posts


def _decode_payload(raw: str) -> dict[str, object]:
    try:
        parsed: object = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return cast(dict[str, object], parsed) if isinstance(parsed, dict) else {}

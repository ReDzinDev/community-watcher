"""Persisted per-destination outbox workers, backoff, stall alerts, and log redaction."""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
import logging
import traceback
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import cast
from urllib.parse import quote

import aiohttp

from community_watcher.alerts.model import Alert
from community_watcher.alerts.render import render_payload_for_destination
from community_watcher.config import (
    AlertDestinationConfig,
    DiscordWebhookAlertConfig,
    Severity,
    SlackAlertConfig,
    TelegramAlertConfig,
)
from community_watcher.delivery.base import (
    Delivered,
    DeliveredWithRefusal,
    DestinationSender,
    PartialRetry,
    RateLimited,
    Refused,
    TransientError,
)
from community_watcher.delivery.discord_dm import DiscordDmSender, DmTransportFn
from community_watcher.delivery.discord_webhook import DiscordWebhookSender
from community_watcher.delivery.slack import SlackSender
from community_watcher.delivery.telegram import TelegramSender
from community_watcher.store import OUTBOX_RETENTION, OutboxRow, Store

logger = logging.getLogger(__name__)

BACKOFF_INITIAL_SECONDS = 5.0
BACKOFF_MAX_SECONDS = 300.0
STALL_ALERT_DELAY = dt.timedelta(minutes=15)
_FAILING_META_KEY = "delivery_failing"
_TARGETS_META_KEY = "delivery_targets"
_REMOVED_SUFFIX = " (removed)"


def compute_backoff_seconds(attempts: int) -> float:
    """Exponential backoff from 5s up to 5 min (300s)."""
    exp = min(max(0, attempts), 10)
    return min(BACKOFF_INITIAL_SECONDS * (2**exp), BACKOFF_MAX_SECONDS)


def _parse_failing_names(raw: str) -> set[str]:
    try:
        parsed: object = json.loads(raw)
    except json.JSONDecodeError:
        return set()
    if not isinstance(parsed, list):
        return set()
    return {name for name in cast(list[object], parsed) if isinstance(name, str)}


def _parse_targets(raw: str | None) -> dict[str, str]:
    try:
        parsed: object = json.loads(raw or "{}")
    except json.JSONDecodeError:
        return {}
    if not isinstance(parsed, dict):
        return {}
    items = cast(dict[str, object], parsed).items()
    return {name: target for name, target in items if isinstance(target, str)}


def _expand_redaction_variants(secrets: Sequence[str]) -> set[str]:
    expanded: set[str] = set()
    for raw in secrets:
        if not raw:
            continue
        expanded.add(raw)
        repr_inner = repr(raw)[1:-1]
        if repr_inner:
            expanded.add(repr_inner)
        encoded = quote(raw, safe="")
        if encoded:
            expanded.add(encoded)
        for line in raw.splitlines():
            stripped = line.strip(" \t\ufeff")
            if len(stripped) >= 4:
                expanded.add(stripped)
                expanded.add(quote(stripped, safe=""))
            if ":" in stripped:
                suffix = stripped.split(":", 1)[1]
                if len(suffix) >= 20:
                    expanded.add(suffix)
                    expanded.add(quote(suffix, safe=""))
            if "/api/webhooks/" in stripped:
                tail = stripped.rsplit("/", 1)[-1]
                if len(tail) >= 10:
                    expanded.add(tail)
                    expanded.add(quote(tail, safe=""))
    return expanded


class SecretRedactingFilter(logging.Filter):
    """Defense-in-depth logging filter scrubbing secrets from messages, exc_info, and stacks."""

    def __init__(self, secrets: Sequence[str]) -> None:
        super().__init__()
        self._expanded: set[str] = _expand_redaction_variants(secrets)
        self._secrets: tuple[str, ...] = tuple(sorted(self._expanded, key=len, reverse=True))

    def add_secrets(self, secrets: Sequence[str]) -> None:
        """Register additional secrets at runtime (e.g. after SQLite /setup hot-reload)."""
        added = _expand_redaction_variants(secrets)
        if added - self._expanded:
            self._expanded.update(added)
            self._secrets = tuple(sorted(self._expanded, key=len, reverse=True))

    def _scrub(self, text: str) -> str:
        out = text
        for secret in self._secrets:
            if secret in out:
                out = out.replace(secret, "[REDACTED]")
        return out

    def filter(self, record: logging.LogRecord) -> bool:
        if not self._secrets:
            return True
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        scrubbed = self._scrub(rendered)
        if scrubbed != rendered:
            record.msg = scrubbed
            record.args = ()
        if record.exc_info and record.exc_info != (None, None, None):
            formatted_exc = "".join(traceback.format_exception(*record.exc_info))
            record.exc_text = self._scrub(formatted_exc)
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = self._scrub(record.exc_text)
        if record.stack_info:
            record.stack_info = self._scrub(record.stack_info)
        return True


@dataclass
class _DestinationState:
    config: AlertDestinationConfig
    sender: DestinationSender
    wakeup: asyncio.Event = field(default_factory=asyncio.Event)
    failing: bool = False
    ever_failed: bool = False
    busy: bool = False
    stopped: bool = False
    # What a send led to, kept here until it is saved. While the database can't be written, a
    # finished row isn't sent again and an unfinished one is still retried.
    finished: tuple[int, Delivered | DeliveredWithRefusal | Refused] | None = None
    to_retry: OutboxRow | None = None
    task: asyncio.Task[None] | None = None


def _target_id(dest: AlertDestinationConfig) -> str:
    """Where `dest` sends to, whatever its name is, as a hash: only ever compared."""
    if isinstance(dest, SlackAlertConfig):
        parts = (dest.type, dest.webhook_env)
    elif isinstance(dest, TelegramAlertConfig):
        parts = (dest.type, dest.token_env, dest.chat_id)
    elif isinstance(dest, DiscordWebhookAlertConfig):
        parts = (dest.type, dest.url_env)
    else:
        parts = (dest.type, *sorted(dest.users))
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()[:16]


class DeliveryManager:
    """Owns one persisted SQLite outbox and independent async worker per destination."""

    def __init__(
        self,
        *,
        store: Store,
        destinations: Sequence[AlertDestinationConfig],
        senders: Mapping[str, DestinationSender] | None = None,
        allowed_status_urls: Collection[str] = (),
        dm_transport: DmTransportFn | None = None,
        clock: Callable[[], dt.datetime] | None = None,
        stall_after: dt.timedelta = STALL_ALERT_DELAY,
    ) -> None:
        self._store = store
        self._allowed_status_urls = frozenset(allowed_status_urls)
        self._dm_transport = dm_transport
        self._clock: Callable[[], dt.datetime] = (
            clock if clock is not None else lambda: dt.datetime.now(dt.UTC)
        )
        self._stall_after = stall_after
        self._stop_event = asyncio.Event()
        self._config_lock = asyncio.Lock()
        self._session: aiohttp.ClientSession | None = None
        self._started = False

        self._states: dict[str, _DestinationState] = {}
        for dest in destinations:
            self._states[dest.name] = self._new_state(dest, senders)
        self._persisted_failing: set[str] = set()
        self._reported_unowned: set[str] = set()
        self._load_failing_state(self._try_follow_renames())

    def _try_follow_renames(self) -> dict[str, str]:
        """Follow renames now or, if they can't be saved, before anything is queued or sent."""
        self._renames_saved = False
        try:
            renamed = self._follow_renames()
        except Exception as exc:
            logger.error("delivery error=%s", type(exc).__name__)
            return {}
        self._renames_saved = True
        return renamed

    def _follow_renames(self) -> dict[str, str]:
        """Give queued alerts the name their destination has now; return the changed names.

        A destination without a `name` is called after its type and place in the list, so
        adding another one can rename it, or give its old name to the new one. Alerts of a
        destination that is gone are set aside: nobody else gets them, but it does if it returns.
        """
        saved = _parse_targets(self._store.get_meta(_TARGETS_META_KEY))
        targets = {name: _target_id(st.config) for name, st in self._states.items()}
        names = {target: name for name, target in reversed(targets.items())}
        queued = self._store.outbox_counts(created_after=self._clock() - OUTBOX_RETENTION)
        record = dict(targets)
        renamed: dict[str, str] = {}
        for old, target in saved.items():
            if targets.get(old) == target:
                continue
            if target in names:
                renamed[old] = names[target]
            elif old not in targets or targets[old] in saved.values():
                aside = f"{old.removesuffix(_REMOVED_SUFFIX)}{_REMOVED_SUFFIX}"
                renamed[old] = aside
                if old in queued:
                    record[aside] = target
        if renamed:
            with self._store.transaction():
                self._store.rename_outbox_destinations(renamed)
                self._store.set_meta(_TARGETS_META_KEY, json.dumps(record))
        elif record != saved:
            try:
                self._store.set_meta(_TARGETS_META_KEY, json.dumps(record))
            except Exception as exc:  # nothing to move, so nothing has to wait for this
                logger.error("delivery error=%s", type(exc).__name__)
        return renamed

    def _load_failing_state(self, renamed: Mapping[str, str]) -> None:
        """Restore which destinations were failing: a restart proves nothing until one delivers."""
        raw = self._store.get_meta(_FAILING_META_KEY)
        if raw is None:
            return
        self._persisted_failing = _parse_failing_names(raw)
        for name in {renamed.get(n, n) for n in self._persisted_failing} & self._states.keys():
            self._states[name].failing = True
        self._persist_failing_state()

    def _persist_failing_state(self) -> None:
        failing = {name for name, st in self._states.items() if st.failing}
        if failing:
            if failing != self._persisted_failing:
                self._store.set_meta(_FAILING_META_KEY, json.dumps(sorted(failing)))
        elif self._store.get_meta(_FAILING_META_KEY) is not None:
            self._store.delete_meta(_FAILING_META_KEY)
        self._persisted_failing = failing

    @staticmethod
    def _build_sender(
        dest: AlertDestinationConfig,
        *,
        dm_transport: DmTransportFn | None,
    ) -> DestinationSender:
        if isinstance(dest, SlackAlertConfig):
            return SlackSender(dest)
        if isinstance(dest, TelegramAlertConfig):
            return TelegramSender(dest)
        if isinstance(dest, DiscordWebhookAlertConfig):
            return DiscordWebhookSender(dest)
        return DiscordDmSender(dest, transport=dm_transport)

    def _new_state(
        self, dest: AlertDestinationConfig, senders: Mapping[str, DestinationSender] | None
    ) -> _DestinationState:
        if senders is not None and dest.name in senders:
            sender = senders[dest.name]
        else:
            sender = self._build_sender(dest, dm_transport=self._dm_transport)
        if isinstance(sender, TelegramSender):
            sender.set_chat_migrated_callback(self._handle_telegram_chat_migrated)
        return _DestinationState(config=dest, sender=sender)

    def set_dm_transport(self, transport: DmTransportFn) -> None:
        """Attach the live Discord DM transport to all discord_dm senders."""
        self._dm_transport = transport
        for st in self._states.values():
            if isinstance(st.sender, DiscordDmSender):
                st.sender.set_transport(transport)
                st.wakeup.set()

    async def update_destinations(
        self,
        destinations: Sequence[AlertDestinationConfig],
        *,
        allowed_status_urls: Collection[str],
        senders: Mapping[str, DestinationSender] | None = None,
    ) -> None:
        """Hot-reload destination workers in place without disrupting unchanged destinations."""
        async with self._config_lock:
            self._allowed_status_urls = frozenset(allowed_status_urls)
            desired: dict[str, AlertDestinationConfig] = {d.name: d for d in destinations}

            to_stop: list[_DestinationState] = []
            to_start: list[_DestinationState] = []

            # Build and swap new/modified states BEFORE awaiting old worker shutdown so
            # concurrent enqueue() calls never see a gap where a modified destination is absent.
            for name in list(self._states):
                existing = self._states[name]
                if name not in desired:
                    to_stop.append(self._states.pop(name))
                elif existing.config != desired[name]:
                    to_stop.append(existing)
                    dest = desired[name]
                    replacement = self._new_state(dest, senders)
                    self._states[dest.name] = replacement
                    to_start.append(replacement)

            for dest in destinations:
                if dest.name in self._states:
                    continue
                added = self._new_state(dest, senders)
                self._states[dest.name] = added
                to_start.append(added)

            self._try_follow_renames()
            for st in to_stop:
                st.stopped = True
                st.wakeup.set()
            tasks = [st.task for st in to_stop if st.task is not None]
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            for st in to_stop:
                st.task = None

            if self._started:
                # All without a worker, not just `to_start`: an earlier reload may have failed
                # after swapping some in. Workers first, since the notices below can fail.
                for name, st in self._states.items():
                    if st.task is None and st.sender.is_enabled:
                        st.task = asyncio.create_task(
                            self._worker_loop(st), name=f"delivery-{name}"
                        )
                for st in to_start:
                    if not st.sender.is_enabled:
                        self._mark_startup_disabled(st)
            self._persist_failing_state()
            if self._started:
                self._report_unowned_rows()

    def destination_had_failure(self, name: str) -> bool:
        """Return True if destination `name` was disabled, refused, or stalled during this run."""
        st = self._states.get(name)
        return False if st is None else (st.failing or st.ever_failed)

    def all_destinations_failing(self) -> bool:
        """Return True when every configured destination is currently failing (or disabled)."""
        if not self._states:
            return True
        return all(st.failing for st in self._states.values())

    def any_destination_accepts(self, severity: Severity) -> bool:
        """Return True if an enabled destination's min_severity admits `severity`."""
        return any(
            st.sender.is_enabled and severity.meets(st.config.min_severity)
            for st in self._states.values()
        )

    def enqueue(self, alert: Alert, *, now: dt.datetime | None = None) -> int:
        """Render `alert` for each eligible enabled destination and persist to SQLite outbox."""
        ts = self._clock() if now is None else now
        enqueued = 0
        if not self._renames_saved:
            self._follow_renames()
        with self._store.transaction():
            for name, st in self._states.items():
                if not st.sender.is_enabled:
                    continue
                if alert.exclude_destination == name:
                    continue
                if not alert.bypass_min_severity and not alert.severity.meets(
                    st.config.min_severity
                ):
                    continue
                payload = render_payload_for_destination(
                    alert,
                    st.config,
                    allowed_status_urls=self._allowed_status_urls,
                )
                self._store.enqueue_outbox(name, json.dumps(payload), created_at=ts)
                st.wakeup.set()
                enqueued += 1
        return enqueued

    def _handle_telegram_chat_migrated(
        self, dest_name: str, old_chat_id: str, new_chat_id: str
    ) -> None:
        self.enqueue(
            Alert(
                severity=Severity.MEDIUM,
                title=f"Telegram chat migrated for {dest_name}",
                lines=(
                    f"Chat {old_chat_id} migrated to {new_chat_id}.",
                    "Delivering to the new chat ID for this run; update chat_id in config.yaml.",
                ),
                bypass_min_severity=True,
            )
        )

    def _mark_startup_disabled(self, st: _DestinationState) -> None:
        name = st.config.name
        st.failing = True
        st.ever_failed = True
        self._persist_failing_state()
        reason = st.sender.startup_disabled_reason or f"{name} destination not started"
        logger.error("delivery destination=%s error=StartupDisabled", name)
        self.enqueue(
            Alert(
                severity=Severity.MEDIUM,
                title=reason,
                lines=(f"Destination {name} is disabled until its configuration is fixed.",),
                bypass_min_severity=True,
                exclude_destination=name,
            )
        )

    def _is_current_state(self, st: _DestinationState) -> bool:
        return self._states.get(st.config.name) is st

    def _notify_cant_deliver(self, dest_name: str) -> None:
        st = self._states.get(dest_name)
        if st is None:
            return
        st.ever_failed = True
        if st.failing:
            return
        st.failing = True
        self._persist_failing_state()
        self.enqueue(
            Alert(
                severity=Severity.MEDIUM,
                title=f"Can't deliver to {dest_name}",
                lines=(f"Alerts to destination {dest_name} are failing or refused.",),
                bypass_min_severity=True,
                exclude_destination=dest_name,
            )
        )

    def _notify_recovered(self, dest_name: str) -> None:
        st = self._states.get(dest_name)
        if st is None or not st.failing:
            return
        st.failing = False
        self._persist_failing_state()
        self.enqueue(
            Alert(
                severity=Severity.MEDIUM,
                title=f"{dest_name} is delivering again",
                lines=(f"Alert delivery to {dest_name} has recovered.",),
                is_resolved=True,
                bypass_min_severity=True,
                exclude_destination=dest_name,
            )
        )

    async def start(self) -> None:
        """Start independent delivery worker tasks and notify on disabled Telegram destinations."""
        if self._started:
            return
        self._stop_event.clear()
        self._session = aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar())
        self._started = True

        for name, st in self._states.items():
            if not st.sender.is_enabled:
                self._mark_startup_disabled(st)
                continue
            st.task = asyncio.create_task(self._worker_loop(st), name=f"delivery-{name}")
        self._report_unowned_rows()

    def _report_unowned_rows(self) -> None:
        """Say once per run which queued alerts nobody will get: their destination is gone."""
        if not self._renames_saved:
            return  # some may only have an old name; the worker that saves the new ones asks again
        try:
            queued = self._store.outbox_counts(created_after=self._clock() - OUTBOX_RETENTION)
            for name in queued.keys() - self._states.keys() - self._reported_unowned:
                logger.warning(
                    "delivery destination=%s error=NoSuchDestination queued=%d", name, queued[name]
                )
                self.enqueue(
                    Alert(
                        severity=Severity.MEDIUM,
                        title=f"Queued alerts can't be sent to {name}",
                        lines=(
                            f"{queued[name]} alert(s) are queued for {name}, which isn't in the "
                            "settings now.",
                            "They are sent if it is added back, and deleted 24 hours after they "
                            "were queued.",
                        ),
                        bypass_min_severity=True,
                    )
                )
                self._reported_unowned.add(name)
        except Exception as exc:
            logger.error("delivery error=%s", type(exc).__name__)

    async def stop(self) -> None:
        """Stop all delivery workers and close the shared aiohttp session cleanly."""
        if not self._started:
            return
        self._stop_event.set()
        for st in self._states.values():
            st.wakeup.set()
        tasks = [st.task for st in self._states.values() if st.task is not None]
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        for st in self._states.values():
            st.task = None
        if self._session is not None:
            await self._session.close()
            self._session = None
        self._started = False

    async def wait_until_drained(self, *, timeout: float = 5.0) -> None:
        """Wait until every enabled destination's outbox is empty and idle (for tests/CLI)."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while loop.time() < deadline:
            pending = False
            for name, st in self._states.items():
                if not st.sender.is_enabled:
                    continue
                if st.busy or self._store.peek_oldest_outbox(name) is not None:
                    pending = True
                    break
            if not pending:
                return
            await asyncio.sleep(0.02)
        raise TimeoutError("outbox did not drain before timeout")

    async def _sleep_interruptible(self, st: _DestinationState, seconds: float) -> None:
        if seconds <= 0:
            return
        st.wakeup.clear()
        if self._stop_event.is_set() or st.stopped:
            return
        wait_wake = asyncio.create_task(st.wakeup.wait())
        wait_stop = asyncio.create_task(self._stop_event.wait())
        try:
            await asyncio.wait(
                {wait_wake, wait_stop},
                timeout=seconds,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            for t in (wait_wake, wait_stop):
                if not t.done():
                    t.cancel()
            await asyncio.gather(wait_wake, wait_stop, return_exceptions=True)

    def _remove_finished(self, st: _DestinationState) -> None:
        """Remove the row last sent from the queue. Raises while that fails."""
        if st.finished is None:
            return
        row_id, outcome = st.finished
        self._store.delete_outbox(row_id)
        st.finished = None
        if not self._is_current_state(st):
            return
        if isinstance(outcome, Delivered):
            self._notify_recovered(st.config.name)
        else:
            self._notify_cant_deliver(st.config.name)

    def _reschedule(
        self,
        st: _DestinationState,
        row: OutboxRow,
        outcome: RateLimited | TransientError | PartialRetry,
    ) -> None:
        now = self._clock()
        partial = outcome if isinstance(outcome, PartialRetry) else None
        error = outcome.outcome if isinstance(outcome, PartialRetry) else outcome
        delay = (
            error.retry_after
            if isinstance(error, RateLimited)
            else compute_backoff_seconds(row.attempts)
        )
        st.to_retry = replace(
            row,
            next_attempt_at=now + dt.timedelta(seconds=delay),
            attempts=row.attempts + 1,
            payload_json=row.payload_json if partial is None else partial.remaining_payload_json,
        )
        self._store.reschedule_outbox(
            row.id,
            next_attempt_at=st.to_retry.next_attempt_at,
            attempts=st.to_retry.attempts,
            payload_json=st.to_retry.payload_json,
        )
        st.to_retry = None
        if self._is_current_state(st) and (
            now - row.created_at >= self._stall_after
            or (partial is not None and partial.refused_any)
        ):
            self._notify_cant_deliver(st.config.name)

    async def _worker_loop(self, st: _DestinationState) -> None:
        session = self._session
        if session is None:
            raise RuntimeError("delivery worker started without an active HTTP session")
        dest_name = st.config.name
        while not self._stop_event.is_set() and not st.stopped:
            try:
                if not self._renames_saved:
                    self._follow_renames()
                    self._renames_saved = True
                    self._report_unowned_rows()
                self._remove_finished(st)
                row = st.to_retry or self._store.peek_oldest_outbox(dest_name)
                if row is None:
                    await self._sleep_interruptible(st, 1.0)
                    continue

                now = self._clock()
                if now - row.created_at >= OUTBOX_RETENTION:
                    logger.warning("delivery destination=%s error=OutboxRowExpired", dest_name)
                    st.to_retry = None
                    self._store.delete_outbox(row.id)
                    continue

                wait_s = (row.next_attempt_at - now).total_seconds()
                if wait_s > 0:
                    if now - row.created_at >= self._stall_after:
                        self._notify_cant_deliver(dest_name)
                    await self._sleep_interruptible(st, min(wait_s, 1.0))
                    continue

                st.busy = True
                try:
                    outcome = await st.sender.send(row.payload_json, session=session)
                except Exception as exc:
                    err_name = type(exc).__name__
                    logger.warning("delivery destination=%s error=%s", dest_name, err_name)
                    outcome = TransientError(error_type=err_name)
                finally:
                    st.busy = False

                if isinstance(outcome, (RateLimited, TransientError, PartialRetry)):
                    self._reschedule(st, row, outcome)
                else:
                    st.to_retry = None
                    st.finished = (row.id, outcome)
                    self._remove_finished(st)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                st.busy = False
                logger.error("delivery destination=%s error=%s", dest_name, type(exc).__name__)
                if self._is_current_state(st):
                    st.ever_failed = True
                    try:
                        self._notify_cant_deliver(dest_name)
                    except Exception:
                        st.failing = True
                await self._sleep_interruptible(st, BACKOFF_INITIAL_SECONDS)

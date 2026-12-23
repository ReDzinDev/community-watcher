"""Persisted per-destination outbox workers, backoff, stall alerts, and log redaction."""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
import logging
import traceback
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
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
    RateLimited,
    Refused,
    TransientError,
)
from community_watcher.delivery.discord_dm import DiscordDmSender, DmTransportFn
from community_watcher.delivery.discord_webhook import DiscordWebhookSender
from community_watcher.delivery.slack import SlackSender
from community_watcher.delivery.telegram import TelegramSender
from community_watcher.store import OUTBOX_RETENTION, Store

logger = logging.getLogger(__name__)

BACKOFF_INITIAL_SECONDS = 5.0
BACKOFF_MAX_SECONDS = 300.0
STALL_ALERT_DELAY = dt.timedelta(minutes=15)
_FAILING_META_KEY = "delivery_failing"


def compute_backoff_seconds(attempts: int) -> float:
    """Exponential backoff from 5s up to 5 min (300s)."""
    exp = min(max(0, attempts), 10)
    return min(BACKOFF_INITIAL_SECONDS * (2**exp), BACKOFF_MAX_SECONDS)


def _destination_fingerprint(dest: AlertDestinationConfig) -> str:
    """Identify a destination config without storing its URL, token, or error text."""
    if isinstance(dest, SlackAlertConfig):
        payload: object = (
            "slack",
            dest.name,
            dest.webhook_env,
            dest.webhook_url.get_secret_value(),
            dest.mention,
            dest.min_severity.value,
        )
    elif isinstance(dest, TelegramAlertConfig):
        payload = (
            "telegram",
            dest.name,
            dest.token_env,
            dest.token.get_secret_value(),
            dest.chat_id,
            dest.mention,
            dest.min_severity.value,
        )
    elif isinstance(dest, DiscordWebhookAlertConfig):
        payload = (
            "discord_webhook",
            dest.name,
            dest.url_env,
            dest.webhook_url.get_secret_value(),
            dest.webhook_id,
            dest.mention_role,
            dest.mention_users,
            dest.min_severity.value,
        )
    else:
        payload = ("discord_dm", dest.name, dest.users, dest.min_severity.value)
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def _parse_failing_state(raw: str | None) -> dict[str, str] | None:
    if raw is None:
        return None
    try:
        parsed: object = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None
    state: dict[str, str] = {}
    for key, value in cast(dict[object, object], parsed).items():
        if not isinstance(key, str) or not isinstance(value, str):
            return None
        state[key] = value
    return state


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
    task: asyncio.Task[None] | None = None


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
        self._persisted_failing: dict[str, str] = {}
        self._load_failing_state()

    def _load_failing_state(self) -> None:
        raw = self._store.get_meta(_FAILING_META_KEY)
        if raw is None:
            return
        parsed = _parse_failing_state(raw)
        if not parsed:
            self._store.delete_meta(_FAILING_META_KEY)
            return
        self._persisted_failing = parsed
        for name, st in self._states.items():
            if parsed.get(name) == _destination_fingerprint(st.config):
                st.failing = True
                st.ever_failed = True
        self._persist_failing_state()

    def _persist_failing_state(self) -> None:
        failing = {
            name: _destination_fingerprint(st.config)
            for name, st in self._states.items()
            if st.failing
        }
        if failing == self._persisted_failing:
            return
        if failing:
            self._store.set_meta(_FAILING_META_KEY, json.dumps(failing, sort_keys=True))
        else:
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

            for st in to_stop:
                st.stopped = True
                st.wakeup.set()
            tasks = [st.task for st in to_stop if st.task is not None]
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            for st in to_stop:
                st.task = None

            if self._started:
                for st in to_start:
                    if not st.sender.is_enabled:
                        self._mark_startup_disabled(st)
                    else:
                        st.task = asyncio.create_task(
                            self._worker_loop(st), name=f"delivery-{st.config.name}"
                        )
            self._persist_failing_state()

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

    async def _worker_loop(self, st: _DestinationState) -> None:
        session = self._session
        if session is None:
            raise RuntimeError("delivery worker started without an active HTTP session")
        dest_name = st.config.name
        while not self._stop_event.is_set() and not st.stopped:
            try:
                row = self._store.peek_oldest_outbox(dest_name)
                if row is None:
                    await self._sleep_interruptible(st, 1.0)
                    continue

                now = self._clock()
                if now - row.created_at >= OUTBOX_RETENTION:
                    logger.warning("delivery destination=%s error=OutboxRowExpired", dest_name)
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

                now_after = self._clock()
                is_current = self._is_current_state(st)
                if isinstance(outcome, Delivered):
                    self._store.delete_outbox(row.id)
                    if is_current:
                        self._notify_recovered(dest_name)
                elif isinstance(outcome, (DeliveredWithRefusal, Refused)):
                    self._store.delete_outbox(row.id)
                    if is_current:
                        self._notify_cant_deliver(dest_name)
                elif isinstance(outcome, RateLimited):
                    self._store.reschedule_outbox(
                        row.id,
                        next_attempt_at=now_after + dt.timedelta(seconds=outcome.retry_after),
                        attempts=row.attempts + 1,
                    )
                    if is_current and now_after - row.created_at >= self._stall_after:
                        self._notify_cant_deliver(dest_name)
                elif isinstance(outcome, TransientError):
                    delay = compute_backoff_seconds(row.attempts)
                    self._store.reschedule_outbox(
                        row.id,
                        next_attempt_at=now_after + dt.timedelta(seconds=delay),
                        attempts=row.attempts + 1,
                    )
                    if is_current and now_after - row.created_at >= self._stall_after:
                        self._notify_cant_deliver(dest_name)
                else:
                    if is_current and outcome.refused_any:
                        self._notify_cant_deliver(dest_name)
                    delay = (
                        outcome.outcome.retry_after
                        if isinstance(outcome.outcome, RateLimited)
                        else compute_backoff_seconds(row.attempts)
                    )
                    self._store.reschedule_outbox(
                        row.id,
                        next_attempt_at=now_after + dt.timedelta(seconds=delay),
                        attempts=row.attempts + 1,
                        payload_json=outcome.remaining_payload_json,
                    )
                    if is_current and now_after - row.created_at >= self._stall_after:
                        self._notify_cant_deliver(dest_name)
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

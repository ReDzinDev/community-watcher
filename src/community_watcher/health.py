"""Watcher health: startup notice, heartbeat pinger, fatal crash-loop guard, and warnings."""

from __future__ import annotations

import datetime as dt
import json
import logging
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import cast

import aiohttp

from community_watcher.alerts.model import Alert
from community_watcher.config import (
    DISCORD_WEBHOOK_URL_RE,
    AppConfig,
    DiscordDmAlertConfig,
    DiscordWebhookAlertConfig,
    SecretStr,
    Severity,
    TelegramAlertConfig,
)
from community_watcher.core.incidents import IncidentKind, IncidentRecord, IncidentState
from community_watcher.delivery.base import HTTP_TIMEOUT_SECONDS, MAX_RESPONSE_BYTES, read_capped
from community_watcher.store import Store, StoreError, format_utc, parse_utc
from community_watcher.validation import is_valid_https_url

logger = logging.getLogger(__name__)

EX_CONFIG = 78
FATAL_COOLDOWN = dt.timedelta(hours=24)


@dataclass(frozen=True, slots=True)
class StartupWarning:
    """Non-fatal misconfiguration or resilience warning logged at startup and in `check`."""

    code: str
    message: str


def build_startup_notice(
    *,
    bot_count: int,
    channel_count: int,
    server_count: int,
    carried_over: Sequence[str] = (),
    channel_gaps: Sequence[str] = (),
) -> Alert:
    """Build the LOW startup notice summarizing watched counts and carried-over incidents."""
    title = f"Watching {bot_count} bots and {channel_count} channels in {server_count} servers"
    if carried_over:
        lines = ("Carried over from before restart:", *carried_over)
    else:
        lines = ("No open incidents carried over from before restart.",)
    return Alert(
        severity=Severity.LOW,
        title=title,
        lines=(*channel_gaps, *lines),
        mention=False,
    )


def build_apply_failed_alert() -> Alert:
    """Say that saved settings, maybe a whole server, aren't in effect. Sent once per outage."""
    return Alert(
        severity=Severity.MEDIUM,
        title="Saved settings aren't active yet",
        lines=(
            "The watcher hit an error while applying them, so a server or setting saved "
            "recently may not be watched or used.",
            "It tries again after every check, about every 2 minutes, and says when it worked.",
        ),
        mention=False,
        bypass_min_severity=True,
    )


def build_apply_recovered_alert() -> Alert:
    return Alert(
        severity=Severity.MEDIUM,
        title="Saved settings are active",
        lines=("Every saved server and setting is now in effect.",),
        mention=False,
        is_resolved=True,
        bypass_min_severity=True,
    )


def watcher_unhealthy_reason(
    *,
    watched_server_count: int,
    active_incidents: Sequence[IncidentRecord],
    any_destination_accepts: Callable[[Severity], bool],
) -> str | None:
    """Return why the watcher is not healthy enough to ping its heartbeat, else None.

    Only a server the watcher can't check counts. A bot that is offline or a channel it can't
    read is not the watcher failing, and `min_severity` may mute those on purpose.
    """
    if watched_server_count <= 0:
        return "no_servers_watched"
    for record in active_incidents:
        if (
            record.key.kind is IncidentKind.CANT_CHECK_SERVER
            and record.posted
            and record.state in {IncidentState.OPEN, IncidentState.CLEARING}
            and not any_destination_accepts(record.severity)
        ):
            return "cant_check_alert_undeliverable"
    return None


class HeartbeatPinger:
    """Pings an external dead-man's-switch URL after each poll unless the watcher is unhealthy."""

    def __init__(
        self,
        *,
        heartbeat_url: SecretStr | None,
        all_destinations_failing: Callable[[], bool],
        endpoint_override: str | None = None,
        timeout_seconds: float = HTTP_TIMEOUT_SECONDS,
        unhealthy_reason: Callable[[], str | None] | None = None,
    ) -> None:
        self._all_destinations_failing = all_destinations_failing
        self._unhealthy_reason = unhealthy_reason
        self._timeout_seconds = timeout_seconds
        if endpoint_override is not None:
            self._endpoint: str | None = endpoint_override
        elif heartbeat_url is not None:
            url = heartbeat_url.get_secret_value()
            if not is_valid_https_url(url):
                raise ValueError("heartbeat URL must be a valid https:// URL")
            self._endpoint = url
        else:
            self._endpoint = None

    @property
    def configured(self) -> bool:
        return self._endpoint is not None

    async def ping(self, session: aiohttp.ClientSession) -> bool:
        """Send a single heartbeat GET; failures are logged without the URL and never raise."""
        if self._endpoint is None:
            return False
        if self._all_destinations_failing():
            logger.warning("heartbeat_skipped reason=all_destinations_failing")
            return False
        if self._unhealthy_reason is not None:
            reason = self._unhealthy_reason()
            if reason is not None:
                logger.warning("heartbeat_skipped reason=%s", reason)
                return False

        timeout = aiohttp.ClientTimeout(total=self._timeout_seconds)
        try:
            async with session.get(
                self._endpoint,
                timeout=timeout,
                allow_redirects=False,
            ) as resp:
                await read_capped(resp, MAX_RESPONSE_BYTES)
                if 200 <= resp.status < 300:
                    return True
                logger.warning("heartbeat_failed status=%d", resp.status)
                return False
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            logger.warning("heartbeat_failed error=%s", type(exc).__name__)
            return False


def handle_fatal_error(
    *,
    store: Store,
    reason: str,
    message: str,
    enqueue_alert: Callable[[Alert], object],
    utc_now: dt.datetime,
) -> tuple[bool, int]:
    """Post a fatal HIGH alert once per reason per 24h (recorded in meta) and return exit 78."""
    ts = format_utc(utc_now)
    utc_norm = utc_now.astimezone(dt.UTC)
    meta_key = f"last_fatal:{reason}"

    alert = Alert(
        severity=Severity.HIGH,
        title=f"Fatal error: {reason}",
        lines=(message, f"Exiting with code {EX_CONFIG}."),
        mention=True,
        bypass_min_severity=True,
    )
    with store.transaction():
        prev_raw = store.get_meta(meta_key)
        if prev_raw is not None:
            try:
                prev_dt = parse_utc(prev_raw)
            except (StoreError, ValueError):
                prev_dt = None
            if prev_dt is not None and (utc_norm - prev_dt) < FATAL_COOLDOWN:
                logger.error("fatal_suppressed reason=%s exit_code=%d", reason, EX_CONFIG)
                return False, EX_CONFIG

        store.set_meta(meta_key, ts)
        enqueue_alert(alert)

    logger.error("fatal_alert_queued reason=%s exit_code=%d", reason, EX_CONFIG)
    return True, EX_CONFIG


def collect_static_startup_warnings(
    config: AppConfig, *, env: Mapping[str, str] | None = None
) -> tuple[StartupWarning, ...]:
    """Return startup warnings derivable solely from config (safe for offline `check`)."""
    warnings: list[StartupWarning] = []
    if not config.alerts:
        warnings.append(
            StartupWarning("no_alert_destinations", "No alert destinations configured.")
        )
    if config.alerts and all(
        isinstance(dest, (DiscordWebhookAlertConfig, DiscordDmAlertConfig))
        for dest in config.alerts
    ):
        warnings.append(
            StartupWarning(
                code="all_destinations_discord",
                message=(
                    "Every alert destination runs through Discord; a Discord outage will "
                    "silence all alerts."
                ),
            )
        )
    if env is not None and not any(isinstance(d, TelegramAlertConfig) for d in config.alerts):
        token_set = bool(env.get("TELEGRAM_BOT_TOKEN", "").strip(" \t\r\n\ufeff"))
        chat_set = bool(
            env.get("TELEGRAM_CHAT_ID", "").strip(" \t\r\n\ufeff") or config.telegram_chat_id
        )
        if token_set != chat_set:
            missing = "TELEGRAM_CHAT_ID" if token_set else "TELEGRAM_BOT_TOKEN"
            warnings.append(
                StartupWarning(
                    "telegram_half_configured",
                    f"Telegram is not active: {missing} is not set (set it or use /setup alerts).",
                )
            )
    return tuple(warnings)


async def fetch_discord_webhook_guild_id(
    dest: DiscordWebhookAlertConfig,
    *,
    session: aiohttp.ClientSession,
    endpoint_override: str | None = None,
    timeout_seconds: float = HTTP_TIMEOUT_SECONDS,
) -> str | None:
    """Fetch a Discord webhook's `guild_id` over HTTPS without ever logging the webhook URL."""
    if endpoint_override is not None:
        endpoint = endpoint_override
    else:
        url = dest.webhook_url.get_secret_value()
        if not DISCORD_WEBHOOK_URL_RE.fullmatch(url):
            return None
        endpoint = url

    timeout = aiohttp.ClientTimeout(total=timeout_seconds)
    try:
        async with session.get(endpoint, timeout=timeout, allow_redirects=False) as resp:
            if not (200 <= resp.status < 300):
                logger.warning("webhook_check destination=%s status=%d", dest.name, resp.status)
                return None
            raw = await read_capped(resp, MAX_RESPONSE_BYTES)
        data: object = json.loads(raw.decode("utf-8", errors="replace"))
    except (aiohttp.ClientError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        logger.warning("webhook_check destination=%s error=%s", dest.name, type(exc).__name__)
        return None
    if not isinstance(data, dict):
        return None
    guild_id = cast(dict[str, object], data).get("guild_id")
    if isinstance(guild_id, int) and not isinstance(guild_id, bool):
        return str(guild_id)
    if isinstance(guild_id, str) and guild_id.strip():
        return guild_id.strip()
    return None


async def collect_live_startup_warnings(
    config: AppConfig,
    *,
    fetch_webhook_guild_id: Callable[[DiscordWebhookAlertConfig], Awaitable[str | None]],
    shared_guild_ids_for_user: Callable[[str], Awaitable[set[str]]],
) -> tuple[StartupWarning, ...]:
    """Return startup warnings requiring live Discord webhook/DM guild checks."""
    watched_server_ids = {srv.id for srv in config.servers}
    warnings: list[StartupWarning] = []

    for dest in config.alerts:
        if isinstance(dest, DiscordWebhookAlertConfig):
            guild_id = await fetch_webhook_guild_id(dest)
            if guild_id is not None and guild_id in watched_server_ids:
                warnings.append(
                    StartupWarning(
                        code="webhook_in_watched_server",
                        message=(
                            f"Discord webhook destination {dest.name!r} points inside watched "
                            f"server {guild_id}; alerts may fail if that server or watcher is "
                            "compromised."
                        ),
                    )
                )
        elif isinstance(dest, DiscordDmAlertConfig):
            for user_id in dest.users:
                shared = await shared_guild_ids_for_user(user_id)
                if not (shared - watched_server_ids):
                    warnings.append(
                        StartupWarning(
                            code="dm_no_unwatched_shared_server",
                            message=(
                                f"Discord DM recipient {user_id} (destination {dest.name!r}) "
                                "shares no unwatched server with the watcher; DMs will stop if "
                                "the watcher is removed from the watched server."
                            ),
                        )
                    )

    return tuple(warnings)

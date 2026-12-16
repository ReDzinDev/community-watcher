"""Discord direct-message delivery sender with per-recipient refusal isolation."""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable
from typing import cast

import aiohttp

from community_watcher.config import DiscordDmAlertConfig
from community_watcher.delivery.base import (
    Delivered,
    DeliveredWithRefusal,
    DeliveryOutcome,
    PartialRetry,
    RateLimited,
    Refused,
    TransientError,
    parse_retry_after,
)

logger = logging.getLogger(__name__)

DISCORD_CANNOT_DM_USER_CODE = 50007

DmTransportFn = Callable[[str, str, dict[str, list[str]]], Awaitable[None]]


class DmSendError(Exception):
    """Structured error raised by a Discord DM transport without exposing secrets."""

    def __init__(
        self,
        *,
        status: int | None = None,
        error_code: int | None = None,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(f"Discord DM error status={status} code={error_code}")
        self.status = status
        self.error_code = error_code
        self.retry_after = retry_after


class DiscordDmSender:
    """Sends alerts via Discord DMs, isolating 50007 refusals per recipient."""

    def __init__(
        self,
        config: DiscordDmAlertConfig,
        *,
        transport: DmTransportFn | None = None,
    ) -> None:
        self._config = config
        self._transport = transport

    @property
    def name(self) -> str:
        return self._config.name

    @property
    def is_enabled(self) -> bool:
        return True

    @property
    def startup_disabled_reason(self) -> str | None:
        return None

    def set_transport(self, transport: DmTransportFn) -> None:
        """Bind the live Discord DM transport once the gateway client is initialized."""
        self._transport = transport

    async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> DeliveryOutcome:
        _ = session
        if self._transport is None:
            logger.warning("delivery destination=%s error=TransportNotReady", self.name)
            return TransientError(error_type="TransportNotReady")

        try:
            parsed: object = json.loads(payload_json)
        except json.JSONDecodeError:
            logger.error("delivery destination=%s error=InvalidOutboxPayload", self.name)
            return Refused(error_type="InvalidOutboxPayload")
        if not isinstance(parsed, dict):
            return Refused(error_type="InvalidOutboxPayload")
        data = cast(dict[str, object], parsed)

        content = str(data.get("content", ""))
        active_users = set(self._config.users)
        raw_users = data.get("users")
        had_recipients = False
        if not isinstance(raw_users, list):
            users = list(self._config.users)
        else:
            queued_users = [str(u) for u in cast(list[object], raw_users)]
            had_recipients = bool(queued_users)
            users = [u for u in queued_users if u in active_users]
        if not users and had_recipients:
            logger.error("delivery destination=%s error=NoActiveRecipients", self.name)
            return Refused(error_type="NoActiveRecipients")

        allowed_mentions: dict[str, list[str]] = {"parse": [], "roles": [], "users": []}

        # Restore prior partial-batch refusal state so a retry never falsely reports recovery.
        delivered_any = bool(data.get("had_delivery", False))
        refused_any = bool(data.get("had_refusal", False))
        raw_status = data.get("refusal_status")
        last_refusal_status: int | None = (
            raw_status if isinstance(raw_status, int) and not isinstance(raw_status, bool) else None
        )
        raw_err = data.get("refusal_error_type")
        last_refusal_type = raw_err if isinstance(raw_err, str) and raw_err else "DiscordDmRefused"

        def _make_partial(
            remaining: list[str], outcome: RateLimited | TransientError
        ) -> PartialRetry:
            return PartialRetry(
                remaining_payload_json=json.dumps(
                    {
                        "content": content,
                        "allowed_mentions": allowed_mentions,
                        "users": remaining,
                        "had_delivery": delivered_any,
                        "had_refusal": refused_any,
                        "refusal_status": last_refusal_status,
                        "refusal_error_type": last_refusal_type,
                    }
                ),
                outcome=outcome,
                refused_any=refused_any,
            )

        for idx, user_id in enumerate(users):
            try:
                await self._transport(user_id, content, allowed_mentions)
                delivered_any = True
            except DmSendError as exc:
                if exc.status == 429:
                    retry_after = parse_retry_after(None, exc.retry_after)
                    logger.warning(
                        "delivery destination=%s error=RateLimited status=429",
                        self.name,
                    )
                    rl = RateLimited(retry_after=retry_after)
                    if idx == 0 and not refused_any and not delivered_any:
                        return rl
                    return _make_partial(users[idx:], rl)
                if exc.error_code == DISCORD_CANNOT_DM_USER_CODE or (
                    exc.status is not None and 400 <= exc.status < 500
                ):
                    err_type = (
                        "DiscordError50007"
                        if exc.error_code == DISCORD_CANNOT_DM_USER_CODE
                        else "HttpRefused"
                    )
                    logger.error(
                        "delivery destination=%s error=%s status=%s",
                        self.name,
                        err_type,
                        exc.status,
                    )
                    refused_any = True
                    last_refusal_status = exc.status
                    last_refusal_type = err_type
                    continue

                logger.warning(
                    "delivery destination=%s error=DiscordDmTransient status=%s",
                    self.name,
                    exc.status,
                )
                te = TransientError(error_type="DiscordDmTransient", status=exc.status)
                if idx == 0 and not refused_any and not delivered_any:
                    return te
                return _make_partial(users[idx:], te)
            except Exception as exc:
                err_name = type(exc).__name__
                logger.warning("delivery destination=%s error=%s", self.name, err_name)
                te = TransientError(error_type=err_name)
                if idx == 0 and not refused_any and not delivered_any:
                    return te
                return _make_partial(users[idx:], te)

        if refused_any:
            if delivered_any:
                return DeliveredWithRefusal(
                    error_type=last_refusal_type, status=last_refusal_status
                )
            return Refused(error_type=last_refusal_type, status=last_refusal_status)
        return Delivered()

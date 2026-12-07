"""Slack incoming webhook delivery sender."""

from __future__ import annotations

import json
import logging

import aiohttp

from community_watcher.config import SlackAlertConfig
from community_watcher.delivery.base import (
    HTTP_TIMEOUT_SECONDS,
    Delivered,
    DeliveryOutcome,
    RateLimited,
    Refused,
    TransientError,
    parse_retry_after,
    read_capped,
)

logger = logging.getLogger(__name__)


class SlackSender:
    """Delivers rendered alerts to a Slack incoming webhook."""

    def __init__(
        self,
        config: SlackAlertConfig,
        *,
        endpoint_override: str | None = None,
        timeout_seconds: float = HTTP_TIMEOUT_SECONDS,
    ) -> None:
        self._config = config
        if endpoint_override is not None:
            self._endpoint = endpoint_override
        else:
            url = config.webhook_url.get_secret_value()
            if not url.startswith("https://"):
                raise ValueError(f"Slack destination {config.name!r} requires an https:// URL")
            self._endpoint = url
        self._timeout_seconds = timeout_seconds

    @property
    def name(self) -> str:
        return self._config.name

    @property
    def is_enabled(self) -> bool:
        return True

    @property
    def startup_disabled_reason(self) -> str | None:
        return None

    async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> DeliveryOutcome:
        try:
            body: object = json.loads(payload_json)
        except json.JSONDecodeError:
            logger.error("delivery destination=%s error=InvalidOutboxPayload", self.name)
            return Refused(error_type="InvalidOutboxPayload")

        timeout = aiohttp.ClientTimeout(total=self._timeout_seconds)
        try:
            async with session.post(
                self._endpoint,
                json=body,
                timeout=timeout,
                allow_redirects=False,
            ) as resp:
                await read_capped(resp)
                status = resp.status
                if 200 <= status < 300:
                    return Delivered()
                if 300 <= status < 400:
                    logger.error(
                        "delivery destination=%s error=HttpRedirect status=%d",
                        self.name,
                        status,
                    )
                    return Refused(error_type="HttpRedirect", status=status)
                if status == 429:
                    retry_after = parse_retry_after(resp.headers.get("Retry-After"))
                    logger.warning(
                        "delivery destination=%s error=RateLimited status=%d",
                        self.name,
                        status,
                    )
                    return RateLimited(retry_after=retry_after)
                if 400 <= status < 500:
                    logger.error(
                        "delivery destination=%s error=HttpRefused status=%d",
                        self.name,
                        status,
                    )
                    return Refused(error_type="HttpRefused", status=status)
                logger.warning(
                    "delivery destination=%s error=HttpServerError status=%d",
                    self.name,
                    status,
                )
                return TransientError(error_type="HttpServerError", status=status)
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            err_name = type(exc).__name__
            logger.warning("delivery destination=%s error=%s", self.name, err_name)
            return TransientError(error_type=err_name)

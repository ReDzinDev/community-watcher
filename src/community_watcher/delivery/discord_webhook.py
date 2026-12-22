"""Discord incoming webhook delivery sender."""

from __future__ import annotations

import aiohttp

from community_watcher.config import DiscordWebhookAlertConfig
from community_watcher.delivery.base import (
    HTTP_TIMEOUT_SECONDS,
    DeliveryOutcome,
    post_json,
)


class DiscordWebhookSender:
    """Delivers rendered alerts to a validated Discord webhook URL."""

    def __init__(
        self,
        config: DiscordWebhookAlertConfig,
        *,
        endpoint_override: str | None = None,
        timeout_seconds: float = HTTP_TIMEOUT_SECONDS,
    ) -> None:
        self._config = config
        if endpoint_override is not None:
            self._endpoint = endpoint_override
        else:
            url = config.webhook_url.get_secret_value()
            if not url.startswith("https://discord.com/api/webhooks/"):
                raise ValueError(
                    f"Discord webhook destination {config.name!r} requires a discord.com URL"
                )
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
        return await post_json(
            session,
            self._endpoint,
            payload_json,
            destination=self.name,
            timeout_seconds=self._timeout_seconds,
        )

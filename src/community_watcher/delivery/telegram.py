"""Telegram Bot API delivery sender with token validation, entity fallback, and migration."""

from __future__ import annotations

import json
import logging
import re
from typing import cast
from urllib.parse import quote

import aiohttp

from community_watcher.config import TelegramAlertConfig
from community_watcher.delivery.base import (
    HTTP_TIMEOUT_SECONDS,
    ChatMigratedCallback,
    Delivered,
    DeliveryOutcome,
    RateLimited,
    Refused,
    TransientError,
    parse_retry_after,
    read_capped,
)

logger = logging.getLogger(__name__)

TELEGRAM_API_BASE = "https://api.telegram.org"
TELEGRAM_TOKEN_RE = re.compile(r"^[0-9]+:[A-Za-z0-9_-]{30,}\Z")
_STRIP_CHARS = " \t\r\n\ufeff"


def validate_telegram_token(raw_token: str) -> str | None:
    """Strip outer spaces, line breaks, and BOM; return valid token or None."""
    cleaned = raw_token.strip(_STRIP_CHARS)
    if TELEGRAM_TOKEN_RE.fullmatch(cleaned):
        return cleaned
    return None


def _parse_telegram_json(raw: bytes) -> dict[str, object]:
    try:
        parsed: object = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return {}
    return cast(dict[str, object], parsed) if isinstance(parsed, dict) else {}


def sanitize_telegram_description(payload: dict[str, object], token: str) -> str:
    """Extract Telegram's `description` field with control chars and token variants scrubbed."""
    desc = payload.get("description")
    if not isinstance(desc, str):
        return ""
    cleaned = "".join(
        " "
        if (ch in "\r\n\t\ufeff\u0085\u2028\u2029" or ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F)
        else ch
        for ch in desc
    )
    cleaned = " ".join(cleaned.split())
    if token:
        variants = [token, quote(token, safe="")]
        if ":" in token:
            secret_part = token.split(":", 1)[1]
            if secret_part:
                variants.append(secret_part)
        for variant in sorted(set(variants), key=len, reverse=True):
            cleaned = cleaned.replace(variant, "[REDACTED]")
    return cleaned[:200]


class TelegramSender:
    """Delivers rendered alerts via Telegram sendMessage."""

    def __init__(
        self,
        config: TelegramAlertConfig,
        *,
        api_base: str | None = None,
        on_chat_migrated: ChatMigratedCallback | None = None,
        timeout_seconds: float = HTTP_TIMEOUT_SECONDS,
    ) -> None:
        self._config = config
        if api_base is not None:
            self._api_base = api_base.rstrip("/")
        else:
            self._api_base = TELEGRAM_API_BASE
        self._timeout_seconds = timeout_seconds
        self._chat_id = config.chat_id
        self._on_chat_migrated = on_chat_migrated
        self._valid_token = validate_telegram_token(config.token.get_secret_value())
        self._disabled_reason = (
            None
            if self._valid_token is not None
            else "Telegram destination not started: the token isn't a valid bot token"
        )

    @property
    def name(self) -> str:
        return self._config.name

    @property
    def is_enabled(self) -> bool:
        return self._valid_token is not None

    @property
    def startup_disabled_reason(self) -> str | None:
        return self._disabled_reason

    @property
    def current_chat_id(self) -> str:
        return self._chat_id

    def set_chat_migrated_callback(self, callback: ChatMigratedCallback | None) -> None:
        self._on_chat_migrated = callback

    async def _post_message(
        self,
        *,
        session: aiohttp.ClientSession,
        token: str,
        text: str,
        parse_mode: str | None,
        disable_notification: bool,
    ) -> tuple[int, dict[str, object], str | None]:
        url = f"{self._api_base}/bot{token}/sendMessage"
        req_body: dict[str, object] = {
            "chat_id": self._chat_id,
            "text": text,
            "disable_web_page_preview": True,
            "disable_notification": disable_notification,
        }
        if parse_mode is not None:
            req_body["parse_mode"] = parse_mode

        timeout = aiohttp.ClientTimeout(total=self._timeout_seconds)
        async with session.post(
            url,
            json=req_body,
            timeout=timeout,
            allow_redirects=False,
        ) as resp:
            raw = await read_capped(resp)
            return resp.status, _parse_telegram_json(raw), resp.headers.get("Retry-After")

    async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> DeliveryOutcome:
        if self._valid_token is None:
            return Refused(error_type="InvalidTelegramToken")

        try:
            parsed: object = json.loads(payload_json)
        except json.JSONDecodeError:
            logger.error("delivery destination=%s error=InvalidOutboxPayload", self.name)
            return Refused(error_type="InvalidOutboxPayload")
        if not isinstance(parsed, dict):
            return Refused(error_type="InvalidOutboxPayload")
        data = cast(dict[str, object], parsed)

        html_text = str(data.get("html", ""))
        plain_text = str(data.get("plain", html_text))
        disable_notification = bool(data.get("disable_notification", False))

        return await self._send_with_fallbacks(
            session=session,
            token=self._valid_token,
            html_text=html_text,
            plain_text=plain_text,
            disable_notification=disable_notification,
            allow_plain_fallback=True,
            allow_migration=True,
        )

    async def _send_with_fallbacks(
        self,
        *,
        session: aiohttp.ClientSession,
        token: str,
        html_text: str,
        plain_text: str,
        disable_notification: bool,
        allow_plain_fallback: bool,
        allow_migration: bool,
    ) -> DeliveryOutcome:
        try:
            status, body, retry_hdr = await self._post_message(
                session=session,
                token=token,
                text=html_text if allow_plain_fallback else plain_text,
                parse_mode="HTML" if allow_plain_fallback else None,
                disable_notification=disable_notification,
            )
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            err_name = type(exc).__name__
            logger.warning("delivery destination=%s error=%s", self.name, err_name)
            return TransientError(error_type=err_name)

        if 200 <= status < 300 and body.get("ok") is True:
            return Delivered()

        params_obj = body.get("parameters")
        params = cast(dict[str, object], params_obj) if isinstance(params_obj, dict) else {}
        desc = sanitize_telegram_description(body, token)

        if 300 <= status < 400:
            logger.error(
                "delivery destination=%s error=HttpRedirect status=%d",
                self.name,
                status,
            )
            return Refused(error_type="HttpRedirect", status=status)

        if status == 429:
            retry_after = parse_retry_after(retry_hdr, params.get("retry_after"))
            logger.warning(
                "delivery destination=%s error=RateLimited status=%d description=%s",
                self.name,
                status,
                desc,
            )
            return RateLimited(retry_after=retry_after)

        if status == 400 and allow_migration and "migrate_to_chat_id" in params:
            migrated_raw = params["migrate_to_chat_id"]
            if (
                isinstance(migrated_raw, int)
                and not isinstance(migrated_raw, bool)
                and migrated_raw != 0
            ):
                old_chat_id = self._chat_id
                self._chat_id = str(migrated_raw)
                logger.warning(
                    "delivery destination=%s error=ChatMigrated status=%d description=%s",
                    self.name,
                    status,
                    desc,
                )
                if self._on_chat_migrated is not None:
                    self._on_chat_migrated(self.name, old_chat_id, self._chat_id)
                return await self._send_with_fallbacks(
                    session=session,
                    token=token,
                    html_text=html_text,
                    plain_text=plain_text,
                    disable_notification=disable_notification,
                    allow_plain_fallback=allow_plain_fallback,
                    allow_migration=False,
                )

        if status == 400 and allow_plain_fallback and "can't parse entities" in desc.lower():
            logger.warning(
                "delivery destination=%s error=ParseEntitiesFallback status=%d description=%s",
                self.name,
                status,
                desc,
            )
            return await self._send_with_fallbacks(
                session=session,
                token=token,
                html_text=html_text,
                plain_text=plain_text,
                disable_notification=disable_notification,
                allow_plain_fallback=False,
                allow_migration=allow_migration,
            )

        if 400 <= status < 500:
            logger.error(
                "delivery destination=%s error=HttpRefused status=%d description=%s",
                self.name,
                status,
                desc,
            )
            return Refused(error_type="HttpRefused", status=status, detail=desc)

        logger.warning(
            "delivery destination=%s error=HttpServerError status=%d description=%s",
            self.name,
            status,
            desc,
        )
        return TransientError(error_type="HttpServerError", status=status, detail=desc)

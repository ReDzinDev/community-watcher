"""Shared delivery outcome types, HTTP safety limits, and sender protocol."""

from __future__ import annotations

import json
import logging
import math
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol, cast

import aiohttp

logger = logging.getLogger(__name__)

HTTP_TIMEOUT_SECONDS = 10.0
MAX_RESPONSE_BYTES = 1_048_576  # 1 MB response cap (security policy rule 7)
DEFAULT_RETRY_AFTER_SECONDS = 5.0
MIN_RETRY_AFTER_SECONDS = 0.05
MAX_RETRY_AFTER_SECONDS = 300.0


@dataclass(frozen=True, slots=True)
class Delivered:
    """Message delivered cleanly to the destination."""


@dataclass(frozen=True, slots=True)
class DeliveredWithRefusal:
    """Batch finished (nothing left to retry) but at least one recipient refused."""

    error_type: str
    status: int | None = None
    detail: str = ""


@dataclass(frozen=True, slots=True)
class RateLimited:
    """HTTP 429 rate limit; retry after `retry_after` seconds."""

    retry_after: float


@dataclass(frozen=True, slots=True)
class TransientError:
    """5xx or network/timeout error; retry with exponential backoff."""

    error_type: str
    status: int | None = None
    detail: str = ""


@dataclass(frozen=True, slots=True)
class Refused:
    """Non-429 4xx, blocked redirect, or Discord 50007 permanent refusal; do not retry."""

    error_type: str
    status: int | None = None
    detail: str = ""


@dataclass(frozen=True, slots=True)
class PartialRetry:
    """Subset of recipients still need retry; persist trimmed payload JSON."""

    remaining_payload_json: str
    outcome: RateLimited | TransientError
    refused_any: bool = False


DeliveryOutcome = (
    Delivered | DeliveredWithRefusal | RateLimited | TransientError | Refused | PartialRetry
)

ChatMigratedCallback = Callable[[str, str, str], None]


class DestinationSender(Protocol):
    """Transport interface implemented by each alert destination."""

    @property
    def name(self) -> str: ...

    @property
    def is_enabled(self) -> bool: ...

    @property
    def startup_disabled_reason(self) -> str | None: ...

    async def send(
        self, payload_json: str, *, session: aiohttp.ClientSession
    ) -> DeliveryOutcome: ...


async def read_capped(
    response: aiohttp.ClientResponse,
    limit: int = MAX_RESPONSE_BYTES,
) -> bytes:
    """Read strictly at most `limit` bytes from an HTTP response body."""
    chunks: list[bytes] = []
    remaining = limit
    while remaining > 0:
        chunk = await response.content.read(min(16_384, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def parse_retry_after(
    header_value: str | None,
    json_value: object = None,
) -> float:
    """Parse a finite Retry-After delay (seconds) from JSON or header, clamped safely."""
    raw: float | None = None
    if isinstance(json_value, (int, float)) and not isinstance(json_value, bool):
        candidate = float(json_value)
        if math.isfinite(candidate):
            raw = candidate
    elif isinstance(json_value, str):
        try:
            candidate = float(json_value.strip())
            if math.isfinite(candidate):
                raw = candidate
        except ValueError:
            raw = None

    if raw is None and header_value is not None:
        try:
            candidate = float(header_value.strip())
            if math.isfinite(candidate):
                raw = candidate
        except ValueError:
            raw = None

    if raw is None:
        return DEFAULT_RETRY_AFTER_SECONDS
    return max(MIN_RETRY_AFTER_SECONDS, min(raw, MAX_RETRY_AFTER_SECONDS))


async def post_json(
    session: aiohttp.ClientSession,
    endpoint: str,
    payload_json: str,
    *,
    destination: str,
    timeout_seconds: float = HTTP_TIMEOUT_SECONDS,
) -> DeliveryOutcome:
    """POST JSON without redirects and classify the HTTP outcome for webhook senders."""
    try:
        body: object = json.loads(payload_json)
    except json.JSONDecodeError:
        logger.error("delivery destination=%s error=InvalidOutboxPayload", destination)
        return Refused(error_type="InvalidOutboxPayload")

    timeout = aiohttp.ClientTimeout(total=timeout_seconds)
    try:
        async with session.post(
            endpoint,
            json=body,
            timeout=timeout,
            allow_redirects=False,
        ) as resp:
            raw = await read_capped(resp)
            status = resp.status
            if 200 <= status < 300:
                return Delivered()
            if 300 <= status < 400:
                logger.error(
                    "delivery destination=%s error=HttpRedirect status=%d",
                    destination,
                    status,
                )
                return Refused(error_type="HttpRedirect", status=status)
            if status == 429:
                retry_json: object = None
                try:
                    parsed: object = json.loads(raw.decode("utf-8", errors="replace"))
                    if isinstance(parsed, dict):
                        retry_json = cast(dict[str, object], parsed).get("retry_after")
                except json.JSONDecodeError:
                    retry_json = None
                retry_after = parse_retry_after(resp.headers.get("Retry-After"), retry_json)
                logger.warning(
                    "delivery destination=%s error=RateLimited status=%d",
                    destination,
                    status,
                )
                return RateLimited(retry_after=retry_after)
            if 400 <= status < 500:
                logger.error(
                    "delivery destination=%s error=HttpRefused status=%d",
                    destination,
                    status,
                )
                return Refused(error_type="HttpRefused", status=status)
            logger.warning(
                "delivery destination=%s error=HttpServerError status=%d",
                destination,
                status,
            )
            return TransientError(error_type="HttpServerError", status=status)
    except (aiohttp.ClientError, TimeoutError, OSError) as exc:
        err_name = type(exc).__name__
        logger.warning("delivery destination=%s error=%s", destination, err_name)
        return TransientError(error_type=err_name)

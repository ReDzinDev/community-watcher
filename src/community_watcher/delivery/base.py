"""Shared delivery outcome types, HTTP safety limits, and sender protocol."""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

import aiohttp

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

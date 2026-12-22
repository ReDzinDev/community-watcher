"""Shared input validation: Slack/Telegram mentions, HTTPS URLs, and control characters."""

from __future__ import annotations

import re
from urllib.parse import urlparse

_SLACK_MENTION_TOKEN_RE = re.compile(
    r"^(?:<!(?:here|channel|everyone)>|<@[UW][A-Z0-9]{1,32}>|<!subteam\^S[A-Z0-9]{1,32}>)\Z"
)
_TELEGRAM_MENTION_TOKEN_RE = re.compile(r"^@[A-Za-z0-9_]{3,32}\Z")
_MAX_MENTION_TOKENS = 10

URL_FORBIDDEN_CHARS = frozenset("<>|\"'()`{}\\")
_STRIP_CHARS = " \t\r\n\ufeff"


def _has_ctrl(value: str) -> bool:
    return any(
        ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F or ch in "\ufeff\u0085\u2028\u2029" for ch in value
    )


def validate_slack_mention(raw: str) -> str:
    """Validate Slack mention tokens (only <!here>, <!channel>, <!everyone>, <@U...>, subteams)."""
    if _has_ctrl(raw):
        raise ValueError(
            "slack_mention must contain only Slack mention tokens "
            "(e.g., <!here>, <!channel>, <@U12345>)"
        )
    tokens = raw.strip().split()
    if not tokens or len(tokens) > _MAX_MENTION_TOKENS:
        raise ValueError(
            "slack_mention must contain 1 to 10 Slack mention tokens "
            "(e.g., <!here>, <!channel>, <@U12345>)"
        )
    for tok in tokens:
        if not _SLACK_MENTION_TOKEN_RE.fullmatch(tok):
            raise ValueError(
                "slack_mention must contain only Slack mention tokens "
                "(e.g., <!here>, <!channel>, <@U12345>, <!subteam^S12345>)"
            )
    return " ".join(tokens)


def validate_telegram_mention(raw: str) -> str:
    """Validate Telegram mention tokens (only space-separated @username handles)."""
    if _has_ctrl(raw):
        raise ValueError("telegram_mention must contain only @username handles")
    tokens = raw.strip().split()
    if not tokens or len(tokens) > _MAX_MENTION_TOKENS:
        raise ValueError("telegram_mention must contain 1 to 10 @username handles")
    for tok in tokens:
        if not _TELEGRAM_MENTION_TOKEN_RE.fullmatch(tok):
            raise ValueError("telegram_mention must contain only valid @username handles")
    return " ".join(tokens)


def has_control_or_space(value: str) -> bool:
    """Return True if `value` contains whitespace, BOM, or a control character."""
    return any(
        ch.isspace() or ch == "\ufeff" or ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in value
    )


def is_valid_https_url(url: str, *, forbid_link_chars: bool = False) -> bool:
    """Return True for an absolute https:// URL with a host, no credentials, and a valid port."""
    if (
        not url
        or has_control_or_space(url)
        or (forbid_link_chars and any(ch in URL_FORBIDDEN_CHARS for ch in url))
    ):
        return False
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return False
    return (
        parsed.scheme == "https"
        and bool(parsed.hostname)
        and "\\" not in parsed.netloc
        and parsed.username is None
        and parsed.password is None
        and (port is None or 1 <= port <= 65535)
    )

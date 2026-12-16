"""Strict Slack and Telegram mention-token validation shared by config and /setup."""

from __future__ import annotations

import re

_SLACK_MENTION_TOKEN_RE = re.compile(
    r"^(?:<!(?:here|channel|everyone)>|<@[UW][A-Z0-9]{1,32}>|<!subteam\^S[A-Z0-9]{1,32}>)\Z"
)
_TELEGRAM_MENTION_TOKEN_RE = re.compile(r"^@[A-Za-z0-9_]{3,32}\Z")
_MAX_MENTION_TOKENS = 10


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

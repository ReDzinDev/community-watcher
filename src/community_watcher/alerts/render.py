"""Per-destination escaping and rendering (Slack mrkdwn, Telegram HTML, Discord markdown)."""

from __future__ import annotations

import html
import re
import unicodedata
from collections.abc import Collection
from dataclasses import dataclass
from urllib.parse import urlparse

from community_watcher.alerts.model import Alert, AlertLink
from community_watcher.config import (
    AlertDestinationConfig,
    DiscordDmAlertConfig,
    DiscordWebhookAlertConfig,
    Severity,
    SlackAlertConfig,
    TelegramAlertConfig,
)

DISCORD_MAX_CHARS = 2_000
TELEGRAM_MAX_VISIBLE_CHARS = 4_096
SLACK_MAX_CHARS = 40_000

_ZWSP = "\u200b"

_NEWLINE_RE = re.compile(r"[\r\n\t\x0b\x0c\u0085\u2028\u2029]+")
_STRIP_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\ufeff\u202a-\u202e\u2066-\u2069]")
_SCHEME_RE = re.compile(r"://")
_MAILTO_RE = re.compile(r"(?i)mailto:")
_WWW_RE = re.compile(r"(?i)www\.")
_DOMAIN_DOT_CHARS = frozenset(".\u3002\uff0e\uff61")
_TG_COMMAND_RE = re.compile(r"(^|[^\w/])/([A-Za-z0-9_])")
_DISCORD_META_RE = re.compile(r"([\\*_~`|<>[\]()#\-+=])")
_DISCORD_ORDERED_LIST_RE = re.compile(r"^(\s*[0-9]+)\.")

_DISCORD_MSG_URL_RE = re.compile(
    r"^https://discord\.com/channels/[0-9]{15,21}/[0-9]{15,21}/[0-9]{15,21}\Z"
)
_URL_FORBIDDEN_CHARS = frozenset("<>|\"'()`{}\\")

_HTML_TOKEN_RE = re.compile(
    r"(</?[a-zA-Z][a-zA-Z0-9]*(?:\s+[^>]*)?>|&(?:[a-zA-Z]+|#[0-9]+|#x[0-9a-fA-F]+);|.)",
    re.DOTALL,
)
_OPEN_TAG_RE = re.compile(r"^<([a-zA-Z][a-zA-Z0-9]*)\b")
_CLOSE_TAG_RE = re.compile(r"^</([a-zA-Z][a-zA-Z0-9]*)>$")


@dataclass(frozen=True, slots=True)
class DiscordPayload:
    """Rendered Discord message content and strict allowed_mentions object."""

    content: str
    allowed_mentions: dict[str, list[str]]


def _sanitize_inline(text: str) -> str:
    normalized = unicodedata.normalize("NFC", text)
    cleaned = _NEWLINE_RE.sub(" ", normalized)
    return _STRIP_CTRL_RE.sub("", cleaned)


def _is_word_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _defang_domain_dots(text: str) -> str:
    if not any(ch in _DOMAIN_DOT_CHARS for ch in text):
        return text
    out: list[str] = []
    n = len(text)
    for i, ch in enumerate(text):
        out.append(ch)
        if ch in _DOMAIN_DOT_CHARS and 0 < i < n - 1 and _is_word_char(text[i + 1]):
            j = i - 1
            while j >= 0 and unicodedata.category(text[j]) in {"Mn", "Mc"}:
                j -= 1
            if j >= 0 and _is_word_char(text[j]):
                out.append(_ZWSP)
    return "".join(out)


def _defang_urls(text: str) -> str:
    out = _SCHEME_RE.sub(f":{_ZWSP}//", text)
    out = _MAILTO_RE.sub(lambda m: f"{m.group(0)[:-1]}{_ZWSP}:", out)
    out = _WWW_RE.sub(lambda m: f"{m.group(0)[:-1]}{_ZWSP}.", out)
    return _defang_domain_dots(out)


def escape_slack(text: str) -> str:
    """Escape user-controlled text for Slack mrkdwn so no mention, link, or markup renders."""
    out = _defang_urls(_sanitize_inline(text))
    # Prefix &gt; with ZWSP so line-leading > or >>> never triggers a Slack blockquote.
    out = out.replace("&", "&amp;").replace("<", "&lt;").replace(">", f"{_ZWSP}&gt;")
    out = out.replace("@", f"@{_ZWSP}")
    # Slack mrkdwn has no backslash escape; replace delimiters (including |) with safe glyphs.
    out = (
        out.replace("*", "\u2217")
        .replace("_", "\uff3f")
        .replace("~", "\u02dc")
        .replace("`", "'")
        .replace("|", "\uff5c")
    )
    return out


def escape_telegram_html(text: str) -> str:
    """Escape text for Telegram HTML so no tag, mention, command, or link renders."""
    out = _defang_urls(_sanitize_inline(text))
    out = out.replace("@", f"@{_ZWSP}")
    out = _TG_COMMAND_RE.sub(rf"\1/{_ZWSP}\2", out)
    return html.escape(out, quote=True)


def escape_discord(text: str) -> str:
    """Escape user-controlled text for Discord markdown so no mention, link, or markup renders."""
    out = _defang_urls(_sanitize_inline(text))
    out = out.replace("@", f"@{_ZWSP}")
    out = _DISCORD_META_RE.sub(r"\\\1", out)
    return _DISCORD_ORDERED_LIST_RE.sub(r"\1\\.", out)


def escape_plain(text: str) -> str:
    """Sanitize user-controlled text for plain-text fallback (defanged URLs, mentions, commands)."""
    out = _defang_urls(_sanitize_inline(text))
    out = out.replace("@", f"@{_ZWSP}")
    return _TG_COMMAND_RE.sub(rf"\1/{_ZWSP}\2", out)


def is_allowed_link_url(url: str, allowed_status_urls: Collection[str] = ()) -> bool:
    """Allow only https:// links to discord.com messages, discordstatus.com, or status pages."""
    if not url or any(
        ch.isspace()
        or ch == "\ufeff"
        or ord(ch) < 32
        or 0x7F <= ord(ch) <= 0x9F
        or ch in _URL_FORBIDDEN_CHARS
        for ch in url
    ):
        return False
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return False
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or (port is not None and not (1 <= port <= 65535))
    ):
        return False
    if _DISCORD_MSG_URL_RE.fullmatch(url):
        return True
    host = parsed.hostname.lower()
    if (
        host in {"discordstatus.com", "www.discordstatus.com"}
        and port is None
        and ".." not in parsed.path.split("/")
    ):
        return True
    return url in allowed_status_urls


def _filter_links(
    links: tuple[AlertLink, ...],
    allowed_status_urls: Collection[str] = (),
) -> list[AlertLink]:
    return [link for link in links if is_allowed_link_url(link.url, allowed_status_urls)]


def _severity_badge(alert: Alert) -> str:
    prefix = "[TEST] " if alert.is_test else ""
    if alert.is_resolved:
        return f"{prefix}[RESOLVED]"
    if alert.severity is Severity.HIGH:
        return f"{prefix}[HIGH]"
    if alert.severity is Severity.MEDIUM:
        return f"{prefix}[MEDIUM]"
    return f"{prefix}[LOW]"


def visible_html_length(html_text: str) -> int:
    """Count visible characters in Telegram HTML (tags = 0, HTML entities = 1)."""
    count = 0
    for match in _HTML_TOKEN_RE.finditer(html_text):
        token = match.group(0)
        if token.startswith("<") and token.endswith(">"):
            continue
        count += 1
    return count


def truncate_telegram_html(html_text: str, limit: int = TELEGRAM_MAX_VISIBLE_CHARS) -> str:
    """Truncate Telegram HTML to `limit` visible characters without splitting tags or entities."""
    if visible_html_length(html_text) <= limit:
        return html_text
    if limit <= 1:
        return "…"[:limit]

    out: list[str] = []
    open_tags: list[tuple[str, int, int]] = []
    visible = 0
    budget = limit - 1

    for match in _HTML_TOKEN_RE.finditer(html_text):
        token = match.group(0)
        if token.startswith("<") and token.endswith(">"):
            close_m = _CLOSE_TAG_RE.match(token)
            if close_m is not None:
                if open_tags and open_tags[-1][0] == close_m.group(1):
                    open_tags.pop()
                    out.append(token)
                continue
            open_m = _OPEN_TAG_RE.match(token)
            if open_m is not None:
                if visible >= budget:
                    break
                open_tags.append((open_m.group(1), len(out), visible))
                out.append(token)
                continue
        if visible >= budget:
            break
        out.append(token)
        visible += 1

    while open_tags:
        tag_name, idx, opened_at_visible = open_tags.pop()
        if visible == opened_at_visible:
            del out[idx:]
        else:
            out.append(f"</{tag_name}>")

    out.append("…")
    return "".join(out)


def _truncate_discord(text: str, limit: int = DISCORD_MAX_CHARS) -> str:
    if len(text) <= limit:
        return text
    cut = text[: limit - 1]
    trailing_bs = len(cut) - len(cut.rstrip("\\"))
    if trailing_bs % 2 == 1:
        cut = cut[:-1]
    return cut + "…"


def _truncate_plain(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def render_slack(
    alert: Alert,
    config: SlackAlertConfig,
    *,
    allowed_status_urls: Collection[str] = (),
) -> str:
    """Render an Alert as Slack mrkdwn text."""
    parts: list[str] = []
    header_prefix = ""
    if alert.effective_mention and config.mention:
        header_prefix = f"{config.mention} "
    badge = _severity_badge(alert)
    title = escape_slack(alert.title).strip()
    header = f"{badge} {title}" if title else badge
    parts.append(f"{header_prefix}*{header}*")
    for line in alert.lines:
        parts.append(escape_slack(line))
    for link in _filter_links(alert.links, allowed_status_urls):
        safe_url = link.url.replace("&", "&amp;")
        parts.append(f"<{safe_url}|{escape_slack(link.label)}>")
    return _truncate_plain("\n".join(parts), SLACK_MAX_CHARS)


def render_telegram_html(
    alert: Alert,
    config: TelegramAlertConfig,
    *,
    allowed_status_urls: Collection[str] = (),
) -> str:
    """Render an Alert as Telegram HTML (cut at 4,096 visible characters)."""
    parts: list[str] = []
    header_prefix = ""
    if alert.effective_mention and config.mention:
        header_prefix = f"{html.escape(config.mention, quote=True)} "
    badge = html.escape(_severity_badge(alert), quote=True)
    title = escape_telegram_html(alert.title).strip()
    header = f"{badge} {title}" if title else badge
    parts.append(f"{header_prefix}<b>{header}</b>")
    for line in alert.lines:
        parts.append(escape_telegram_html(line))
    for link in _filter_links(alert.links, allowed_status_urls):
        safe_url = html.escape(link.url, quote=True)
        parts.append(f'<a href="{safe_url}">{escape_telegram_html(link.label)}</a>')
    return truncate_telegram_html("\n".join(parts), TELEGRAM_MAX_VISIBLE_CHARS)


def render_telegram_plain(
    alert: Alert,
    config: TelegramAlertConfig,
    *,
    allowed_status_urls: Collection[str] = (),
) -> str:
    """Render an Alert as plain text for Telegram 'can't parse entities' fallback."""
    parts: list[str] = []
    header_prefix = ""
    if alert.effective_mention and config.mention:
        header_prefix = f"{config.mention} "
    title = escape_plain(alert.title).strip()
    header = f"{_severity_badge(alert)} {title}" if title else _severity_badge(alert)
    parts.append(f"{header_prefix}{header}")
    for line in alert.lines:
        parts.append(escape_plain(line))
    for link in _filter_links(alert.links, allowed_status_urls):
        parts.append(f"{escape_plain(link.label)}: {link.url}")
    return _truncate_plain("\n".join(parts), TELEGRAM_MAX_VISIBLE_CHARS)


def render_discord_webhook(
    alert: Alert,
    config: DiscordWebhookAlertConfig,
    *,
    allowed_status_urls: Collection[str] = (),
) -> DiscordPayload:
    """Render an Alert for a Discord webhook (cut at 2,000 chars, strict allowed_mentions)."""
    mention_tokens: list[str] = []
    allowed_roles: list[str] = []
    allowed_users: list[str] = []

    if alert.effective_mention:
        if config.mention_role:
            mention_tokens.append(f"<@&{config.mention_role}>")
            allowed_roles.append(config.mention_role)
        for uid in config.mention_users:
            mention_tokens.append(f"<@{uid}>")
            allowed_users.append(uid)

    header_prefix = f"{' '.join(mention_tokens)} " if mention_tokens else ""
    title = escape_discord(alert.title).strip()
    header = f"{_severity_badge(alert)} {title}" if title else _severity_badge(alert)
    parts: list[str] = [f"{header_prefix}**{header}**"]
    for line in alert.lines:
        parts.append(escape_discord(line))
    for link in _filter_links(alert.links, allowed_status_urls):
        parts.append(f"[{escape_discord(link.label)}](<{link.url}>)")

    return DiscordPayload(
        content=_truncate_discord("\n".join(parts), DISCORD_MAX_CHARS),
        allowed_mentions={"parse": [], "roles": allowed_roles, "users": allowed_users},
    )


def render_discord_dm(
    alert: Alert,
    _config: DiscordDmAlertConfig,
    *,
    allowed_status_urls: Collection[str] = (),
) -> DiscordPayload:
    """Render an Alert for Discord DMs (mentions always disabled, cut at 2,000 chars)."""
    title = escape_discord(alert.title).strip()
    header = f"{_severity_badge(alert)} {title}" if title else _severity_badge(alert)
    parts: list[str] = [f"**{header}**"]
    for line in alert.lines:
        parts.append(escape_discord(line))
    for link in _filter_links(alert.links, allowed_status_urls):
        parts.append(f"[{escape_discord(link.label)}](<{link.url}>)")

    return DiscordPayload(
        content=_truncate_discord("\n".join(parts), DISCORD_MAX_CHARS),
        allowed_mentions={"parse": [], "roles": [], "users": []},
    )


def render_payload_for_destination(
    alert: Alert,
    destination: AlertDestinationConfig,
    *,
    allowed_status_urls: Collection[str] = (),
) -> dict[str, object]:
    """Serialize a destination-specific outbox payload dict for `alert`."""
    if isinstance(destination, SlackAlertConfig):
        return {
            "text": render_slack(alert, destination, allowed_status_urls=allowed_status_urls),
        }
    if isinstance(destination, TelegramAlertConfig):
        return {
            "html": render_telegram_html(
                alert, destination, allowed_status_urls=allowed_status_urls
            ),
            "plain": render_telegram_plain(
                alert, destination, allowed_status_urls=allowed_status_urls
            ),
            "disable_notification": alert.telegram_disable_notification,
        }
    if isinstance(destination, DiscordWebhookAlertConfig):
        payload = render_discord_webhook(
            alert, destination, allowed_status_urls=allowed_status_urls
        )
        return {
            "content": payload.content,
            "allowed_mentions": payload.allowed_mentions,
        }
    payload = render_discord_dm(alert, destination, allowed_status_urls=allowed_status_urls)
    return {
        "content": payload.content,
        "allowed_mentions": payload.allowed_mentions,
        "users": list(destination.users),
    }

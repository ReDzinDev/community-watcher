"""Command-line interface for community-watcher."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import datetime as dt
import json
import logging
import os
import signal
import sqlite3
import sys
import tempfile
from collections.abc import Awaitable, Callable, Generator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO, cast

import aiohttp
import yaml

from community_watcher.alerts.model import Alert
from community_watcher.config import (
    DISCORD_WEBHOOK_URL_RE,
    ENV_NAME_RE,
    TELEGRAM_CHAT_ID_RE,
    AppConfig,
    BotWatchModuleConfig,
    ConfigError,
    DiscordDmAlertConfig,
    DiscordWebhookAlertConfig,
    ModulesConfig,
    Severity,
    TelegramAlertConfig,
    extract_telegram_token_env,
    extract_telegram_token_env_from_text,
    load_config,
    load_config_from_text,
    load_modules,
    load_modules_from_text,
)
from community_watcher.core.channels import (
    READ_MESSAGE_HISTORY_BIT,
    VIEW_AUDIT_LOG_BIT,
    VIEW_CHANNEL_BIT,
    compute_watched_channels,
)
from community_watcher.delivery.base import (
    HTTP_TIMEOUT_SECONDS,
    MAX_RESPONSE_BYTES,
    DestinationSender,
    read_capped,
)
from community_watcher.delivery.outbox import DeliveryManager, SecretRedactingFilter
from community_watcher.delivery.telegram import (
    TELEGRAM_API_BASE,
    sanitize_telegram_description,
    validate_telegram_token,
)
from community_watcher.gateway import (
    DISCORD_STATUS_URL,
    DiscordAuthError,
    DiscordPyClient,
    DiscoveryReport,
    LiveCheckReport,
    RestDmTransport,
    WatcherRuntime,
    build_invite_url,
    fetch_statuspage_summary,
    inspect_for_discover,
    inspect_live_check,
    map_discord_fatal_error,
    mask_config_for_intents,
    required_intent_names,
    required_permission_names,
    required_permissions_int,
)
from community_watcher.health import (
    EX_CONFIG,
    HeartbeatPinger,
    StartupWarning,
    build_apply_failed_alert,
    build_apply_recovered_alert,
    build_startup_notice,
    collect_live_startup_warnings,
    collect_static_startup_warnings,
    fetch_discord_webhook_guild_id,
    handle_fatal_error,
    watcher_unhealthy_reason,
)
from community_watcher.presets import SNOWFLAKE_RE
from community_watcher.setup_state import (
    SetupController,
    load_zero_yaml_config,
    zero_yaml_env_secrets,
)
from community_watcher.store import Store, StoreError
from community_watcher.validation import has_control_or_space, is_valid_https_url

logger = logging.getLogger(__name__)

_STRIP_OUTER = " \t\r\n\ufeff"
_DEFAULT_DISCORD_ENV = "DISCORD_TOKEN"
GATEWAY_RETRY_INITIAL_SECONDS = 5.0
GATEWAY_RETRY_MAX_SECONDS = 60.0
_PERM_BITS: dict[str, int] = {
    "View Audit Log": VIEW_AUDIT_LOG_BIT,
    "View Channel": VIEW_CHANNEL_BIT,
    "Read Message History": READ_MESSAGE_HISTORY_BIT,
}
_DEFAULT_ALL_MODULES = ModulesConfig(
    bot_watch=BotWatchModuleConfig(enabled=True, offline=True),
    bot_added=True,
    channel_watch=True,
    people_watch=True,
    access_watch=True,
)


class SimulatedFatalDiscordError(Exception):
    """Test hook representing a fatal Discord auth/intent error without importing discord."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class CliDeps:
    """Optional injectable I/O hooks for deterministic CLI tests."""

    live_checker: Callable[[AppConfig], Awaitable[LiveCheckReport]] | None = None
    discoverer: Callable[[str], Awaitable[DiscoveryReport]] | None = None
    sender_factory: Callable[[AppConfig], Mapping[str, DestinationSender]] | None = None
    webhook_endpoint_overrides: Mapping[str, str] | None = None
    heartbeat_endpoint_override: str | None = None
    telegram_api_base: str | None = None
    client_factory: Callable[[AppConfig, Callable[[Any], Awaitable[None]]], Any] | None = None
    utc_clock: Callable[[], dt.datetime] | None = None
    gateway_retry_delay_seconds: float | None = None


@dataclass(frozen=True, slots=True)
class TelegramChatInfo:
    """Unique chat discovered from Telegram `getUpdates`."""

    chat_id: str
    chat_type: str
    label: str


class _UtcFormatter(logging.Formatter):
    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:
        ts = dt.datetime.fromtimestamp(record.created, tz=dt.UTC)
        return ts.strftime(datefmt or "%Y-%m-%dT%H:%M:%SZ")


def _register_handler_secrets(handler: logging.Handler, secrets: Sequence[str]) -> None:
    """Update any SecretRedactingFilter attached to `handler` with newly active secrets."""
    for flt in handler.filters:
        if isinstance(flt, SecretRedactingFilter):
            flt.add_secrets(secrets)


def configure_logging(
    *,
    secrets: Sequence[str] = (),
    stream: TextIO | None = None,
    replace_handlers: bool = False,
) -> logging.Handler:
    """Configure single-line UTC stdout logging with defense-in-depth secret redaction."""
    root = logging.getLogger()
    if replace_handlers:
        for existing in list(root.handlers):
            root.removeHandler(existing)

    handler = logging.StreamHandler(sys.stdout if stream is None else stream)
    handler.setFormatter(_UtcFormatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    redactor = SecretRedactingFilter(secrets)
    # Attach to the handler so all propagated records from child loggers are scrubbed.
    handler.addFilter(redactor)
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    logging.getLogger("discord").setLevel(logging.WARNING)
    logging.getLogger("aiohttp").setLevel(logging.WARNING)
    return handler


@contextlib.contextmanager
def _scoped_secret_redaction(
    secrets: Sequence[str],
    *,
    stream: TextIO,
) -> Generator[None, None, None]:
    """Attach a temporary stderr handler with SecretRedactingFilter for short-lived CLI commands."""
    root = logging.getLogger()
    handler = logging.StreamHandler(stream)
    handler.setLevel(logging.WARNING)
    handler.setFormatter(_UtcFormatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    handler.addFilter(SecretRedactingFilter(secrets))
    root.addHandler(handler)
    try:
        yield
    finally:
        root.removeHandler(handler)


def _sanitize_single_line(text: str) -> str:
    cleaned = "".join(
        " "
        if (ch in "\r\n\t\ufeff\u0085\u2028\u2029" or ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F)
        else ch
        for ch in text
    )
    return " ".join(cleaned.split())


def _is_valid_https_url(url: str) -> bool:
    cleaned = url.strip(_STRIP_OUTER)
    return bool(cleaned) and is_valid_https_url(cleaned)


def _allowed_status_urls(config: AppConfig) -> set[str]:
    return {DISCORD_STATUS_URL} | {
        bot.status_page for srv in config.servers for bot in srv.bots if bot.status_page is not None
    }


def _resolve_fatal_reason(exc: BaseException) -> str | None:
    if isinstance(exc, SimulatedFatalDiscordError):
        return exc.reason
    return map_discord_fatal_error(exc)


def _fatal_message_for_reason(reason: str) -> str:
    if reason == "token_rejected":
        return "Discord rejected the configured bot token; rotate or fix it before restarting."
    if reason == "privileged_intent_refused":
        return (
            "Discord refused a required privileged gateway intent (Guild Presences); "
            "enable it in the Discord Developer Portal or set WATCH_OFFLINE=false "
            "(or modules.bot_watch.offline: false in YAML)."
        )
    return f"Fatal Discord connection error ({reason})."


def build_test_alert_samples() -> tuple[Alert, ...]:
    """Return one `[TEST]`-marked sample of every alert kind, without mentions."""
    return (
        Alert(
            severity=Severity.HIGH,
            title="Wick removed from Example Server",
            lines=(
                "Wick (536991182035746816) in Example Server: "
                "kicked by AdminUser (100000000000000001)",
                "Sample test alert for bot removal.",
            ),
            mention=False,
            is_test=True,
            bypass_min_severity=True,
        ),
        Alert(
            severity=Severity.MEDIUM,
            title="Beemo is offline in Example Server",
            lines=(
                "Beemo (515067662028636170) in Example Server: offline for 10m",
                "Sample test alert for bot offline detection.",
            ),
            mention=False,
            is_test=True,
            bypass_min_severity=True,
        ),
        Alert(
            severity=Severity.HIGH,
            title="Bot added to Example Server: HelperBot",
            lines=(
                "Bot: HelperBot (900000000000000001)",
                "Added by: AdminUser (100000000000000001)",
                "Permissions: Ban Members, Kick Members, Manage Roles",
                "Sample test alert for bot added.",
            ),
            mention=False,
            is_test=True,
            bypass_min_severity=True,
        ),
        Alert(
            severity=Severity.HIGH,
            title="Unusual sender in #announcements (Example Server)",
            lines=(
                "Sender: NewAccount (900000000000000002)",
                "Sample test alert for an unusual sender in a read-only channel.",
            ),
            mention=False,
            is_test=True,
            bypass_min_severity=True,
        ),
        Alert(
            severity=Severity.LOW,
            title="Watching 2 bots and 3 channels in 1 servers",
            lines=(
                "No open incidents carried over from before restart.",
                "Sample test alert for watcher startup and health notifications.",
            ),
            mention=False,
            is_test=True,
            bypass_min_severity=True,
        ),
    )


def enqueue_test_alert_batch(
    delivery: DeliveryManager,
    samples: Sequence[Alert],
) -> tuple[int, int]:
    """Queue `[TEST]` samples and return (sample count, destinations actually enqueued)."""
    destination_count = 0
    for idx, sample in enumerate(samples):
        enqueued = delivery.enqueue(sample)
        if idx == 0:
            destination_count = enqueued
    return len(samples), destination_count


def render_discovered_config(
    report: DiscoveryReport,
    *,
    env: Mapping[str, str],
    discord_token_env: str = _DEFAULT_DISCORD_ENV,
) -> str:
    """Render discovery summary comments plus a valid starter `config.yaml`."""
    comment_lines: list[str] = [
        "# Discovered by community-watcher",
        f"# Application ID: {report.application_id}",
        f"# Servers found: {len(report.guilds)}",
    ]

    custom_bots: dict[str, dict[str, str]] = {}
    servers_yaml: list[dict[str, object]] = []

    for guild in report.guilds:
        safe_guild_name = _sanitize_single_line(guild.name) or guild.guild_id
        comment_lines.append(f"# Server: {safe_guild_name} ({guild.guild_id})")
        if guild.preset_bots:
            preset_desc = ", ".join(f"{b.preset_key} ({b.user_id})" for b in guild.preset_bots)
        else:
            preset_desc = "(none)"
        comment_lines.append(f"#   Preset bots: {preset_desc}")

        if guild.other_bots:
            other_desc = ", ".join(
                f"{_sanitize_single_line(b.name) or b.user_id} ({b.user_id})"
                for b in guild.other_bots
            )
        else:
            other_desc = "(none)"
        comment_lines.append(f"#   Other bots: {other_desc}")

        if guild.auto_channels:
            ch_desc = ", ".join(
                f"#{_sanitize_single_line(ch_name) or ch_id} ({ch_id})"
                for ch_id, ch_name in guild.auto_channels
            )
        else:
            ch_desc = "(none)"
        comment_lines.append(f"#   Automatic channels ({len(guild.auto_channels)}): {ch_desc}")

        bot_refs: list[str] = []
        seen_ids: set[str] = set()
        for bot in guild.preset_bots:
            if bot.user_id in seen_ids:
                continue
            seen_ids.add(bot.user_id)
            bot_refs.append(bot.preset_key if bot.preset_key is not None else bot.user_id)
        for bot in guild.other_bots:
            if bot.user_id in seen_ids:
                continue
            seen_ids.add(bot.user_id)
            bot_refs.append(bot.user_id)
            clean_name = _sanitize_single_line(bot.name) or f"Bot {bot.user_id}"
            custom_bots.setdefault(bot.user_id, {"name": clean_name})

        servers_yaml.append(
            {
                "id": guild.guild_id,
                "bots": bot_refs,
                "people": [],
                "channels": {
                    "auto": True,
                    "member_role": None,
                    "include": [],
                    "exclude": [],
                },
            }
        )

    alerts_yaml: list[dict[str, object]] = []
    raw_slack = env.get("SLACK_WEBHOOK_URL", "")
    if raw_slack and _is_valid_https_url(raw_slack):
        alerts_yaml.append(
            {
                "type": "slack",
                "name": "staff-slack",
                "webhook_env": "SLACK_WEBHOOK_URL",
                "mention": "<!here>",
                "min_severity": "low",
            }
        )

    raw_tg_token = env.get("TELEGRAM_BOT_TOKEN", "").strip(_STRIP_OUTER)
    raw_tg_chat = env.get("TELEGRAM_CHAT_ID", "").strip(_STRIP_OUTER)
    if raw_tg_token and TELEGRAM_CHAT_ID_RE.fullmatch(raw_tg_chat):
        alerts_yaml.append(
            {
                "type": "telegram",
                "token_env": "TELEGRAM_BOT_TOKEN",
                "chat_id": raw_tg_chat,
                "min_severity": "low",
            }
        )

    raw_dwh = env.get("DISCORD_ALERT_WEBHOOK", "").strip(_STRIP_OUTER)
    if raw_dwh and DISCORD_WEBHOOK_URL_RE.fullmatch(raw_dwh):
        alerts_yaml.append(
            {
                "type": "discord_webhook",
                "url_env": "DISCORD_ALERT_WEBHOOK",
                "min_severity": "low",
            }
        )

    if not alerts_yaml:
        owner_id = report.owner_id
        if owner_id is None:
            for guild in report.guilds:
                if guild.owner_id is not None and SNOWFLAKE_RE.fullmatch(guild.owner_id):
                    owner_id = guild.owner_id
                    break
        if owner_id is not None and SNOWFLAKE_RE.fullmatch(owner_id):
            comment_lines.append(
                "# No webhook env vars detected; defaulted alerts to Discord DM "
                "for the app/server owner."
            )
            comment_lines.append(
                "# Add a non-Discord destination (Slack or Telegram) before running in production."
            )
            alerts_yaml.append(
                {
                    "type": "discord_dm",
                    "users": [owner_id],
                    "min_severity": "low",
                }
            )
        else:
            comment_lines.append(
                "# Set SLACK_WEBHOOK_URL in your environment or edit alerts below."
            )
            alerts_yaml.append(
                {
                    "type": "slack",
                    "name": "staff-slack",
                    "webhook_env": "SLACK_WEBHOOK_URL",
                    "mention": "<!here>",
                    "min_severity": "low",
                }
            )

    doc: dict[str, object] = {
        "discord_token_env": discord_token_env,
        "modules": {
            "bot_watch": {"offline": True, "offline_after": "10m"},
            "bot_added": True,
            "channel_watch": True,
            "people_watch": True,
            "access_watch": True,
        },
    }
    if custom_bots:
        doc["custom_bots"] = custom_bots
    doc["servers"] = servers_yaml
    doc["alerts"] = alerts_yaml

    raw_hb = env.get("HEARTBEAT_URL", "")
    include_hb = bool(raw_hb and _is_valid_https_url(raw_hb))
    if include_hb:
        doc["heartbeat_url_env"] = "HEARTBEAT_URL"

    yaml_body: str = yaml.safe_dump(  # pyright: ignore[reportUnknownMemberType]
        doc, sort_keys=False, allow_unicode=True
    )
    header = "\n".join(comment_lines) + "\n\n"
    footer = "" if include_hb else "# heartbeat_url_env: HEARTBEAT_URL\n"
    return header + yaml_body + footer


def _extract_chats_from_updates(result: object) -> tuple[TelegramChatInfo, ...]:
    if not isinstance(result, list):
        return ()
    chats_by_id: dict[str, TelegramChatInfo] = {}
    for item in cast(list[object], result):
        if not isinstance(item, dict):
            continue
        upd = cast(dict[str, object], item)
        candidates: list[object] = []
        for field in (
            "message",
            "edited_message",
            "channel_post",
            "edited_channel_post",
            "my_chat_member",
            "chat_member",
        ):
            sub = upd.get(field)
            if isinstance(sub, dict):
                candidates.append(cast(dict[str, object], sub).get("chat"))
        cb = upd.get("callback_query")
        if isinstance(cb, dict):
            cb_msg = cast(dict[str, object], cb).get("message")
            if isinstance(cb_msg, dict):
                candidates.append(cast(dict[str, object], cb_msg).get("chat"))

        for chat_obj in candidates:
            if not isinstance(chat_obj, dict):
                continue
            chat = cast(dict[str, object], chat_obj)
            raw_id = chat.get("id")
            if isinstance(raw_id, bool) or not isinstance(raw_id, int):
                continue
            cid = str(raw_id)
            chat_type = str(chat.get("type") or "unknown")
            title = chat.get("title")
            username = chat.get("username")
            first_name = chat.get("first_name")
            if isinstance(title, str) and title.strip():
                label = _sanitize_single_line(title)
            elif isinstance(username, str) and username.strip():
                label = f"@{_sanitize_single_line(username)}"
            elif isinstance(first_name, str) and first_name.strip():
                label = _sanitize_single_line(first_name)
            else:
                label = "(unnamed)"
            chats_by_id[cid] = TelegramChatInfo(
                chat_id=cid,
                chat_type=_sanitize_single_line(chat_type),
                label=label,
            )
    return tuple(sorted(chats_by_id.values(), key=lambda c: c.chat_id))


async def fetch_telegram_chats(
    token: str,
    *,
    api_base: str = TELEGRAM_API_BASE,
    timeout_seconds: float = HTTP_TIMEOUT_SECONDS,
) -> tuple[TelegramChatInfo, ...]:
    """Call Telegram `getUpdates` safely (10s timeout, 1 MB cap, no redirects, no token leaks)."""
    url = f"{api_base.rstrip('/')}/bot{token}/getUpdates"
    timeout = aiohttp.ClientTimeout(total=timeout_seconds)
    async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as session:
        try:
            async with session.get(url, timeout=timeout, allow_redirects=False) as resp:
                raw = await read_capped(resp, MAX_RESPONSE_BYTES)
                status = resp.status
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            raise RuntimeError(f"Telegram API request failed ({type(exc).__name__})") from None

    try:
        parsed: object = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        parsed = {}
    payload = cast(dict[str, object], parsed) if isinstance(parsed, dict) else {}

    if 300 <= status < 400:
        raise RuntimeError(f"Telegram API refused redirect (HTTP {status})")
    if not (200 <= status < 300) or payload.get("ok") is not True:
        desc = sanitize_telegram_description(payload, token)
        suffix = f": {desc}" if desc else ""
        raise RuntimeError(f"Telegram getUpdates failed (HTTP {status}){suffix}")

    return _extract_chats_from_updates(payload.get("result"))


def _resolve_config_source(
    args: argparse.Namespace,
    env: Mapping[str, str],
) -> tuple[Path | None, str | None, bool]:
    """Resolve config source with precedence `--config` > `CONFIG_PATH` > `CONFIG_YAML`."""
    explicit_arg = getattr(args, "config", None)
    if explicit_arg is not None:
        return Path(str(explicit_arg)), None, True
    env_path = env.get("CONFIG_PATH", "").strip()
    if env_path:
        return Path(env_path), None, True
    env_yaml = env.get("CONFIG_YAML")
    if env_yaml is not None and env_yaml.strip(_STRIP_OUTER):
        return None, env_yaml.lstrip("\ufeff"), True
    return Path("config.yaml"), None, False


def _has_yaml_source(args: argparse.Namespace, env: Mapping[str, str]) -> bool:
    """Return True if an explicit YAML source or local `./config.yaml` exists."""
    cfg_path, inline_yaml, explicit = _resolve_config_source(args, env)
    if explicit or inline_yaml is not None:
        return True
    return cfg_path is not None and cfg_path.exists()


def _load_app_config(args: argparse.Namespace, env: Mapping[str, str]) -> AppConfig:
    cfg_path, inline_yaml, _ = _resolve_config_source(args, env)
    if inline_yaml is not None:
        return load_config_from_text(inline_yaml, env=env)
    if cfg_path is None:
        raise ConfigError("config: no configuration file path provided")
    return load_config(cfg_path, env=env)


def _load_app_config_or_zero_yaml(args: argparse.Namespace, env: Mapping[str, str]) -> AppConfig:
    """Load YAML config if present/explicit, otherwise load Zero-YAML env + SQLite state."""
    if _has_yaml_source(args, env):
        return _load_app_config(args, env)
    db_path = _resolve_data_dir(args, env) / "watcher.db"
    if db_path.exists():
        with Store(db_path) as store:
            return load_zero_yaml_config(env=env, store=store)
    return load_zero_yaml_config(env=env, store=None)


def _resolve_data_dir(args: argparse.Namespace, env: Mapping[str, str]) -> Path:
    explicit = getattr(args, "data_dir", None)
    if explicit is not None:
        return Path(str(explicit))
    return Path(env.get("DATA_DIR", "./data"))


def _cmd_permissions(
    args: argparse.Namespace,
    *,
    env: Mapping[str, str],
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    app_id_arg = getattr(args, "application_id", None)
    if app_id_arg is not None:
        app_id = str(app_id_arg).strip()
        if not SNOWFLAKE_RE.fullmatch(app_id):
            print(
                "Error: --application-id must be a 15-21 digit numeric Discord application ID",
                file=stderr,
            )
            return EX_CONFIG
    else:
        app_id = "<APPLICATION_ID>"

    cfg_path, inline_yaml, explicit = _resolve_config_source(args, env)
    used_default = False
    if inline_yaml is not None:
        try:
            modules = load_modules_from_text(inline_yaml)
        except ConfigError as exc:
            print(f"Configuration error: {exc}", file=stderr)
            return EX_CONFIG
    elif cfg_path is not None and (explicit or cfg_path.exists()):
        try:
            modules = load_modules(cfg_path)
        except ConfigError as exc:
            print(f"Configuration error: {exc}", file=stderr)
            return EX_CONFIG
    else:
        modules = _DEFAULT_ALL_MODULES
        used_default = True

    intents = required_intent_names(modules)
    perms = required_permission_names(modules)
    perms_int = required_permissions_int(modules)
    invite_url = build_invite_url(app_id, modules)

    if used_default:
        print(
            "Using default module settings (all modules enabled; pass --config to customize).",
            file=stdout,
        )
    print("Required Discord Gateway Intents:", file=stdout)
    for name in intents:
        print(f"  - {name}", file=stdout)
    print("Required Server Permissions:", file=stdout)
    if perms:
        for name in perms:
            bit = _PERM_BITS.get(name, 0)
            print(f"  - {name} ({bit})", file=stdout)
    else:
        print("  - (none)", file=stdout)
    print(f"Permissions integer: {perms_int}", file=stdout)
    print(f"Invite URL: {invite_url}", file=stdout)
    return 0


async def _cmd_check(
    args: argparse.Namespace,
    *,
    env: Mapping[str, str],
    stdout: TextIO,
    stderr: TextIO,
    deps: CliDeps,
) -> int:
    try:
        config = _load_app_config_or_zero_yaml(args, env)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=stderr)
        return EX_CONFIG
    except (StoreError, sqlite3.Error, OSError) as exc:
        print(f"Storage error: {type(exc).__name__}", file=stderr)
        return EX_CONFIG

    warnings: list[StartupWarning] = list(
        collect_static_startup_warnings(config, env=None if _has_yaml_source(args, env) else env)
    )
    for dest in config.alerts:
        if isinstance(dest, TelegramAlertConfig) and (
            validate_telegram_token(dest.token.get_secret_value()) is None
        ):
            warnings.append(
                StartupWarning(
                    code="invalid_telegram_token",
                    message=(
                        f"Telegram destination {dest.name!r} ({dest.token_env}) does not match "
                        "a valid Telegram bot token and will stay disabled at runtime."
                    ),
                )
            )

    offline = bool(getattr(args, "offline", False))
    if offline:
        for warn in warnings:
            print(f"WARNING: {warn.message}", file=stdout)
        bot_count = (
            sum(len(s.bots) for s in config.servers) if config.modules.bot_watch.enabled else 0
        )
        print(
            f"OK (offline): {len(config.servers)} server(s), {bot_count} watched bot(s), "
            f"{len(config.alerts)} alert destination(s).",
            file=stdout,
        )
        return 0

    with _scoped_secret_redaction(config.secret_values(), stream=stderr):
        checker = deps.live_checker or inspect_live_check
        try:
            report = await checker(config)
        except DiscordAuthError:
            print(
                f"Configuration error: {config.discord_token_env} (discord_token): "
                "Discord rejected the bot token.",
                file=stderr,
            )
            return EX_CONFIG
        except Exception as exc:
            print(f"Discord check failed: {type(exc).__name__}", file=stderr)
            return EX_CONFIG

        errors: list[str] = []
        if config.modules.bot_watch.offline_enabled and not report.presence_intent_enabled:
            errors.append(
                "modules.bot_watch.offline: Guild Presences privileged intent is disabled "
                "in the Discord Developer Portal."
            )

        needs_audit = config.modules.needs_audit_log
        needs_channels = config.modules.channel_watch
        for g in report.guilds:
            if not g.present:
                errors.append(
                    f"servers[{g.guild_id}]: {g.error or 'watcher is not in this server'}"
                )
                continue
            if needs_audit and not g.has_audit_log:
                errors.append(
                    f"servers[{g.guild_id}]: missing View Audit Log permission "
                    f"in {_sanitize_single_line(g.name) or g.guild_id}"
                )
            if needs_channels and g.invalid_included_channels:
                bad_ids = ", ".join(g.invalid_included_channels)
                errors.append(
                    f"servers[{g.guild_id}].channels.include: invalid or non-text channel ID(s): "
                    f"{bad_ids}"
                )
            if needs_channels and g.unreadable_channels:
                ch_list = ", ".join(
                    f"#{_sanitize_single_line(name) or cid} ({cid})"
                    for cid, name in g.unreadable_channels
                )
                errors.append(
                    f"servers[{g.guild_id}]: missing View Channel or Read Message History in: "
                    f"{ch_list}"
                )

        bot_names: dict[str, str] = {b.user_id: b.name for srv in config.servers for b in srv.bots}
        for bot_st in report.watched_bots:
            label = bot_names.get(bot_st.user_id, bot_st.user_id)
            if bot_st.check_error:
                warnings.append(
                    StartupWarning(
                        code="bot_account_check_error",
                        message=(
                            f"Could not verify watched bot {label} ({bot_st.user_id}) "
                            f"over Discord REST ({bot_st.check_error})."
                        ),
                    )
                )
            elif not bot_st.found:
                warnings.append(
                    StartupWarning(
                        code="bot_account_not_found",
                        message=(
                            f"Watched bot {label} ({bot_st.user_id}) was not found on Discord."
                        ),
                    )
                )
            elif not bot_st.is_bot:
                warnings.append(
                    StartupWarning(
                        code="watched_id_not_bot",
                        message=(
                            f"Watched ID {bot_st.user_id} ({label}) is not a Discord bot account."
                        ),
                    )
                )

        overrides = deps.webhook_endpoint_overrides or {}
        async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as session:

            async def _fetch_wh_guild(dest: DiscordWebhookAlertConfig) -> str | None:
                return await fetch_discord_webhook_guild_id(
                    dest,
                    session=session,
                    endpoint_override=overrides.get(dest.name),
                )

            async def _shared_guilds(uid: str) -> set[str]:
                return set(report.shared_guilds_by_user.get(uid, set()))

            live_warnings = await collect_live_startup_warnings(
                config,
                fetch_webhook_guild_id=_fetch_wh_guild,
                shared_guild_ids_for_user=_shared_guilds,
            )
        warnings.extend(live_warnings)

    for warn in warnings:
        print(f"WARNING: {warn.message}", file=stdout)

    if errors:
        for err_msg in errors:
            print(f"ERROR: {err_msg}", file=stderr)
        return EX_CONFIG

    bot_count = sum(len(s.bots) for s in config.servers) if config.modules.bot_watch.enabled else 0
    channel_count = (
        sum(g.watched_channel_count for g in report.guilds if g.present) if needs_channels else 0
    )
    print(
        f"OK: {len(config.servers)} server(s), {bot_count} watched bot(s), "
        f"{channel_count} watched channel(s), {len(config.alerts)} alert destination(s).",
        file=stdout,
    )
    return 0


async def _cmd_discover(
    args: argparse.Namespace,
    *,
    env: Mapping[str, str],
    stdout: TextIO,
    stderr: TextIO,
    deps: CliDeps,
) -> int:
    token_env = str(getattr(args, "discord_token_env", "DISCORD_TOKEN"))
    if not ENV_NAME_RE.fullmatch(token_env):
        print(
            "Configuration error: --discord-token-env must be a valid environment variable name",
            file=stderr,
        )
        return EX_CONFIG

    raw_token = env.get(token_env)
    if raw_token is None or not raw_token.strip(_STRIP_OUTER):
        print(
            f"Configuration error: {token_env}: environment variable is missing or empty",
            file=stderr,
        )
        return EX_CONFIG
    token = raw_token.strip(_STRIP_OUTER)
    if has_control_or_space(token):
        print(
            f"Configuration error: {token_env}: contains internal whitespace or control characters",
            file=stderr,
        )
        return EX_CONFIG

    redact_secrets = [raw_token, token]
    for env_key in (
        "SLACK_WEBHOOK_URL",
        "TELEGRAM_BOT_TOKEN",
        "DISCORD_ALERT_WEBHOOK",
        "HEARTBEAT_URL",
    ):
        val = env.get(env_key)
        if val:
            redact_secrets.append(val)

    discoverer = deps.discoverer or inspect_for_discover
    with _scoped_secret_redaction(redact_secrets, stream=stderr):
        try:
            report = await discoverer(token)
        except DiscordAuthError:
            print(
                f"Configuration error: {token_env}: Discord rejected the bot token.",
                file=stderr,
            )
            return EX_CONFIG
        except Exception as exc:
            print(f"Discovery failed: {type(exc).__name__}", file=stderr)
            return 1

    if not report.guilds:
        print(
            "Error: the watcher bot is in no servers yet. Invite it using the URL from "
            "`community-watcher permissions`, then run `discover` again.",
            file=stderr,
        )
        return 1

    output = render_discovered_config(report, env=env, discord_token_env=token_env)
    stdout.write(output)
    return 0


def _create_ephemeral_store_dir(data_dir: Path) -> tempfile.TemporaryDirectory[str]:
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        return tempfile.TemporaryDirectory(prefix=".test-alerts-", dir=str(data_dir))
    except OSError:
        return tempfile.TemporaryDirectory(prefix="community-watcher-test-alerts-")


async def _cmd_test_alerts(
    args: argparse.Namespace,
    *,
    env: Mapping[str, str],
    stdout: TextIO,
    stderr: TextIO,
    deps: CliDeps,
) -> int:
    try:
        config = _load_app_config_or_zero_yaml(args, env)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=stderr)
        return EX_CONFIG
    except (StoreError, sqlite3.Error, OSError) as exc:
        print(f"Storage error: {type(exc).__name__}", file=stderr)
        return EX_CONFIG

    if not config.alerts:
        print(
            "Configuration error: no alert destinations configured; set alert env vars "
            "(SLACK_WEBHOOK_URL, TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID, "
            "DISCORD_ALERT_WEBHOOK, DISCORD_DM_USERS) or configure them via /setup alerts.",
            file=stderr,
        )
        return EX_CONFIG

    data_dir = _resolve_data_dir(args, env)
    samples = build_test_alert_samples()
    allowed_urls = _allowed_status_urls(config)

    senders = deps.sender_factory(config) if deps.sender_factory is not None else None
    needs_live_dm = senders is None and any(
        isinstance(dest, DiscordDmAlertConfig) for dest in config.alerts
    )

    with (
        _scoped_secret_redaction(config.secret_values(), stream=stderr),
        _create_ephemeral_store_dir(data_dir) as tmp_dir,
    ):
        store = Store(Path(tmp_dir) / "test_alerts.db")
        dm_ctx: RestDmTransport | None = None
        delivery: DeliveryManager | None = None
        try:
            dm_transport = None
            if needs_live_dm:
                dm_ctx = RestDmTransport(config.discord_token.get_secret_value())
                try:
                    await dm_ctx.__aenter__()
                except DiscordAuthError:
                    dm_ctx = None
                    raise
                except Exception as exc:
                    dm_ctx = None
                    print(
                        f"Error: failed to initialize Discord DM delivery ({type(exc).__name__}).",
                        file=stderr,
                    )
                    return 1
                dm_transport = dm_ctx.send_dm

            delivery = DeliveryManager(
                store=store,
                destinations=config.alerts,
                senders=senders,
                allowed_status_urls=allowed_urls,
                dm_transport=dm_transport,
            )
            await delivery.start()
            for sample in samples:
                delivery.enqueue(sample)

            try:
                await delivery.wait_until_drained(timeout=30.0)
            except TimeoutError:
                print(
                    "Error: timed out waiting for one or more destinations to deliver test alerts.",
                    file=stderr,
                )
                return 1

            failed = [
                dest.name for dest in config.alerts if delivery.destination_had_failure(dest.name)
            ]
            if failed:
                print(
                    f"Error: test alerts failed or were refused for destination(s): "
                    f"{', '.join(failed)}",
                    file=stderr,
                )
                return 1

            print(
                f"Delivered {len(samples)} [TEST] alert samples to {len(config.alerts)} "
                "destination(s).",
                file=stdout,
            )
            return 0
        except DiscordAuthError:
            print(
                f"Configuration error: {config.discord_token_env}: Discord rejected the bot token.",
                file=stderr,
            )
            return EX_CONFIG
        finally:
            if delivery is not None:
                with contextlib.suppress(Exception):
                    await delivery.stop()
            if dm_ctx is not None:
                with contextlib.suppress(Exception):
                    await dm_ctx.__aexit__(None, None, None)
            with contextlib.suppress(Exception):
                store.close()


async def _cmd_telegram_chats(
    args: argparse.Namespace,
    *,
    env: Mapping[str, str],
    stdout: TextIO,
    stderr: TextIO,
    deps: CliDeps,
) -> int:
    token_env_arg = getattr(args, "token_env", None)
    if token_env_arg is not None:
        token_env = str(token_env_arg)
        if not ENV_NAME_RE.fullmatch(token_env):
            print(
                "Configuration error: --token-env must be a valid environment variable name",
                file=stderr,
            )
            return EX_CONFIG
    else:
        cfg_path, inline_yaml, _ = _resolve_config_source(args, env)
        if inline_yaml is not None:
            detected = extract_telegram_token_env_from_text(inline_yaml)
        elif cfg_path is not None and cfg_path.exists():
            detected = extract_telegram_token_env(cfg_path)
        else:
            detected = None
        token_env = detected or "TELEGRAM_BOT_TOKEN"

    raw_token = env.get(token_env)
    if raw_token is None or not raw_token.strip(_STRIP_OUTER):
        print(
            f"Configuration error: {token_env}: environment variable is missing or empty",
            file=stderr,
        )
        return EX_CONFIG

    valid_token = validate_telegram_token(raw_token)
    if valid_token is None:
        print(
            f"Configuration error: {token_env}: value is not a valid Telegram bot token",
            file=stderr,
        )
        return EX_CONFIG

    api_base = deps.telegram_api_base or TELEGRAM_API_BASE
    with _scoped_secret_redaction((raw_token, valid_token), stream=stderr):
        try:
            chats = await fetch_telegram_chats(valid_token, api_base=api_base)
        except RuntimeError as exc:
            print(f"Error: {exc}", file=stderr)
            return 1

    if not chats:
        print(
            "No chats found in recent Telegram updates (last 24 hours). "
            "Add the bot to your group or post a message there, then run this command again.",
            file=stdout,
        )
        return 0

    for chat in chats:
        print(f"{chat.chat_id}\t{chat.chat_type}\t{chat.label}", file=stdout)
    return 0


async def _cmd_run(
    args: argparse.Namespace,
    *,
    env: Mapping[str, str],
    stdout: TextIO,
    stderr: TextIO,
    deps: CliDeps,
) -> int:
    _ = stdout
    yaml_mode = _has_yaml_source(args, env)
    try:
        config = (
            _load_app_config(args, env) if yaml_mode else load_zero_yaml_config(env=env, store=None)
        )
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=stderr)
        return EX_CONFIG

    initial_secrets = (
        config.secret_values()
        if yaml_mode
        else (*config.secret_values(), *zero_yaml_env_secrets(env))
    )
    handler = configure_logging(
        secrets=initial_secrets,
        replace_handlers=(deps.client_factory is None),
    )

    data_dir = _resolve_data_dir(args, env)
    try:
        store = Store(data_dir / "watcher.db")
    except (StoreError, sqlite3.Error, OSError) as exc:
        print(f"Storage error: {type(exc).__name__}", file=stderr)
        if deps.client_factory is not None:
            logging.getLogger().removeHandler(handler)
        return EX_CONFIG

    setup_controller: SetupController | None = None
    if not yaml_mode:
        setup_controller = SetupController(store=store, env=env)
        try:
            config = setup_controller.current_config()
        except ConfigError as exc:
            store.close()
            print(f"Configuration error: {exc}", file=stderr)
            if deps.client_factory is not None:
                logging.getLogger().removeHandler(handler)
            return EX_CONFIG
        _register_handler_secrets(handler, config.secret_values())
        logger.info(
            "startup_mode mode=zero_yaml servers=%d alerts=%d",
            len(config.servers),
            len(config.alerts),
        )

    for warn in collect_static_startup_warnings(config, env=None if yaml_mode else env):
        logger.warning("startup_warning code=%s message=%s", warn.code, warn.message)

    loop = asyncio.get_running_loop()
    installed_signals: list[signal.Signals] = []
    client_task: asyncio.Task[None] | None = None
    delivery: DeliveryManager | None = None
    http_session: aiohttp.ClientSession | None = None
    runtime: WatcherRuntime | None = None
    client: Any = None
    shutdown_requested = False

    def _request_shutdown() -> None:
        nonlocal shutdown_requested
        shutdown_requested = True
        logger.info("shutdown_requested")
        if client_task is not None and not client_task.done():
            client_task.cancel()

    exit_code = 0
    try:
        senders = deps.sender_factory(config) if deps.sender_factory is not None else None
        utc_clock = deps.utc_clock or (lambda: dt.datetime.now(dt.UTC))
        active_delivery = DeliveryManager(
            store=store,
            destinations=config.alerts,
            senders=senders,
            allowed_status_urls=_allowed_status_urls(config),
            clock=utc_clock,
        )
        delivery = active_delivery
        active_session = aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar())
        http_session = active_session

        def _heartbeat_unhealthy_reason() -> str | None:
            return watcher_unhealthy_reason(
                watched_server_count=len(config.servers),
                active_incidents=() if runtime is None else runtime.tracker.active_records(),
                any_destination_accepts=active_delivery.any_destination_accepts,
            )

        heartbeat = HeartbeatPinger(
            heartbeat_url=config.heartbeat_url,
            all_destinations_failing=active_delivery.all_destinations_failing,
            endpoint_override=deps.heartbeat_endpoint_override,
            unhealthy_reason=_heartbeat_unhealthy_reason,
        )

        carried_over: list[str] = []
        startup_notice_sent = False
        gateway_retry_attempt = 0
        applied_config: AppConfig | None = config  # None: the last attempt didn't finish
        apply_retry_failing = False
        apply_failure_told = False

        def _usable(cfg: AppConfig) -> AppConfig:
            """What this client can and may watch of the saved settings."""
            cfg = mask_config_for_intents(cfg, getattr(client, "intents", None))
            without_untrusted = getattr(client, "without_untrusted_servers", None)
            return cfg if without_untrusted is None else without_untrusted(cfg)

        async def _apply_hot_config(new_cfg: AppConfig) -> None:
            nonlocal config, applied_config
            set_up = {srv.id for srv in new_cfg.servers}
            new_cfg = _usable(new_cfg)
            config = new_cfg
            applied_config = None
            _register_handler_secrets(handler, new_cfg.secret_values())
            new_senders = deps.sender_factory(new_cfg) if deps.sender_factory is not None else None
            await active_delivery.update_destinations(
                new_cfg.alerts,
                allowed_status_urls=_allowed_status_urls(new_cfg),
                senders=new_senders,
            )
            if runtime is not None:
                runtime.update_config(
                    new_cfg, left_out=set_up - {srv.id for srv in new_cfg.servers}
                )
            if client is not None and hasattr(client, "update_config"):
                client.update_config(new_cfg)
            applied_config = new_cfg

        async def _apply_saved_config(controller: SetupController) -> None:
            """After each poll: apply saved settings that differ from the ones in use."""
            nonlocal apply_retry_failing, apply_failure_told
            saved: AppConfig | None = None
            stop_untrusted = getattr(client, "stop_watching_untrusted_servers", None)
            try:
                if stop_untrusted is not None:
                    await stop_untrusted()
                saved = _usable(controller.current_config())
                if saved != applied_config:
                    await _apply_hot_config(controller.current_config())
                    logger.info("saved_config_applied servers=%d", len(saved.servers))
            except Exception as exc:
                # Warn and alert once per outage; the retries that follow log at debug.
                log = logger.debug if apply_retry_failing else logger.warning
                log("saved_config_apply_failed error=%s retry=next_poll", type(exc).__name__)
                apply_retry_failing = True
                with contextlib.suppress(Exception):
                    if runtime is not None and saved is not None:
                        runtime.note_unapplied_servers(saved)
                    if applied_config is None and not apply_failure_told:
                        apply_failure_told = active_delivery.enqueue(build_apply_failed_alert()) > 0
                return
            if apply_failure_told:
                active_delivery.enqueue(build_apply_recovered_alert())
                apply_failure_told = False
            apply_retry_failing = False

        def _enqueue_setup_test_alerts() -> tuple[int, int]:
            return enqueue_test_alert_batch(active_delivery, build_test_alert_samples())

        async def _on_ready(ready_client: Any) -> None:
            nonlocal startup_notice_sent, gateway_retry_attempt
            gateway_retry_attempt = 0
            if setup_controller is not None:
                discover_fn = getattr(ready_client, "discover_joined_guilds_for_setup", None)
                if discover_fn is not None:
                    already_enrolled = set(store.list_guild_setups())
                    try:
                        joined_info = cast(
                            list[tuple[str, str | None, tuple[str, ...]]],
                            await discover_fn(skip_server_ids=already_enrolled),
                        )
                        any_enrolled = False
                        latest_cfg = config
                        operator_ids = cast(
                            frozenset[str],
                            getattr(ready_client, "operator_ids", frozenset[str]()),
                        )
                        # Not while a `/setup` change may still be undone.
                        async with getattr(ready_client, "apply_lock", contextlib.nullcontext()):
                            for gid, owner_id, preset_keys in joined_info:
                                latest_cfg, enrolled = setup_controller.auto_enroll_guild(
                                    gid,
                                    owner_id=owner_id,
                                    operator_ids=operator_ids,
                                    detected_presets=preset_keys,
                                )
                                if enrolled:
                                    any_enrolled = True
                                    logger.info(
                                        "guild_auto_enrolled server=%s presets=%d",
                                        gid,
                                        len(preset_keys),
                                    )
                            if any_enrolled:
                                await _apply_hot_config(latest_cfg)
                    except Exception as exc:
                        # What wasn't saved or applied is done after the next poll.
                        logger.warning("guild_auto_enroll_scan_failed error=%s", type(exc).__name__)
            if not startup_notice_sent:
                overrides = deps.webhook_endpoint_overrides or {}

                async def _fetch_wh_guild(dest: DiscordWebhookAlertConfig) -> str | None:
                    return await fetch_discord_webhook_guild_id(
                        dest,
                        session=active_session,
                        endpoint_override=overrides.get(dest.name),
                    )

                async def _shared_guilds(uid: str) -> set[str]:
                    fn = getattr(ready_client, "shared_guild_ids_for_user", None)
                    if fn is None:
                        return set()
                    return cast(set[str], await fn(uid))

                try:
                    live_warns = await collect_live_startup_warnings(
                        config,
                        fetch_webhook_guild_id=_fetch_wh_guild,
                        shared_guild_ids_for_user=_shared_guilds,
                    )
                    for warn in live_warns:
                        logger.warning(
                            "startup_warning code=%s message=%s", warn.code, warn.message
                        )
                except Exception as exc:
                    logger.warning("startup_warnings_failed error=%s", type(exc).__name__)

                bot_count = (
                    sum(len(s.bots) for s in config.servers)
                    if config.modules.bot_watch.enabled
                    else 0
                )
                channel_count = 0
                if config.modules.channel_watch:
                    for srv in config.servers:
                        snap = ready_client.get_guild(srv.id)
                        if snap is not None and snap.available:
                            everyone_perms = snap.role_permissions.get(snap.everyone_role_id, 0)
                            member_role_perms = (
                                snap.role_permissions.get(srv.channels.member_role)
                                if srv.channels.member_role is not None
                                else None
                            )
                            ch_res = compute_watched_channels(
                                snap.channels,
                                everyone_role_id=snap.everyone_role_id,
                                everyone_permissions=everyone_perms,
                                member_role_permissions=member_role_perms,
                                config=srv.channels,
                            )
                            channel_count += len(ch_res.watched)
                notice = build_startup_notice(
                    bot_count=bot_count,
                    channel_count=channel_count,
                    server_count=len(config.servers),
                    carried_over=carried_over,
                )
                logger.info("startup_notice title=%s", notice.title)
                active_delivery.enqueue(notice)
                startup_notice_sent = True
            # DiscordPyClient.on_ready triggers the poll right after audit catch-up;
            # fake test clients invoke _on_ready directly so wake the poll loop here too.
            if runtime is not None and not isinstance(ready_client, DiscordPyClient):
                runtime.trigger_poll()

        def _create_client() -> Any:
            return (
                deps.client_factory(config, _on_ready)
                if deps.client_factory is not None
                else DiscordPyClient(
                    config=config,
                    on_ready_callback=_on_ready,
                    setup_controller=setup_controller,
                    on_config_updated=_apply_hot_config,
                    enqueue_test_alerts=_enqueue_setup_test_alerts,
                    enqueue_audit_alert=active_delivery.enqueue,
                )
            )

        client = _create_client()
        if hasattr(client, "send_dm"):
            active_delivery.set_dm_transport(client.send_dm)

        async def _status_fetcher(url: str) -> str | None:
            return await fetch_statuspage_summary(url, session=active_session)

        async def _on_poll_complete() -> None:
            await heartbeat.ping(active_session)
            if setup_controller is not None:
                await _apply_saved_config(setup_controller)
            retry_lookup = getattr(client, "retry_operator_lookup", None)
            if retry_lookup is not None:
                await retry_lookup()

        runtime = WatcherRuntime(
            config=config,
            store=store,
            backend=client,
            enqueue_alert=active_delivery.enqueue,
            utc_clock=utc_clock,
            status_fetcher=_status_fetcher,
            on_poll_complete=_on_poll_complete,
        )
        client.runtime = runtime
        carried_over = runtime.load_persisted_state()
        runtime.mark_catchup_pending()

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, _request_shutdown)
                installed_signals.append(sig)
            except (NotImplementedError, RuntimeError, ValueError):
                break

        await delivery.start()
        if shutdown_requested:
            logger.info("shutdown_complete")
            return 0
        runtime.start_poll_loop()

        async def _run_gateway_supervisor() -> None:
            nonlocal client, gateway_retry_attempt
            token_val = config.discord_token.get_secret_value()
            first = True

            def _retry_delay() -> float:
                if deps.gateway_retry_delay_seconds is not None:
                    return deps.gateway_retry_delay_seconds
                return min(
                    GATEWAY_RETRY_INITIAL_SECONDS * (2 ** min(gateway_retry_attempt, 6)),
                    GATEWAY_RETRY_MAX_SECONDS,
                )

            while not shutdown_requested:
                if not first:
                    client = _create_client()
                    client.runtime = runtime
                    runtime.set_backend(client)
                    if hasattr(client, "send_dm"):
                        active_delivery.set_dm_transport(client.send_dm)
                first = False
                try:
                    await client.start(token_val)
                    if shutdown_requested:
                        return
                    logger.warning("gateway_exited_unexpectedly")
                except (asyncio.CancelledError, KeyboardInterrupt):
                    raise
                except Exception as exc:
                    if _resolve_fatal_reason(exc) is not None:
                        raise
                    delay = _retry_delay()
                    gateway_retry_attempt += 1
                    logger.warning(
                        "gateway_start_retry attempt=%d error=%s backoff=%.1fs",
                        gateway_retry_attempt,
                        type(exc).__name__,
                        delay,
                    )
                    with contextlib.suppress(Exception):
                        await client.close()
                    await asyncio.sleep(delay)
                    continue
                delay = _retry_delay()
                gateway_retry_attempt += 1
                with contextlib.suppress(Exception):
                    await client.close()
                await asyncio.sleep(delay)

        client_task = asyncio.create_task(
            _run_gateway_supervisor(),
            name="discord-gateway-supervisor",
        )
        if shutdown_requested:
            client_task.cancel()
        await client_task
    except (asyncio.CancelledError, KeyboardInterrupt):
        logger.info("shutdown_complete")
        exit_code = 0
    except Exception as exc:
        fatal_reason = _resolve_fatal_reason(exc)
        if fatal_reason is not None and delivery is not None:
            if runtime is not None:
                await runtime.stop_poll_loop()
            posted, exit_code = handle_fatal_error(
                store=store,
                reason=fatal_reason,
                message=_fatal_message_for_reason(fatal_reason),
                enqueue_alert=delivery.enqueue,
                utc_now=(deps.utc_clock or (lambda: dt.datetime.now(dt.UTC)))(),
            )
            if posted:
                with contextlib.suppress(TimeoutError):
                    await delivery.wait_until_drained(timeout=5.0)
        else:
            logger.error("unexpected_exit error=%s", type(exc).__name__)
            exit_code = 1
    finally:
        for sig in installed_signals:
            with contextlib.suppress(NotImplementedError, RuntimeError, ValueError):
                loop.remove_signal_handler(sig)
        if client_task is not None and not client_task.done():
            client_task.cancel()
            await asyncio.gather(client_task, return_exceptions=True)
        if runtime is not None:
            try:
                await runtime.stop_poll_loop()
            except Exception as exc:
                logger.warning("poll_stop_failed error=%s", type(exc).__name__)
        if client is not None:
            try:
                await client.close()
            except Exception as exc:
                logger.warning("client_close_failed error=%s", type(exc).__name__)
        if delivery is not None:
            try:
                await delivery.stop()
            except Exception as exc:
                logger.warning("delivery_stop_failed error=%s", type(exc).__name__)
        if http_session is not None:
            try:
                await http_session.close()
            except Exception as exc:
                logger.warning("http_close_failed error=%s", type(exc).__name__)
        try:
            store.close()
        except Exception as exc:
            logger.warning("store_close_failed error=%s", type(exc).__name__)
        if deps.client_factory is not None:
            logging.getLogger().removeHandler(handler)
    return exit_code


def _add_common_options(parser: argparse.ArgumentParser, *, suppress_defaults: bool) -> None:
    default_val: object = argparse.SUPPRESS if suppress_defaults else None
    parser.add_argument(
        "-c",
        "--config",
        default=default_val,
        help="Path to config.yaml (defaults to $CONFIG_PATH or ./config.yaml).",
    )
    parser.add_argument(
        "--data-dir",
        default=default_val,
        help="Directory for watcher SQLite state (defaults to $DATA_DIR or ./data).",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="community-watcher",
        description="Self-hosted Discord security watcher with minimum permissions.",
    )
    _add_common_options(parser, suppress_defaults=False)

    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Run the watcher continuously.")
    _add_common_options(p_run, suppress_defaults=True)

    p_discover = sub.add_parser(
        "discover",
        help="Inspect joined servers, bots, and read-only channels, and print starter config.yaml.",
    )
    _add_common_options(p_discover, suppress_defaults=True)
    p_discover.add_argument(
        "--discord-token-env",
        default="DISCORD_TOKEN",
        help="Environment variable holding the Discord bot token (default: DISCORD_TOKEN).",
    )

    p_check = sub.add_parser(
        "check",
        help="Validate config, env vars, Discord intents/permissions, and startup warnings.",
    )
    _add_common_options(p_check, suppress_defaults=True)
    p_check.add_argument(
        "--offline",
        action="store_true",
        help="Validate config, env vars, and static warnings without calling Discord.",
    )

    p_perms = sub.add_parser(
        "permissions",
        help="Print required Discord gateway intents, server permissions, and OAuth2 invite URL.",
    )
    _add_common_options(p_perms, suppress_defaults=True)
    p_perms.add_argument(
        "--application-id",
        default=None,
        help="Discord application ID for the invite URL (optional).",
    )

    p_test = sub.add_parser(
        "test-alerts",
        help="Send marked [TEST] sample alerts without mentions to every destination.",
    )
    _add_common_options(p_test, suppress_defaults=True)

    p_tg = sub.add_parser(
        "telegram-chats",
        help="List Telegram chats the bot was recently added to (via getUpdates).",
    )
    _add_common_options(p_tg, suppress_defaults=True)
    p_tg.add_argument(
        "--token-env",
        default=None,
        help="Environment variable holding the Telegram bot token.",
    )

    return parser


async def run_cli_async(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    deps: CliDeps | None = None,
) -> int:
    """Async entrypoint for CLI execution (usable from tests and `main()`)."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    resolved_env: Mapping[str, str] = os.environ if env is None else env
    resolved_deps = CliDeps() if deps is None else deps

    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    cmd = str(args.command)
    if cmd == "permissions":
        return _cmd_permissions(args, env=resolved_env, stdout=out, stderr=err)
    if cmd == "check":
        return await _cmd_check(args, env=resolved_env, stdout=out, stderr=err, deps=resolved_deps)
    if cmd == "discover":
        return await _cmd_discover(
            args, env=resolved_env, stdout=out, stderr=err, deps=resolved_deps
        )
    if cmd == "test-alerts":
        return await _cmd_test_alerts(
            args, env=resolved_env, stdout=out, stderr=err, deps=resolved_deps
        )
    if cmd == "telegram-chats":
        return await _cmd_telegram_chats(
            args, env=resolved_env, stdout=out, stderr=err, deps=resolved_deps
        )
    if cmd == "run":
        return await _cmd_run(args, env=resolved_env, stdout=out, stderr=err, deps=resolved_deps)
    print(f"Unknown command: {cmd}", file=err)
    return 2


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    deps: CliDeps | None = None,
) -> int:
    """Synchronous console_scripts entry point for `community-watcher`."""
    try:
        return asyncio.run(run_cli_async(argv, env=env, stdout=stdout, stderr=stderr, deps=deps))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

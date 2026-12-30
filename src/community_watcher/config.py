"""Configuration loading, environment resolution, and strict validation."""

from __future__ import annotations

import hmac
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Literal, cast

import yaml

from community_watcher.presets import SNOWFLAKE_RE, BotPreset, load_presets, preset_by_user_id
from community_watcher.validation import (
    URL_FORBIDDEN_CHARS,
    has_control_or_space,
    is_valid_https_url,
    validate_slack_mention,
    validate_telegram_mention,
)

ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")
DURATION_RE = re.compile(r"^(?:(?P<h>[0-9]+)h)?(?:(?P<m>[0-9]+)m)?(?:(?P<s>[0-9]+)s)?\Z")
TELEGRAM_CHAT_ID_RE = re.compile(r"^-?[1-9][0-9]*\Z")
DISCORD_WEBHOOK_URL_RE = re.compile(
    r"^https://discord\.com/api/webhooks/"
    r"(?P<id>[0-9]{15,21})/(?P<token>(?!\.{1,2}\Z)[A-Za-z0-9._-]+)\Z"
)

MIN_OFFLINE_AFTER_SECONDS = 240
DEFAULT_OFFLINE_AFTER_SECONDS = 600
MAX_PEOPLE_PER_SERVER = 25
_STRIP_CHARS = " \t\r\n\ufeff"

_TOP_LEVEL_KEYS = frozenset(
    {
        "discord_token_env",
        "modules",
        "custom_bots",
        "servers",
        "alerts",
        "heartbeat_url_env",
    }
)
_MODULES_KEYS = frozenset(
    {"bot_watch", "bot_added", "channel_watch", "people_watch", "access_watch"}
)
_BOT_WATCH_KEYS = frozenset({"enabled", "offline", "offline_after"})
_CUSTOM_BOT_KEYS = frozenset({"name", "status_page"})
_SERVER_KEYS = frozenset({"id", "bots", "channels", "people"})
_CHANNELS_KEYS = frozenset({"auto", "member_role", "include", "exclude"})
_SLACK_KEYS = frozenset({"type", "name", "webhook_env", "mention", "min_severity"})
_TELEGRAM_KEYS = frozenset({"type", "name", "token_env", "chat_id", "mention", "min_severity"})
_DISCORD_WEBHOOK_KEYS = frozenset(
    {"type", "name", "url_env", "mention_role", "mention_users", "min_severity"}
)
_DISCORD_DM_KEYS = frozenset({"type", "name", "users", "min_severity"})


class ConfigError(ValueError):
    """Raised when configuration or environment validation fails."""


class SecretStr:
    """Wrapper that prevents accidental secret exposure in repr/str/logs."""

    __slots__ = ("_raw", "_value")

    def __init__(self, value: str, *, raw: str | None = None) -> None:
        self._value = value
        self._raw = value if raw is None else raw

    def get_secret_value(self) -> str:
        """Return the sanitized secret value."""
        return self._value

    def raw_variants(self) -> tuple[str, ...]:
        """Return non-empty raw and sanitized variants for redaction checks."""
        variants: list[str] = []
        for item in (self._value, self._raw):
            if item and item not in variants:
                variants.append(item)
        return tuple(variants)

    def __repr__(self) -> str:
        return "SecretStr('[REDACTED]')"

    def __str__(self) -> str:
        return "[REDACTED]"

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SecretStr):
            return NotImplemented
        return hmac.compare_digest(
            self._value.encode("utf-8"),
            other._value.encode("utf-8"),
        )

    def __hash__(self) -> int:
        return hash(self._value)


class Severity(Enum):
    """Alert severity levels ordered from lowest to highest."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        if self is Severity.LOW:
            return 1
        if self is Severity.MEDIUM:
            return 2
        return 3

    def meets(self, minimum: Severity) -> bool:
        """Return True if this severity is at least `minimum`."""
        return self.rank >= minimum.rank


@dataclass(frozen=True, slots=True)
class BotWatchModuleConfig:
    """Configuration for the bot_watch module."""

    enabled: bool = False
    offline: bool = False
    offline_after_seconds: int = DEFAULT_OFFLINE_AFTER_SECONDS

    @property
    def offline_enabled(self) -> bool:
        """True only when both bot_watch and its offline sub-feature are enabled."""
        return self.enabled and self.offline


@dataclass(frozen=True, slots=True)
class ModulesConfig:
    """Enabled modules and their settings."""

    bot_watch: BotWatchModuleConfig
    bot_added: bool = False
    channel_watch: bool = False
    people_watch: bool = False
    access_watch: bool = False

    @property
    def needs_audit_log(self) -> bool:
        """True when any enabled module needs Guild Moderation and View Audit Log."""
        return self.bot_watch.enabled or self.bot_added or self.people_watch or self.access_watch


@dataclass(frozen=True, slots=True)
class CustomBotConfig:
    """User-defined bot metadata."""

    user_id: str
    name: str
    status_page: str | None = None


@dataclass(frozen=True, slots=True)
class WatchedBotConfig:
    """Resolved watched bot entry for a server."""

    user_id: str
    name: str
    preset_key: str | None = None
    application_id: str | None = None
    status_page: str | None = None

    @property
    def effective_application_id(self) -> str:
        """Application ID matching this bot (differs from user_id for Dyno)."""
        return self.application_id or self.user_id


@dataclass(frozen=True, slots=True)
class ChannelWatchConfig:
    """Per-server channel watch selection rules."""

    auto: bool = True
    member_role: str | None = None
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ServerConfig:
    """Watched Discord server configuration."""

    id: str
    bots: tuple[WatchedBotConfig, ...]
    channels: ChannelWatchConfig
    people: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class SlackAlertConfig:
    """Slack incoming webhook destination."""

    name: str
    webhook_env: str
    webhook_url: SecretStr
    mention: str | None = None
    min_severity: Severity = Severity.LOW
    type: Literal["slack"] = "slack"


@dataclass(frozen=True, slots=True)
class TelegramAlertConfig:
    """Telegram Bot API destination."""

    name: str
    token_env: str
    token: SecretStr
    chat_id: str
    mention: str | None = None
    min_severity: Severity = Severity.LOW
    type: Literal["telegram"] = "telegram"


@dataclass(frozen=True, slots=True)
class DiscordWebhookAlertConfig:
    """Discord incoming webhook destination."""

    name: str
    url_env: str
    webhook_url: SecretStr
    webhook_id: str
    mention_role: str | None = None
    mention_users: tuple[str, ...] = ()
    min_severity: Severity = Severity.LOW
    type: Literal["discord_webhook"] = "discord_webhook"


@dataclass(frozen=True, slots=True)
class DiscordDmAlertConfig:
    """Discord direct-message destination."""

    name: str
    users: tuple[str, ...]
    min_severity: Severity = Severity.LOW
    type: Literal["discord_dm"] = "discord_dm"


AlertDestinationConfig = (
    SlackAlertConfig | TelegramAlertConfig | DiscordWebhookAlertConfig | DiscordDmAlertConfig
)


@dataclass(frozen=True, slots=True)
class AppConfig:
    """Validated, typed configuration with resolved environment secrets."""

    discord_token_env: str
    discord_token: SecretStr
    modules: ModulesConfig
    servers: tuple[ServerConfig, ...]
    alerts: tuple[AlertDestinationConfig, ...]
    heartbeat_url: SecretStr | None = None
    telegram_chat_id: str | None = None

    def secret_values(self) -> tuple[str, ...]:
        """Return all resolved secret variants for redaction and tests."""
        values: list[str] = []
        secrets: list[SecretStr] = [self.discord_token]
        if self.heartbeat_url is not None:
            secrets.append(self.heartbeat_url)
        for dest in self.alerts:
            if isinstance(dest, SlackAlertConfig):
                secrets.append(dest.webhook_url)
            elif isinstance(dest, TelegramAlertConfig):
                secrets.append(dest.token)
            elif isinstance(dest, DiscordWebhookAlertConfig):
                secrets.append(dest.webhook_url)
        for sec in secrets:
            for variant in sec.raw_variants():
                if variant not in values:
                    values.append(variant)
        return tuple(values)


def _check_allowed_keys(
    mapping: Mapping[object, object], allowed: frozenset[str], path: str
) -> None:
    unknown = [str(k) for k in mapping if not isinstance(k, str) or k not in allowed]
    if unknown:
        raise ConfigError(f"{path}: unexpected field(s) {sorted(unknown)}")


def _require_bool(value: object, field: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{field}: must be a boolean")
    return value


def _require_snowflake(value: object, field: str) -> str:
    if not isinstance(value, str) or not SNOWFLAKE_RE.fullmatch(value):
        raise ConfigError(f"{field}: must be a 15-21 digit numeric string ID")
    return value


def _validate_https_url(value: str, field: str, *, forbid_link_chars: bool = False) -> None:
    if (
        not value
        or has_control_or_space(value)
        or (forbid_link_chars and any(ch in URL_FORBIDDEN_CHARS for ch in value))
    ):
        raise ConfigError(
            f"{field}: must be a valid https:// URL without whitespace or disallowed characters"
        )
    if not is_valid_https_url(value):
        raise ConfigError(f"{field}: must be a valid https:// URL with a host and no credentials")


def _resolve_env_secret(
    env: Mapping[str, str],
    env_var_raw: object,
    field: str,
    *,
    allow_internal_control: bool = False,
) -> tuple[str, SecretStr]:
    if not isinstance(env_var_raw, str) or not ENV_NAME_RE.fullmatch(env_var_raw):
        raise ConfigError(f"{field}: must be a valid environment variable name")
    raw_val = env.get(env_var_raw)
    if raw_val is None:
        raise ConfigError(f"{field}: environment variable {env_var_raw!r} is not set")
    stripped = raw_val.strip(_STRIP_CHARS)
    if not stripped:
        raise ConfigError(f"{field}: environment variable {env_var_raw!r} is empty")
    if not allow_internal_control and has_control_or_space(stripped):
        raise ConfigError(
            f"{field}: value in {env_var_raw!r} contains invalid whitespace/control chars"
        )
    return env_var_raw, SecretStr(stripped, raw=raw_val)


def _parse_duration_seconds(value: object, field: str) -> int:
    if isinstance(value, bool):
        raise ConfigError(f"{field}: must be a duration such as '10m' (minimum 4m)")
    if isinstance(value, int):
        seconds = value
    elif isinstance(value, str):
        match = DURATION_RE.fullmatch(value.strip())
        if not match or not any(match.groups()):
            raise ConfigError(f"{field}: invalid duration format (expected e.g. '10m', '240s')")
        hours = int(match.group("h") or 0)
        minutes = int(match.group("m") or 0)
        secs = int(match.group("s") or 0)
        seconds = hours * 3600 + minutes * 60 + secs
    else:
        raise ConfigError(f"{field}: must be a duration string like '10m' or integer seconds")

    if seconds < MIN_OFFLINE_AFTER_SECONDS:
        raise ConfigError(f"{field}: must be at least 4m ({MIN_OFFLINE_AFTER_SECONDS}s)")
    return seconds


def _parse_severity(value: object, field: str) -> Severity:
    if value is None:
        return Severity.LOW
    if not isinstance(value, str):
        raise ConfigError(f"{field}: must be one of low, medium, high")
    normalized = value.strip().lower()
    for sev in Severity:
        if sev.value == normalized:
            return sev
    raise ConfigError(f"{field}: unknown severity {value!r} (expected low, medium, or high)")


def _parse_optional_string(value: object, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{field}: must be a non-empty string or null")
    if any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in value):
        raise ConfigError(f"{field}: must not contain control characters")
    return value.strip()


def _parse_modules(raw: object) -> ModulesConfig:
    if raw is None:
        return ModulesConfig(bot_watch=BotWatchModuleConfig())
    if not isinstance(raw, Mapping):
        raise ConfigError("modules: must be a mapping")
    mod_map = cast(Mapping[object, object], raw)
    _check_allowed_keys(mod_map, _MODULES_KEYS, "modules")

    bw_raw = mod_map.get("bot_watch", False)
    if isinstance(bw_raw, bool):
        bot_watch = BotWatchModuleConfig(enabled=bw_raw)
    elif isinstance(bw_raw, Mapping):
        bw_map = cast(Mapping[object, object], bw_raw)
        _check_allowed_keys(bw_map, _BOT_WATCH_KEYS, "modules.bot_watch")
        enabled = _require_bool(bw_map.get("enabled", True), "modules.bot_watch.enabled")
        offline = _require_bool(bw_map.get("offline", False), "modules.bot_watch.offline")
        offline_after_raw = bw_map.get("offline_after", DEFAULT_OFFLINE_AFTER_SECONDS)
        offline_after = _parse_duration_seconds(
            offline_after_raw, "modules.bot_watch.offline_after"
        )
        bot_watch = BotWatchModuleConfig(
            enabled=enabled,
            offline=offline,
            offline_after_seconds=offline_after,
        )
    else:
        raise ConfigError("modules.bot_watch: must be a boolean or mapping")

    bot_added = _require_bool(mod_map.get("bot_added", False), "modules.bot_added")
    channel_watch = _require_bool(mod_map.get("channel_watch", False), "modules.channel_watch")
    people_watch = _require_bool(mod_map.get("people_watch", False), "modules.people_watch")
    access_watch = _require_bool(mod_map.get("access_watch", False), "modules.access_watch")
    return ModulesConfig(
        bot_watch=bot_watch,
        bot_added=bot_added,
        channel_watch=channel_watch,
        people_watch=people_watch,
        access_watch=access_watch,
    )


def _parse_custom_bots(raw: object) -> dict[str, CustomBotConfig]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ConfigError("custom_bots: must be a mapping keyed by bot user ID")
    cb_map = cast(Mapping[object, object], raw)
    result: dict[str, CustomBotConfig] = {}
    for bot_id_raw, entry_raw in cb_map.items():
        bot_id = _require_snowflake(bot_id_raw, "custom_bots")
        if not isinstance(entry_raw, Mapping):
            raise ConfigError(f"custom_bots.{bot_id}: must be a mapping")
        entry = cast(Mapping[object, object], entry_raw)
        _check_allowed_keys(entry, _CUSTOM_BOT_KEYS, f"custom_bots.{bot_id}")
        name = _parse_optional_string(entry.get("name"), f"custom_bots.{bot_id}.name")
        if name is None:
            raise ConfigError(f"custom_bots.{bot_id}.name: is required")
        status_raw = entry.get("status_page")
        status_page: str | None = None
        if status_raw is not None:
            if not isinstance(status_raw, str):
                raise ConfigError(f"custom_bots.{bot_id}.status_page: must be an https:// URL")
            _validate_https_url(
                status_raw, f"custom_bots.{bot_id}.status_page", forbid_link_chars=True
            )
            status_page = status_raw
        result[bot_id] = CustomBotConfig(user_id=bot_id, name=name, status_page=status_page)
    return result


def _parse_snowflake_list(raw: object, field: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ConfigError(f"{field}: must be a list of numeric IDs")
    items: list[str] = []
    seen: set[str] = set()
    for idx, elem in enumerate(cast(list[object], raw)):
        snowflake = _require_snowflake(elem, f"{field}[{idx}]")
        if snowflake not in seen:
            seen.add(snowflake)
            items.append(snowflake)
    return tuple(items)


def _parse_servers(
    raw: object,
    presets: Mapping[str, BotPreset],
    custom_bots: Mapping[str, CustomBotConfig],
) -> tuple[ServerConfig, ...]:
    if not isinstance(raw, list) or not raw:
        raise ConfigError("servers: must be a non-empty list")

    servers: list[ServerConfig] = []
    seen_server_ids: set[str] = set()

    for idx, item in enumerate(cast(list[object], raw)):
        prefix = f"servers[{idx}]"
        if not isinstance(item, Mapping):
            raise ConfigError(f"{prefix}: must be a mapping")
        srv_map = cast(Mapping[object, object], item)
        _check_allowed_keys(srv_map, _SERVER_KEYS, prefix)

        server_id = _require_snowflake(srv_map.get("id"), f"{prefix}.id")
        if server_id in seen_server_ids:
            raise ConfigError(f"{prefix}.id: duplicate server ID {server_id}")
        seen_server_ids.add(server_id)

        bots_raw = srv_map.get("bots", [])
        if not isinstance(bots_raw, list):
            raise ConfigError(f"{prefix}.bots: must be a list of preset keys or bot user IDs")

        bots: list[WatchedBotConfig] = []
        seen_bot_ids: set[str] = set()
        for b_idx, bot_ref in enumerate(cast(list[object], bots_raw)):
            bot_field = f"{prefix}.bots[{b_idx}]"
            if not isinstance(bot_ref, str) or not bot_ref:
                raise ConfigError(f"{bot_field}: must be a preset key or 15-21 digit bot user ID")

            if SNOWFLAKE_RE.fullmatch(bot_ref):
                custom = custom_bots.get(bot_ref)
                preset = preset_by_user_id(bot_ref)
                name = (
                    custom.name
                    if custom is not None
                    else (preset.name if preset is not None else f"Bot {bot_ref}")
                )
                status_page = (
                    custom.status_page
                    if custom is not None and custom.status_page is not None
                    else (preset.status_page if preset is not None else None)
                )
                resolved = WatchedBotConfig(
                    user_id=bot_ref,
                    name=name,
                    preset_key=preset.key if preset is not None else None,
                    application_id=preset.application_id if preset is not None else None,
                    status_page=status_page,
                )
            elif bot_ref in presets:
                preset = presets[bot_ref]
                custom = custom_bots.get(preset.user_id)
                resolved = WatchedBotConfig(
                    user_id=preset.user_id,
                    name=custom.name if custom is not None else preset.name,
                    preset_key=preset.key,
                    application_id=preset.application_id,
                    status_page=(
                        custom.status_page
                        if custom is not None and custom.status_page is not None
                        else preset.status_page
                    ),
                )
            else:
                raise ConfigError(f"{bot_field}: unknown preset key or invalid bot ID {bot_ref!r}")

            if resolved.user_id in seen_bot_ids:
                raise ConfigError(f"{bot_field}: duplicate bot user ID {resolved.user_id}")
            seen_bot_ids.add(resolved.user_id)
            bots.append(resolved)

        ch_raw = srv_map.get("channels")
        if ch_raw is None:
            channels = ChannelWatchConfig()
        else:
            if not isinstance(ch_raw, Mapping):
                raise ConfigError(f"{prefix}.channels: must be a mapping")
            ch_map = cast(Mapping[object, object], ch_raw)
            _check_allowed_keys(ch_map, _CHANNELS_KEYS, f"{prefix}.channels")
            auto = _require_bool(ch_map.get("auto", True), f"{prefix}.channels.auto")
            mr_raw = ch_map.get("member_role")
            member_role = (
                None
                if mr_raw is None
                else _require_snowflake(mr_raw, f"{prefix}.channels.member_role")
            )
            include = _parse_snowflake_list(ch_map.get("include"), f"{prefix}.channels.include")
            exclude = _parse_snowflake_list(ch_map.get("exclude"), f"{prefix}.channels.exclude")
            channels = ChannelWatchConfig(
                auto=auto,
                member_role=member_role,
                include=include,
                exclude=exclude,
            )

        people = _parse_snowflake_list(srv_map.get("people"), f"{prefix}.people")
        if len(people) > MAX_PEOPLE_PER_SERVER:
            raise ConfigError(
                f"{prefix}.people: at most {MAX_PEOPLE_PER_SERVER} user IDs per server"
            )
        servers.append(
            ServerConfig(id=server_id, bots=tuple(bots), channels=channels, people=people)
        )

    return tuple(servers)


def _assign_alert_name(
    raw_name: object,
    dest_type: str,
    idx: int,
    type_counts: Mapping[str, int],
    seen_names: set[str],
) -> str:
    field = f"alerts[{idx}].name"
    if raw_name is not None:
        name = _parse_optional_string(raw_name, field)
        if name is None:
            raise ConfigError(f"{field}: must be a non-empty string")
        if name in seen_names:
            raise ConfigError(f"{field}: duplicate destination name {name!r}")
        seen_names.add(name)
        return name

    base = dest_type if type_counts[dest_type] == 1 else f"{dest_type}-{idx + 1}"
    candidate = base
    suffix = idx + 1
    while candidate in seen_names:
        suffix += 1
        candidate = f"{dest_type}-{suffix}"
    seen_names.add(candidate)
    return candidate


def _parse_alerts(raw: object, env: Mapping[str, str]) -> tuple[AlertDestinationConfig, ...]:
    if not isinstance(raw, list) or not raw:
        raise ConfigError("alerts: must be a non-empty list")

    items = cast(list[object], raw)
    type_counts: dict[str, int] = {}
    for item in items:
        if isinstance(item, Mapping):
            t_obj = cast(Mapping[object, object], item).get("type")
            if isinstance(t_obj, str):
                type_counts[t_obj] = type_counts.get(t_obj, 0) + 1

    destinations: list[AlertDestinationConfig] = []
    seen_names: set[str] = set()

    for idx, item in enumerate(items):
        prefix = f"alerts[{idx}]"
        if not isinstance(item, Mapping):
            raise ConfigError(f"{prefix}: must be a mapping")
        entry = cast(Mapping[object, object], item)

        dest_type = entry.get("type")
        if not isinstance(dest_type, str) or dest_type not in {
            "slack",
            "telegram",
            "discord_webhook",
            "discord_dm",
        }:
            raise ConfigError(
                f"{prefix}.type: unknown destination type {dest_type!r} "
                "(expected slack, telegram, discord_webhook, or discord_dm)"
            )

        name = _assign_alert_name(entry.get("name"), dest_type, idx, type_counts, seen_names)
        min_severity = _parse_severity(entry.get("min_severity"), f"{prefix}.min_severity")

        if dest_type == "slack":
            _check_allowed_keys(entry, _SLACK_KEYS, prefix)
            webhook_env, webhook_url = _resolve_env_secret(
                env, entry.get("webhook_env"), f"{prefix}.webhook_env"
            )
            _validate_https_url(webhook_url.get_secret_value(), f"{prefix}.webhook_env")
            mention_raw = entry.get("mention")
            mention: str | None = None
            if mention_raw is not None:
                mention_text = _parse_optional_string(mention_raw, f"{prefix}.mention")
                if mention_text is None:
                    raise ConfigError(f"{prefix}.mention: must be a non-empty string or null")
                try:
                    mention = validate_slack_mention(mention_text)
                except ValueError as exc:
                    raise ConfigError(f"{prefix}.mention: {exc}") from None
            destinations.append(
                SlackAlertConfig(
                    name=name,
                    webhook_env=webhook_env,
                    webhook_url=webhook_url,
                    mention=mention,
                    min_severity=min_severity,
                )
            )
        elif dest_type == "telegram":
            _check_allowed_keys(entry, _TELEGRAM_KEYS, prefix)
            # Token format validation is handled at Telegram delivery startup per spec section 8
            # so a bad token disables only Telegram and alerts the other destinations.
            token_env, token = _resolve_env_secret(
                env,
                entry.get("token_env"),
                f"{prefix}.token_env",
                allow_internal_control=True,
            )
            chat_raw = entry.get("chat_id")
            if isinstance(chat_raw, bool):
                raise ConfigError(f"{prefix}.chat_id: must be a numeric chat ID")
            if isinstance(chat_raw, int) and chat_raw != 0:
                chat_id = str(chat_raw)
            elif isinstance(chat_raw, str) and TELEGRAM_CHAT_ID_RE.fullmatch(chat_raw):
                chat_id = chat_raw
            else:
                raise ConfigError(f"{prefix}.chat_id: must be a non-zero numeric Telegram chat ID")
            mention_raw = entry.get("mention")
            mention: str | None = None
            if mention_raw is not None:
                mention_text = _parse_optional_string(mention_raw, f"{prefix}.mention")
                if mention_text is None:
                    raise ConfigError(f"{prefix}.mention: must be a non-empty string or null")
                try:
                    mention = validate_telegram_mention(mention_text)
                except ValueError as exc:
                    raise ConfigError(f"{prefix}.mention: {exc}") from None
            destinations.append(
                TelegramAlertConfig(
                    name=name,
                    token_env=token_env,
                    token=token,
                    chat_id=chat_id,
                    mention=mention,
                    min_severity=min_severity,
                )
            )
        elif dest_type == "discord_webhook":
            _check_allowed_keys(entry, _DISCORD_WEBHOOK_KEYS, prefix)
            url_env, webhook_url = _resolve_env_secret(
                env, entry.get("url_env"), f"{prefix}.url_env"
            )
            match = DISCORD_WEBHOOK_URL_RE.fullmatch(webhook_url.get_secret_value())
            if not match:
                raise ConfigError(
                    f"{prefix}.url_env: must resolve to a "
                    "https://discord.com/api/webhooks/<id>/<token> URL"
                )
            mr_raw = entry.get("mention_role")
            mention_role = (
                None if mr_raw is None else _require_snowflake(mr_raw, f"{prefix}.mention_role")
            )
            mention_users = _parse_snowflake_list(
                entry.get("mention_users"), f"{prefix}.mention_users"
            )
            destinations.append(
                DiscordWebhookAlertConfig(
                    name=name,
                    url_env=url_env,
                    webhook_url=webhook_url,
                    webhook_id=match.group("id"),
                    mention_role=mention_role,
                    mention_users=mention_users,
                    min_severity=min_severity,
                )
            )
        else:
            _check_allowed_keys(entry, _DISCORD_DM_KEYS, prefix)
            users = _parse_snowflake_list(entry.get("users"), f"{prefix}.users")
            if not users:
                raise ConfigError(f"{prefix}.users: must list at least one Discord user ID")
            destinations.append(
                DiscordDmAlertConfig(
                    name=name,
                    users=users,
                    min_severity=min_severity,
                )
            )

    return tuple(destinations)


def _yaml_line_column(text: str, position: int) -> tuple[int, int]:
    lines = re.split(r"\r\n|[\r\n\x85\u2028\u2029]", text[:position])
    return len(lines), len(lines[-1].replace("\ufeff", "")) + 1


class _UniqueKeyLoader(yaml.SafeLoader): ...


def _construct_mapping_key(loader: Any, key_node: Any, deep: bool) -> object:
    key: object = loader.construct_object(key_node, deep=deep)
    try:
        hash(key)
    except TypeError:
        mark = key_node.start_mark
        raise ConfigError(
            f"config: invalid YAML at line {mark.line + 1}, column {mark.column + 1}: "
            "found unhashable key"
        ) from None
    return key


def _check_mapping_node_keys(loader: Any, node: Any, deep: bool) -> None:
    checked: set[int] = getattr(loader, "_checked_mapping_nodes", set())
    node_id = id(node)
    if node_id in checked:
        return
    checked.add(node_id)
    loader._checked_mapping_nodes = checked
    explicit_keys: set[object] = set()
    for key_node, value_node in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            if isinstance(value_node, yaml.nodes.MappingNode):
                _check_mapping_node_keys(loader, value_node, deep)
            elif isinstance(value_node, yaml.nodes.SequenceNode):
                for sub_node in value_node.value:
                    if isinstance(sub_node, yaml.nodes.MappingNode):
                        _check_mapping_node_keys(loader, sub_node, deep)
            continue
        key = _construct_mapping_key(loader, key_node, deep)
        if key in explicit_keys:
            mark = key_node.start_mark
            raise ConfigError(
                f"config: duplicate key {key!r} at line {mark.line + 1}, column {mark.column + 1}"
            )
        explicit_keys.add(key)


def _construct_unique_mapping(loader: Any, node: Any, deep: bool = False) -> dict[object, object]:
    _check_mapping_node_keys(loader, node, deep)
    loader.flatten_mapping(node)
    mapping: dict[object, object] = {}
    for key_node, value_node in node.value:
        mapping[_construct_mapping_key(loader, key_node, deep=deep)] = loader.construct_object(
            value_node, deep=deep
        )
    return mapping


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def _parse_yaml_document(text: str) -> Mapping[object, object]:
    try:
        raw: object = yaml.load(text, Loader=_UniqueKeyLoader)  # noqa: S506
    except yaml.MarkedYAMLError as exc:
        mark = exc.problem_mark
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark is not None else ""
        problem = f": {exc.problem}" if exc.problem else ""
        raise ConfigError(f"config: invalid YAML{where}{problem}") from None
    except yaml.YAMLError as exc:
        position = getattr(exc, "position", None)
        reason = getattr(exc, "reason", None)
        if isinstance(position, int) and isinstance(reason, str):
            line, column = _yaml_line_column(text, position)
            raise ConfigError(
                f"config: invalid YAML at line {line}, column {column}: {reason}"
            ) from None
        raise ConfigError(f"config: invalid YAML ({type(exc).__name__})") from None
    if not isinstance(raw, Mapping):
        raise ConfigError("config: root document must be a YAML mapping")
    return cast(Mapping[object, object], raw)


def _read_config_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        raise ConfigError(f"config: file not found: {path}") from None
    except IsADirectoryError:
        raise ConfigError(f"config: path is a directory, not a file: {path}") from None
    except PermissionError:
        try:
            is_dir = path.is_dir()
        except OSError:
            is_dir = False
        if is_dir:
            raise ConfigError(f"config: path is a directory, not a file: {path}") from None
        raise ConfigError(f"config: permission denied reading {path}") from None
    except UnicodeDecodeError:
        raise ConfigError(f"config: {path} is not valid UTF-8; save it as UTF-8") from None
    except OSError as exc:
        raise ConfigError(f"config: unable to read {path}: {type(exc).__name__}") from exc


def load_config_from_text(
    text: str,
    *,
    env: Mapping[str, str] | None = None,
) -> AppConfig:
    """Parse and validate YAML configuration text against `env` (defaults to `os.environ`)."""
    resolved_env: Mapping[str, str] = os.environ if env is None else env
    root = _parse_yaml_document(text)
    _check_allowed_keys(root, _TOP_LEVEL_KEYS, "config")

    discord_token_env_raw = root.get("discord_token_env", "DISCORD_TOKEN")
    discord_token_env, discord_token = _resolve_env_secret(
        resolved_env, discord_token_env_raw, "discord_token_env"
    )

    modules = _parse_modules(root.get("modules"))
    custom_bots = _parse_custom_bots(root.get("custom_bots"))
    presets = load_presets()
    servers = _parse_servers(root.get("servers"), presets, custom_bots)
    alerts = _parse_alerts(root.get("alerts"), resolved_env)

    hb_env_raw = root.get("heartbeat_url_env")
    heartbeat_url: SecretStr | None = None
    if hb_env_raw is not None:
        _, heartbeat_url = _resolve_env_secret(resolved_env, hb_env_raw, "heartbeat_url_env")
        _validate_https_url(heartbeat_url.get_secret_value(), "heartbeat_url_env")

    return AppConfig(
        discord_token_env=discord_token_env,
        discord_token=discord_token,
        modules=modules,
        servers=servers,
        alerts=alerts,
        heartbeat_url=heartbeat_url,
    )


def load_config(path: Path, *, env: Mapping[str, str] | None = None) -> AppConfig:
    """Load and validate configuration from a YAML file path."""
    return load_config_from_text(_read_config_text(path), env=env)


def load_modules_from_text(text: str) -> ModulesConfig:
    """Parse and validate only the `modules` section (no environment secrets required)."""
    root = _parse_yaml_document(text)
    _check_allowed_keys(root, _TOP_LEVEL_KEYS, "config")
    return _parse_modules(root.get("modules"))


def load_modules(path: Path) -> ModulesConfig:
    """Load and validate only the `modules` section from a YAML file path."""
    return load_modules_from_text(_read_config_text(path))


def extract_telegram_token_env_from_text(text: str) -> str | None:
    """Read the first configured Telegram `token_env` from YAML text without resolving secrets."""
    try:
        raw: object = yaml.safe_load(text.lstrip("\ufeff"))
    except yaml.YAMLError:
        return None
    if not isinstance(raw, Mapping):
        return None
    alerts_raw = cast(Mapping[object, object], raw).get("alerts")
    if not isinstance(alerts_raw, list):
        return None
    for item in cast(list[object], alerts_raw):
        if not isinstance(item, Mapping):
            continue
        entry = cast(Mapping[object, object], item)
        if entry.get("type") == "telegram":
            token_env = entry.get("token_env")
            if isinstance(token_env, str) and ENV_NAME_RE.fullmatch(token_env):
                return token_env
    return None


def extract_telegram_token_env(path: Path) -> str | None:
    """Read the first configured Telegram `token_env` from YAML without resolving secrets."""
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return None
    return extract_telegram_token_env_from_text(text)

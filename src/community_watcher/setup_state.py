"""Zero-YAML environment config loader and SQLite-backed /setup state controller."""

from __future__ import annotations

import datetime as dt
import json
import os
from collections.abc import Collection, Generator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from typing import cast

from community_watcher.alerts.render import escape_discord
from community_watcher.config import (
    DEFAULT_OFFLINE_AFTER_SECONDS,
    DISCORD_WEBHOOK_URL_RE,
    DURATION_RE,
    MAX_PEOPLE_PER_SERVER,
    MIN_OFFLINE_AFTER_SECONDS,
    TELEGRAM_CHAT_ID_RE,
    AlertDestinationConfig,
    AppConfig,
    BotWatchModuleConfig,
    ChannelWatchConfig,
    ConfigError,
    CustomBotConfig,
    DiscordDmAlertConfig,
    DiscordWebhookAlertConfig,
    ModulesConfig,
    SecretStr,
    ServerConfig,
    Severity,
    SlackAlertConfig,
    TelegramAlertConfig,
    WatchedBotConfig,
)
from community_watcher.delivery.telegram import validate_telegram_token
from community_watcher.presets import SNOWFLAKE_RE, load_presets, preset_by_user_id
from community_watcher.store import Store
from community_watcher.validation import (
    has_control_or_space,
    is_valid_https_url,
    validate_slack_mention,
    validate_telegram_mention,
)

_STRIP_CHARS = " \t\r\n\ufeff"
_VALID_DEST_TYPES = frozenset({"slack", "telegram", "discord_webhook", "discord_dm"})
_ENV_DISCORD_KEY = "DISCORD_TOKEN"
_ENV_TELEGRAM_KEY = "TELEGRAM_BOT_TOKEN"
ENROLL_FAILED_META_PREFIX = "enroll_failed_since:"
ZERO_YAML_SECRET_ENV_KEYS: tuple[str, ...] = (
    "DISCORD_TOKEN",
    "SLACK_WEBHOOK_URL",
    "TELEGRAM_BOT_TOKEN",
    "DISCORD_ALERT_WEBHOOK",
    "HEARTBEAT_URL",
)


def zero_yaml_env_secrets(env: Mapping[str, str]) -> tuple[str, ...]:
    """Return raw and stripped values of all known Zero-YAML secret env vars for log redaction."""
    values: list[str] = []
    for key in ZERO_YAML_SECRET_ENV_KEYS:
        raw = env.get(key)
        if not raw:
            continue
        stripped = raw.strip(_STRIP_CHARS)
        for item in (raw, stripped):
            if item and item not in values:
                values.append(item)
    return tuple(values)


def is_server_owner(actor_id: str, guild_owner_id: str | None) -> bool:
    """Strictly authorize only the Discord server owner (never arbitrary admins)."""
    return bool(actor_id) and guild_owner_id is not None and actor_id == guild_owner_id


def _sanitize_label(text: str, *, max_len: int = 80) -> str:
    cleaned = "".join(
        " "
        if (ch in "\r\n\t\ufeff\u0085\u2028\u2029" or ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F)
        else ch
        for ch in text
    )
    return " ".join(cleaned.split())[:max_len]


def _validate_https_url(value: str, field_name: str) -> None:
    if not value or has_control_or_space(value):
        raise ConfigError(f"{field_name}: must be a valid https:// URL without whitespace")
    if not is_valid_https_url(value):
        raise ConfigError(f"{field_name}: must be a valid https:// URL with no credentials")


def _parse_env_bool(env: Mapping[str, str], key: str, default: bool) -> bool:
    raw = env.get(key)
    if raw is None or not raw.strip(_STRIP_CHARS):
        return default
    val = raw.strip(_STRIP_CHARS).lower()
    if val in {"1", "true", "yes", "on"}:
        return True
    if val in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{key}: expected boolean (true/false)")


def _parse_env_duration_seconds(env: Mapping[str, str], key: str, default: int) -> int:
    raw = env.get(key)
    if raw is None or not raw.strip(_STRIP_CHARS):
        return default
    cleaned = raw.strip(_STRIP_CHARS)
    if cleaned.isascii() and cleaned.isdigit():
        seconds = int(cleaned)
    else:
        m = DURATION_RE.fullmatch(cleaned)
        if not m or not any(m.group(g) for g in ("h", "m", "s")):
            raise ConfigError(f"{key}: expected duration like '10m' or '600s'")
        seconds = (
            int(m.group("h") or 0) * 3600 + int(m.group("m") or 0) * 60 + int(m.group("s") or 0)
        )
    if seconds < MIN_OFFLINE_AFTER_SECONDS:
        raise ConfigError(f"{key}: must be at least {MIN_OFFLINE_AFTER_SECONDS}s (4m)")
    return seconds


def _parse_env_severity(
    env: Mapping[str, str],
    key: str,
    default: Severity = Severity.LOW,
) -> Severity:
    raw = env.get(key)
    if raw is None or not raw.strip(_STRIP_CHARS):
        return default
    val = raw.strip(_STRIP_CHARS).lower()
    try:
        return Severity(val)
    except ValueError:
        raise ConfigError(f"{key}: must be one of low, medium, or high") from None


def _parse_env_secret(
    env: Mapping[str, str],
    key: str,
    *,
    required: bool = False,
    allow_internal_control: bool = False,
) -> SecretStr | None:
    raw = env.get(key)
    if raw is None or not raw.strip(_STRIP_CHARS):
        if required:
            raise ConfigError(f"{key}: environment variable is missing or empty")
        return None
    stripped = raw.strip(_STRIP_CHARS)
    if not allow_internal_control and has_control_or_space(stripped):
        raise ConfigError(f"{key}: contains invalid whitespace or control characters")
    return SecretStr(stripped, raw=raw)


def _parse_csv_snowflakes(raw: str | None, field_name: str) -> tuple[str, ...]:
    if raw is None or not raw.strip(_STRIP_CHARS):
        return ()
    out: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        item = part.strip(_STRIP_CHARS)
        if not item:
            continue
        if not SNOWFLAKE_RE.fullmatch(item):
            raise ConfigError(f"{field_name}: {item!r} is not a 15-21 digit numeric Discord ID")
        if item not in seen:
            seen.add(item)
            out.append(item)
    return tuple(out)


def _empty_str_dict() -> dict[str, str]:
    return {}


@dataclass(frozen=True, slots=True)
class SetupGlobalState:
    """Non-secret global overrides configured via /setup and stored in SQLite."""

    bot_watch_enabled: bool | None = None
    bot_watch_offline: bool | None = None
    bot_watch_offline_after_seconds: int | None = None
    bot_added: bool | None = None
    channel_watch: bool | None = None
    people_watch: bool | None = None
    access_watch: bool | None = None
    dm_users: tuple[str, ...] = ()
    dm_users_override: bool = False
    telegram_chat_id: str | None = None
    discord_webhook_mention_role: str | None = None
    discord_webhook_mention_role_override: bool = False
    slack_mention: str | None = None
    slack_mention_override: bool = False
    telegram_mention: str | None = None
    telegram_mention_override: bool = False
    min_severity_by_type: dict[str, str] = field(default_factory=_empty_str_dict)

    def to_json(self) -> str:
        return json.dumps(
            {
                "bot_watch_enabled": self.bot_watch_enabled,
                "bot_watch_offline": self.bot_watch_offline,
                "bot_watch_offline_after_seconds": self.bot_watch_offline_after_seconds,
                "bot_added": self.bot_added,
                "channel_watch": self.channel_watch,
                "people_watch": self.people_watch,
                "access_watch": self.access_watch,
                "dm_users": list(self.dm_users),
                "dm_users_override": self.dm_users_override,
                "telegram_chat_id": self.telegram_chat_id,
                "discord_webhook_mention_role": self.discord_webhook_mention_role,
                "discord_webhook_mention_role_override": self.discord_webhook_mention_role_override,
                "slack_mention": self.slack_mention,
                "slack_mention_override": self.slack_mention_override,
                "telegram_mention": self.telegram_mention,
                "telegram_mention_override": self.telegram_mention_override,
                "min_severity_by_type": dict(self.min_severity_by_type),
            },
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, raw: str | None) -> SetupGlobalState:
        if not raw:
            return cls()
        try:
            obj: object = json.loads(raw)
        except json.JSONDecodeError:
            return cls()
        if not isinstance(obj, dict):
            return cls()
        d = cast(dict[str, object], obj)

        def _opt_bool(k: str) -> bool | None:
            v = d.get(k)
            return v if isinstance(v, bool) else None

        def _opt_int(k: str) -> int | None:
            v = d.get(k)
            if isinstance(v, int) and not isinstance(v, bool) and v >= MIN_OFFLINE_AFTER_SECONDS:
                return v
            return None

        def _opt_str(k: str) -> str | None:
            v = d.get(k)
            return v if isinstance(v, str) and v.strip() else None

        raw_dm = d.get("dm_users")
        dm_users: tuple[str, ...] = ()
        if isinstance(raw_dm, list):
            dm_users = tuple(
                str(u)
                for u in cast(list[object], raw_dm)
                if isinstance(u, str) and SNOWFLAKE_RE.fullmatch(u)
            )
        raw_sev = d.get("min_severity_by_type")
        sev_map: dict[str, str] = {}
        if isinstance(raw_sev, dict):
            for k, v in cast(dict[object, object], raw_sev).items():
                if (
                    isinstance(k, str)
                    and k in _VALID_DEST_TYPES
                    and isinstance(v, str)
                    and v in {"low", "medium", "high"}
                ):
                    sev_map[k] = v
        tg_chat = _opt_str("telegram_chat_id")
        if tg_chat is not None and not TELEGRAM_CHAT_ID_RE.fullmatch(tg_chat):
            tg_chat = None
        wh_role = _opt_str("discord_webhook_mention_role")
        if wh_role is not None and not SNOWFLAKE_RE.fullmatch(wh_role):
            wh_role = None

        raw_slack_mention = _opt_str("slack_mention")
        slack_mention: str | None = None
        if raw_slack_mention is not None:
            try:
                slack_mention = validate_slack_mention(raw_slack_mention)
            except ValueError:
                slack_mention = None

        raw_tg_mention = _opt_str("telegram_mention")
        tg_mention: str | None = None
        if raw_tg_mention is not None:
            try:
                tg_mention = validate_telegram_mention(raw_tg_mention)
            except ValueError:
                tg_mention = None

        return cls(
            bot_watch_enabled=_opt_bool("bot_watch_enabled"),
            bot_watch_offline=_opt_bool("bot_watch_offline"),
            bot_watch_offline_after_seconds=_opt_int("bot_watch_offline_after_seconds"),
            bot_added=_opt_bool("bot_added"),
            channel_watch=_opt_bool("channel_watch"),
            people_watch=_opt_bool("people_watch"),
            access_watch=_opt_bool("access_watch"),
            dm_users=dm_users,
            dm_users_override=bool(d.get("dm_users_override", False)),
            telegram_chat_id=tg_chat,
            discord_webhook_mention_role=wh_role,
            discord_webhook_mention_role_override=bool(
                d.get("discord_webhook_mention_role_override", False)
            ),
            slack_mention=slack_mention,
            slack_mention_override=bool(d.get("slack_mention_override", False)),
            telegram_mention=tg_mention,
            telegram_mention_override=bool(d.get("telegram_mention_override", False)),
            min_severity_by_type=sev_map,
        )


@dataclass(frozen=True, slots=True)
class SetupGuildState:
    """Non-secret per-server monitoring setup stored in SQLite."""

    server_id: str
    enabled: bool = True
    bot_refs: tuple[str, ...] = ()
    custom_bot_names: dict[str, str] = field(default_factory=_empty_str_dict)
    channels: ChannelWatchConfig = field(default_factory=ChannelWatchConfig)
    people: tuple[str, ...] = ()

    def to_json(self) -> str:
        return json.dumps(
            {
                "server_id": self.server_id,
                "enabled": self.enabled,
                "bot_refs": list(self.bot_refs),
                "custom_bot_names": dict(self.custom_bot_names),
                "channels": {
                    "auto": self.channels.auto,
                    "member_role": self.channels.member_role,
                    "include": list(self.channels.include),
                    "exclude": list(self.channels.exclude),
                },
                "people": list(self.people),
            },
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, server_id: str, raw: str) -> SetupGuildState | None:
        if not SNOWFLAKE_RE.fullmatch(server_id):
            return None
        try:
            obj: object = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if not isinstance(obj, dict):
            return None
        d = cast(dict[str, object], obj)
        presets = load_presets()

        bot_refs: list[str] = []
        raw_bots = d.get("bot_refs")
        if isinstance(raw_bots, list):
            for item in cast(list[object], raw_bots):
                if isinstance(item, str) and (item in presets or SNOWFLAKE_RE.fullmatch(item)):
                    bot_refs.append(item)

        custom_names: dict[str, str] = {}
        raw_names = d.get("custom_bot_names")
        if isinstance(raw_names, dict):
            for k, v in cast(dict[object, object], raw_names).items():
                if isinstance(k, str) and SNOWFLAKE_RE.fullmatch(k) and isinstance(v, str):
                    clean = _sanitize_label(v)
                    if clean:
                        custom_names[k] = clean

        ch_auto = True
        member_role: str | None = None
        include: tuple[str, ...] = ()
        exclude: tuple[str, ...] = ()
        raw_ch = d.get("channels")
        if isinstance(raw_ch, dict):
            ch = cast(dict[str, object], raw_ch)
            if isinstance(ch.get("auto"), bool):
                ch_auto = cast(bool, ch["auto"])
            mr = ch.get("member_role")
            if isinstance(mr, str) and SNOWFLAKE_RE.fullmatch(mr):
                member_role = mr
            raw_inc = ch.get("include")
            if isinstance(raw_inc, list):
                include = tuple(
                    s
                    for s in cast(list[object], raw_inc)
                    if isinstance(s, str) and SNOWFLAKE_RE.fullmatch(s)
                )
            raw_exc = ch.get("exclude")
            if isinstance(raw_exc, list):
                exclude = tuple(
                    s
                    for s in cast(list[object], raw_exc)
                    if isinstance(s, str) and SNOWFLAKE_RE.fullmatch(s)
                )

        raw_enabled = d.get("enabled")
        enabled = raw_enabled if isinstance(raw_enabled, bool) else True

        people_list: list[str] = []
        seen_people: set[str] = set()
        raw_people = d.get("people")
        if isinstance(raw_people, list):
            for item in cast(list[object], raw_people):
                if (
                    isinstance(item, str)
                    and SNOWFLAKE_RE.fullmatch(item)
                    and item not in seen_people
                ):
                    seen_people.add(item)
                    people_list.append(item)
                    if len(people_list) >= MAX_PEOPLE_PER_SERVER:
                        break

        return cls(
            server_id=server_id,
            enabled=enabled,
            bot_refs=tuple(bot_refs),
            custom_bot_names=custom_names,
            channels=ChannelWatchConfig(
                auto=ch_auto,
                member_role=member_role,
                include=include,
                exclude=exclude,
            ),
            people=tuple(people_list),
        )


def _parse_env_watch_bots(env: Mapping[str, str]) -> tuple[str, ...] | None:
    """Parse optional `WATCH_BOTS` env var (`None` when unset or `auto`)."""
    raw = env.get("WATCH_BOTS", "").strip(_STRIP_CHARS)
    if not raw or raw.lower() == "auto":
        return None
    presets = load_presets()
    refs: list[str] = []
    for part in raw.split(","):
        ref = part.strip(_STRIP_CHARS)
        if not ref:
            continue
        if ref not in presets and not SNOWFLAKE_RE.fullmatch(ref):
            raise ConfigError(f"WATCH_BOTS: unknown preset key or invalid bot ID {ref!r}")
        refs.append(ref)
    return tuple(refs)


def _resolve_bot_refs(
    refs: Sequence[str],
    custom_bots: Mapping[str, CustomBotConfig],
) -> tuple[WatchedBotConfig, ...]:
    presets = load_presets()
    resolved: list[WatchedBotConfig] = []
    seen_ids: set[str] = set()
    for ref in refs:
        if ref in presets:
            preset = presets[ref]
            if preset.user_id in seen_ids:
                continue
            seen_ids.add(preset.user_id)
            custom = custom_bots.get(preset.user_id)
            resolved.append(
                WatchedBotConfig(
                    user_id=preset.user_id,
                    name=custom.name if custom is not None else preset.name,
                    preset_key=preset.key,
                    application_id=preset.application_id,
                    status_page=preset.status_page,
                )
            )
        elif SNOWFLAKE_RE.fullmatch(ref):
            if ref in seen_ids:
                continue
            seen_ids.add(ref)
            preset = preset_by_user_id(ref)
            custom = custom_bots.get(ref)
            name = (
                custom.name
                if custom is not None
                else (preset.name if preset is not None else f"Bot {ref}")
            )
            resolved.append(
                WatchedBotConfig(
                    user_id=ref,
                    name=name,
                    preset_key=preset.key if preset is not None else None,
                    application_id=preset.application_id if preset is not None else None,
                    status_page=preset.status_page if preset is not None else None,
                )
            )
    return tuple(resolved)


def zero_yaml_modules(env: Mapping[str, str], global_state: SetupGlobalState) -> ModulesConfig:
    """Modules without a config file: what `/setup` saved, otherwise the `WATCH_*` variables."""
    env_bw = _parse_env_bool(env, "WATCH_BOT_WATCH", True)
    env_off = _parse_env_bool(env, "WATCH_OFFLINE", True)
    env_off_after = _parse_env_duration_seconds(
        env, "WATCH_OFFLINE_AFTER", DEFAULT_OFFLINE_AFTER_SECONDS
    )
    env_ba = _parse_env_bool(env, "WATCH_BOT_ADDED", True)
    env_cw = _parse_env_bool(env, "WATCH_CHANNEL_WATCH", True)
    env_pw = _parse_env_bool(env, "WATCH_PEOPLE_WATCH", True)
    env_aw = _parse_env_bool(env, "WATCH_ACCESS_WATCH", True)

    return ModulesConfig(
        bot_watch=BotWatchModuleConfig(
            enabled=(
                global_state.bot_watch_enabled
                if global_state.bot_watch_enabled is not None
                else env_bw
            ),
            offline=(
                global_state.bot_watch_offline
                if global_state.bot_watch_offline is not None
                else env_off
            ),
            offline_after_seconds=(
                global_state.bot_watch_offline_after_seconds
                if global_state.bot_watch_offline_after_seconds is not None
                else env_off_after
            ),
        ),
        bot_added=(global_state.bot_added if global_state.bot_added is not None else env_ba),
        channel_watch=(
            global_state.channel_watch if global_state.channel_watch is not None else env_cw
        ),
        people_watch=(
            global_state.people_watch if global_state.people_watch is not None else env_pw
        ),
        access_watch=(
            global_state.access_watch if global_state.access_watch is not None else env_aw
        ),
    )


def load_zero_yaml_config(
    *,
    env: Mapping[str, str] | None = None,
    store: Store | None = None,
) -> AppConfig:
    """Build an `AppConfig` purely from environment variables + persisted SQLite /setup state."""
    resolved_env: Mapping[str, str] = os.environ if env is None else env
    discord_token = _parse_env_secret(resolved_env, "DISCORD_TOKEN", required=True)
    if discord_token is None:  # pragma: no cover - required=True raises above
        raise ConfigError("DISCORD_TOKEN: environment variable is missing or empty")

    global_state = (
        SetupGlobalState.from_json(store.get_setup_global())
        if store is not None
        else SetupGlobalState()
    )

    modules = zero_yaml_modules(resolved_env, global_state)

    parsed_env_bots = _parse_env_watch_bots(resolved_env)
    env_bot_refs: tuple[str, ...] = () if parsed_env_bots is None else parsed_env_bots

    env_server_ids = _parse_csv_snowflakes(resolved_env.get("WATCH_SERVERS"), "WATCH_SERVERS")

    guild_states: dict[str, SetupGuildState] = {}
    if store is not None:
        for sid, raw_json in store.list_guild_setups().items():
            # WATCH_SERVERS, when set, is the allowlist: a saved row never widens it.
            if env_server_ids and sid not in env_server_ids:
                continue
            parsed_gs = SetupGuildState.from_json(sid, raw_json)
            if parsed_gs is not None:
                guild_states[sid] = parsed_gs

    def _guild_custom_bots(gs: SetupGuildState) -> dict[str, CustomBotConfig]:
        return {
            bid: CustomBotConfig(user_id=bid, name=bname)
            for bid, bname in gs.custom_bot_names.items()
        }

    servers: list[ServerConfig] = []
    seen_server_ids: set[str] = set()
    for sid in env_server_ids:
        seen_server_ids.add(sid)
        gs = guild_states.get(sid)
        if gs is not None:
            if gs.enabled:
                servers.append(
                    ServerConfig(
                        id=sid,
                        bots=_resolve_bot_refs(gs.bot_refs, _guild_custom_bots(gs)),
                        channels=gs.channels,
                        people=gs.people,
                    )
                )
        else:
            servers.append(
                ServerConfig(
                    id=sid,
                    bots=_resolve_bot_refs(env_bot_refs, {}),
                    channels=ChannelWatchConfig(auto=True),
                )
            )

    for sid, gs in sorted(guild_states.items()):
        if sid in seen_server_ids or not gs.enabled:
            continue
        seen_server_ids.add(sid)
        servers.append(
            ServerConfig(
                id=sid,
                bots=_resolve_bot_refs(gs.bot_refs, _guild_custom_bots(gs)),
                channels=gs.channels,
                people=gs.people,
            )
        )

    def _dest_severity(dest_type: str, env_key: str) -> Severity:
        override = global_state.min_severity_by_type.get(dest_type)
        if override is not None:
            return Severity(override)
        return _parse_env_severity(resolved_env, env_key, Severity.LOW)

    alerts: list[AlertDestinationConfig] = []

    slack_url = _parse_env_secret(resolved_env, "SLACK_WEBHOOK_URL")
    if slack_url is not None:
        _validate_https_url(slack_url.get_secret_value(), "SLACK_WEBHOOK_URL")
        if global_state.slack_mention_override or global_state.slack_mention is not None:
            slack_mention = global_state.slack_mention
        else:
            raw_env_sm = resolved_env.get("SLACK_MENTION", "").strip(_STRIP_CHARS)
            if raw_env_sm:
                try:
                    slack_mention = validate_slack_mention(raw_env_sm)
                except ValueError as exc:
                    raise ConfigError(f"SLACK_MENTION: {exc}") from None
            else:
                slack_mention = None
        alerts.append(
            SlackAlertConfig(
                name="slack",
                webhook_env="SLACK_WEBHOOK_URL",
                webhook_url=slack_url,
                mention=slack_mention,
                min_severity=_dest_severity("slack", "SLACK_MIN_SEVERITY"),
            )
        )

    tg_token = _parse_env_secret(resolved_env, "TELEGRAM_BOT_TOKEN", allow_internal_control=True)
    tg_chat = global_state.telegram_chat_id or (
        resolved_env.get("TELEGRAM_CHAT_ID", "").strip(_STRIP_CHARS) or None
    )
    if tg_token is not None and tg_chat is not None:
        if not TELEGRAM_CHAT_ID_RE.fullmatch(tg_chat):
            raise ConfigError("TELEGRAM_CHAT_ID: must be a non-zero numeric Telegram chat ID")
        if global_state.telegram_mention_override or global_state.telegram_mention is not None:
            tg_mention = global_state.telegram_mention
        else:
            raw_env_tm = resolved_env.get("TELEGRAM_MENTION", "").strip(_STRIP_CHARS)
            if raw_env_tm:
                try:
                    tg_mention = validate_telegram_mention(raw_env_tm)
                except ValueError as exc:
                    raise ConfigError(f"TELEGRAM_MENTION: {exc}") from None
            else:
                tg_mention = None
        alerts.append(
            TelegramAlertConfig(
                name="telegram",
                token_env=_ENV_TELEGRAM_KEY,
                token=tg_token,
                chat_id=tg_chat,
                mention=tg_mention,
                min_severity=_dest_severity("telegram", "TELEGRAM_MIN_SEVERITY"),
            )
        )

    dwh_url = _parse_env_secret(resolved_env, "DISCORD_ALERT_WEBHOOK")
    if dwh_url is not None:
        match = DISCORD_WEBHOOK_URL_RE.fullmatch(dwh_url.get_secret_value())
        if not match:
            raise ConfigError(
                "DISCORD_ALERT_WEBHOOK: must be a https://discord.com/api/webhooks/<id>/<token> URL"
            )
        env_role = resolved_env.get("DISCORD_WEBHOOK_MENTION_ROLE", "").strip(_STRIP_CHARS) or None
        if env_role is not None and not SNOWFLAKE_RE.fullmatch(env_role):
            raise ConfigError(
                "DISCORD_WEBHOOK_MENTION_ROLE: must be a 15-21 digit numeric Discord role ID"
            )
        if global_state.discord_webhook_mention_role_override:
            mention_role = global_state.discord_webhook_mention_role
        else:
            mention_role = global_state.discord_webhook_mention_role or env_role
        alerts.append(
            DiscordWebhookAlertConfig(
                name="discord_webhook",
                url_env="DISCORD_ALERT_WEBHOOK",
                webhook_url=dwh_url,
                webhook_id=match.group("id"),
                mention_role=mention_role,
                min_severity=_dest_severity("discord_webhook", "DISCORD_WEBHOOK_MIN_SEVERITY"),
            )
        )

    env_dm_users = _parse_csv_snowflakes(resolved_env.get("DISCORD_DM_USERS"), "DISCORD_DM_USERS")
    if global_state.dm_users_override:
        dm_users = global_state.dm_users
    else:
        combined_dm: list[str] = list(env_dm_users)
        for uid in global_state.dm_users:
            if uid not in combined_dm:
                combined_dm.append(uid)
        dm_users = tuple(combined_dm)
    if dm_users:
        alerts.append(
            DiscordDmAlertConfig(
                name="discord_dm",
                users=dm_users,
                min_severity=_dest_severity("discord_dm", "DISCORD_DM_MIN_SEVERITY"),
            )
        )

    hb_url = _parse_env_secret(resolved_env, "HEARTBEAT_URL")
    if hb_url is not None:
        _validate_https_url(hb_url.get_secret_value(), "HEARTBEAT_URL")

    return AppConfig(
        discord_token_env=_ENV_DISCORD_KEY,
        discord_token=discord_token,
        modules=modules,
        servers=tuple(servers),
        alerts=tuple(alerts),
        heartbeat_url=hb_url,
        telegram_chat_id=global_state.telegram_chat_id,
    )


class SetupController:
    """Pure, SQLite-backed controller for /setup commands (never stores or displays secrets)."""

    def __init__(self, *, store: Store, env: Mapping[str, str]) -> None:
        self._store = store
        self._env = env

    def current_config(self) -> AppConfig:
        return load_zero_yaml_config(env=self._env, store=self._store)

    @contextmanager
    def transaction(self) -> Generator[None, None, None]:
        """Make several `/setup` mutations atomic so a later validation error rolls back."""
        with self._store.transaction():
            yield

    def snapshot_state(self) -> tuple[str | None, dict[str, str]]:
        """Capture raw saved `/setup` state for rollback if a hot reload fails."""
        return self._store.get_setup_global(), self._store.list_guild_setups()

    def max_audit_outbox_id(self) -> int:
        return self._store.max_outbox_id()

    def rollback_state(
        self,
        before: tuple[str | None, dict[str, str]],
        after: tuple[str | None, dict[str, str]],
        *,
        outbox_after: int,
        outbox_through: int,
    ) -> None:
        """Undo the saved change from `before` to `after` and any audit alert written for it.

        Settings that aren't as in `after` any more were saved by something else since, such as
        turning off a server that lost its trust. They stay.
        """
        with self._store.transaction():
            global_raw, guild_setups = self.snapshot_state()
            if global_raw == after[0]:
                global_raw = before[0]
            for sid in before[1].keys() | after[1].keys():
                if guild_setups.get(sid) != after[1].get(sid):
                    continue
                if sid in before[1]:
                    guild_setups[sid] = before[1][sid]
                else:
                    guild_setups.pop(sid, None)
            self._store.delete_outbox_range(after_id=outbox_after, through_id=outbox_through)
            self._store.restore_setup_state(global_raw, guild_setups)

    def has_guild_setup(self, server_id: str) -> bool:
        """Return True if `server_id` has persisted /setup state in SQLite."""
        return self._store.get_guild_setup(server_id) is not None

    def _load_global(self) -> SetupGlobalState:
        return SetupGlobalState.from_json(self._store.get_setup_global())

    def _load_or_init_guild(self, server_id: str) -> SetupGuildState:
        raw = self._store.get_guild_setup(server_id)
        if raw is not None:
            parsed = SetupGuildState.from_json(server_id, raw)
            if parsed is not None:
                return parsed
        env_bots = _parse_env_watch_bots(self._env)
        return SetupGuildState(server_id=server_id, bot_refs=env_bots or ())

    def is_trusted_guild(
        self,
        server_id: str,
        *,
        owner_id: str | None,
        operator_ids: Collection[str],
    ) -> bool:
        """Whether whoever hosts this watcher vouched for the server.

        With WATCH_SERVERS set, only the servers it lists. Without it, only servers owned by
        the Discord application's owner or a member of its team (`operator_ids`). Anyone can
        add a public bot to a server they own, so owning a server proves nothing by itself.
        """
        env_servers = _parse_csv_snowflakes(self._env.get("WATCH_SERVERS"), "WATCH_SERVERS")
        if env_servers:
            return server_id in env_servers
        return owner_id is not None and owner_id in operator_ids

    def trusts_by_operator(self) -> bool:
        """Whether the trust gate needs the application's owner (WATCH_SERVERS unset)."""
        return not _parse_csv_snowflakes(self._env.get("WATCH_SERVERS"), "WATCH_SERVERS")

    def auto_enroll_guild(
        self,
        server_id: str,
        *,
        owner_id: str | None,
        operator_ids: Collection[str],
        detected_presets: Sequence[str],
    ) -> tuple[AppConfig, bool]:
        """Auto-enroll a trusted server on first connect if not yet saved in SQLite."""
        if not SNOWFLAKE_RE.fullmatch(server_id):
            return self.current_config(), False
        if self._store.get_guild_setup(server_id) is not None:
            return self.current_config(), False
        if not self.is_trusted_guild(server_id, owner_id=owner_id, operator_ids=operator_ids):
            return self.current_config(), False

        env_bots = _parse_env_watch_bots(self._env)
        if env_bots is not None:
            initial_refs = env_bots
        else:
            presets = load_presets()
            initial_refs = tuple(dict.fromkeys(k for k in detected_presets if k in presets))
        gs = SetupGuildState(
            server_id=server_id,
            bot_refs=initial_refs,
            channels=ChannelWatchConfig(auto=True),
        )
        with self._store.transaction():
            self._store.set_guild_setup(server_id, gs.to_json())
            # If zero alert destinations exist anywhere, default to DMing the server owner.
            cfg_now = self.current_config()
            if not cfg_now.alerts and owner_id is not None and SNOWFLAKE_RE.fullmatch(owner_id):
                g_state = self._load_global()
                if not g_state.dm_users_override and not g_state.dm_users:
                    updated_g = replace(
                        g_state,
                        dm_users=(owner_id,),
                        dm_users_override=True,
                    )
                    self._store.set_setup_global(updated_g.to_json())
        return self.current_config(), True

    def set_server_enabled(self, server_id: str, *, enabled: bool) -> tuple[AppConfig, str]:
        """Enable or disable monitoring for one server (useful for unwatched DM-only servers)."""
        gs = self._load_or_init_guild(server_id)
        updated = replace(gs, enabled=enabled)
        with self._store.transaction():
            self._store.set_guild_setup(server_id, updated.to_json())
            if not enabled:  # or enabling it later would report what happened while it was off
                self._store.delete_meta(ENROLL_FAILED_META_PREFIX + server_id)
        state_txt = "enabled" if enabled else "disabled (unwatched)"
        return self.current_config(), f"Monitoring for this server is now {state_txt}."

    def update_modules(
        self,
        *,
        bot_watch: bool | None = None,
        offline: bool | None = None,
        offline_after_minutes: int | None = None,
        bot_added: bool | None = None,
        channel_watch: bool | None = None,
        people_watch: bool | None = None,
        access_watch: bool | None = None,
    ) -> tuple[AppConfig, str]:
        if offline_after_minutes is not None and not (4 <= offline_after_minutes <= 60):
            raise ValueError("offline_after_minutes must be between 4 and 60 minutes")
        g_state = self._load_global()
        updated = replace(
            g_state,
            bot_watch_enabled=(bot_watch if bot_watch is not None else g_state.bot_watch_enabled),
            bot_watch_offline=offline if offline is not None else g_state.bot_watch_offline,
            bot_watch_offline_after_seconds=(
                offline_after_minutes * 60
                if offline_after_minutes is not None
                else g_state.bot_watch_offline_after_seconds
            ),
            bot_added=bot_added if bot_added is not None else g_state.bot_added,
            channel_watch=(channel_watch if channel_watch is not None else g_state.channel_watch),
            people_watch=(people_watch if people_watch is not None else g_state.people_watch),
            access_watch=(access_watch if access_watch is not None else g_state.access_watch),
        )
        self._store.set_setup_global(updated.to_json())
        cfg = self.current_config()
        m = cfg.modules
        summary = (
            f"Modules updated: bot_watch={'on' if m.bot_watch.enabled else 'off'} "
            f"(offline={'on' if m.bot_watch.offline_enabled else 'off'}, "
            f"after={m.bot_watch.offline_after_seconds // 60}m), "
            f"bot_added={'on' if m.bot_added else 'off'}, "
            f"channel_watch={'on' if m.channel_watch else 'off'}, "
            f"people_watch={'on' if m.people_watch else 'off'}, "
            f"access_watch={'on' if m.access_watch else 'off'}."
        )
        return cfg, summary

    def add_bot(
        self,
        server_id: str,
        *,
        ref: str,
        custom_name: str | None = None,
    ) -> tuple[AppConfig, str]:
        cleaned = ref.strip(_STRIP_CHARS)
        presets = load_presets()
        gs = self._load_or_init_guild(server_id)
        custom_names = dict(gs.custom_bot_names)

        if cleaned in presets:
            canonical_ref = cleaned
            target_uid = presets[cleaned].user_id
            label = f"{presets[cleaned].name} ({cleaned})"
        elif SNOWFLAKE_RE.fullmatch(cleaned):
            preset = preset_by_user_id(cleaned)
            if preset is not None:
                canonical_ref = preset.key
                target_uid = preset.user_id
                label = f"{preset.name} ({preset.key})"
            else:
                canonical_ref = cleaned
                target_uid = cleaned
                safe_name = _sanitize_label(custom_name or "") or f"Bot {cleaned}"
                custom_names[cleaned] = safe_name
                label = f"{escape_discord(safe_name)} ({cleaned})"
        else:
            raise ValueError(f"Unknown preset key or invalid bot ID: {cleaned!r}")

        # Deduplicate by resolved user ID.
        new_refs: list[str] = []
        already_present = False
        for existing in gs.bot_refs:
            existing_uid = presets[existing].user_id if existing in presets else existing
            if existing_uid == target_uid:
                already_present = True
                new_refs.append(canonical_ref)
            else:
                new_refs.append(existing)
        if not already_present:
            new_refs.append(canonical_ref)

        updated = replace(gs, bot_refs=tuple(new_refs), custom_bot_names=custom_names)
        self._store.set_guild_setup(server_id, updated.to_json())
        action = "Updated" if already_present else "Added"
        return self.current_config(), f"{action} watched bot: {label}."

    def remove_bot(self, server_id: str, *, ref: str) -> tuple[AppConfig, str]:
        cleaned = ref.strip(_STRIP_CHARS)
        presets = load_presets()
        gs = self._load_or_init_guild(server_id)
        target_uid = presets[cleaned].user_id if cleaned in presets else cleaned

        new_refs: list[str] = []
        removed = False
        for existing in gs.bot_refs:
            existing_uid = presets[existing].user_id if existing in presets else existing
            if existing == cleaned or existing_uid == target_uid:
                removed = True
                continue
            new_refs.append(existing)

        if not removed:
            return self.current_config(), f"Bot {cleaned!r} was not in the watched list."

        custom_names = dict(gs.custom_bot_names)
        custom_names.pop(target_uid, None)
        updated = replace(gs, bot_refs=tuple(new_refs), custom_bot_names=custom_names)
        self._store.set_guild_setup(server_id, updated.to_json())
        return self.current_config(), f"Removed watched bot: {cleaned}."

    def apply_detected_bots(
        self,
        server_id: str,
        *,
        preset_keys: Sequence[str],
        other_bots: Sequence[tuple[str, str]] = (),
    ) -> tuple[AppConfig, str]:
        with self._store.transaction():
            added_labels: list[str] = []
            cfg = self.current_config()
            before_ids = {b.user_id for s in cfg.servers if s.id == server_id for b in s.bots}
            for key in preset_keys:
                presets = load_presets()
                if key in presets and presets[key].user_id not in before_ids:
                    cfg, _ = self.add_bot(server_id, ref=key)
                    before_ids.add(presets[key].user_id)
                    added_labels.append(f"{presets[key].name} ({key})")
            for uid, name in other_bots:
                if SNOWFLAKE_RE.fullmatch(uid) and uid not in before_ids:
                    cfg, _ = self.add_bot(server_id, ref=uid, custom_name=name)
                    before_ids.add(uid)
                    safe_name = _sanitize_label(name) or uid
                    added_labels.append(f"{escape_discord(safe_name)} ({uid})")
            if not added_labels:
                return cfg, "No new bots found to add (all detected bots are already watched)."
            return cfg, f"Added {len(added_labels)} detected bot(s): {', '.join(added_labels)}."

    def update_channels(
        self,
        server_id: str,
        *,
        auto: bool | None = None,
        member_role: str | None = None,
        clear_member_role: bool = False,
        include_add: str | None = None,
        exclude_add: str | None = None,
        remove_override: str | None = None,
    ) -> tuple[AppConfig, str]:
        gs = self._load_or_init_guild(server_id)
        ch = gs.channels

        next_auto = ch.auto if auto is None else auto
        if clear_member_role:
            next_member_role = None
        elif member_role is not None:
            if not SNOWFLAKE_RE.fullmatch(member_role):
                raise ValueError("member_role must be a valid Discord role ID")
            next_member_role = member_role
        else:
            next_member_role = ch.member_role

        inc = list(ch.include)
        exc = list(ch.exclude)
        if include_add is not None:
            if not SNOWFLAKE_RE.fullmatch(include_add):
                raise ValueError("include_channel must be a valid channel ID")
            if include_add not in inc:
                inc.append(include_add)
            if include_add in exc:
                exc.remove(include_add)
        if exclude_add is not None:
            if not SNOWFLAKE_RE.fullmatch(exclude_add):
                raise ValueError("exclude_channel must be a valid channel ID")
            if exclude_add not in exc:
                exc.append(exclude_add)
            if exclude_add in inc:
                inc.remove(exclude_add)
        if remove_override is not None:
            cleaned_remove = remove_override.strip(_STRIP_CHARS)
            if not SNOWFLAKE_RE.fullmatch(cleaned_remove):
                raise ValueError("remove_override must be a valid Discord channel ID")
            if cleaned_remove not in inc and cleaned_remove not in exc:
                raise ValueError(
                    f"remove_override: channel {cleaned_remove} is not in this server's "
                    "include or exclude overrides"
                )
            if cleaned_remove in inc:
                inc.remove(cleaned_remove)
            if cleaned_remove in exc:
                exc.remove(cleaned_remove)

        updated = replace(
            gs,
            channels=ChannelWatchConfig(
                auto=next_auto,
                member_role=next_member_role,
                include=tuple(inc),
                exclude=tuple(exc),
            ),
        )
        self._store.set_guild_setup(server_id, updated.to_json())
        mr_txt = f"<@&{next_member_role}>" if next_member_role else "none"
        return (
            self.current_config(),
            f"Channel watch updated: auto={'on' if next_auto else 'off'}, "
            f"member_role={mr_txt}, include={len(inc)}, exclude={len(exc)}.",
        )

    def add_person(
        self,
        server_id: str,
        *,
        user_id: str,
        display_name: str | None = None,
    ) -> tuple[AppConfig, str]:
        cleaned = user_id.strip(_STRIP_CHARS)
        if not SNOWFLAKE_RE.fullmatch(cleaned):
            raise ValueError("add must be a valid Discord user ID")
        gs = self._load_or_init_guild(server_id)
        if cleaned in gs.people:
            return self.current_config(), f"Person {cleaned} is already watched in this server."
        if len(gs.people) >= MAX_PEOPLE_PER_SERVER:
            raise ValueError(
                f"people watch supports at most {MAX_PEOPLE_PER_SERVER} people per server"
            )
        updated = replace(gs, people=(*gs.people, cleaned))
        self._store.set_guild_setup(server_id, updated.to_json())
        safe_name = _sanitize_label(display_name or "")
        label = f"{escape_discord(safe_name)} ({cleaned})" if safe_name else cleaned
        return self.current_config(), f"Watching person: {label}."

    def remove_person(
        self,
        server_id: str,
        *,
        user_id: str,
        display_name: str | None = None,
    ) -> tuple[AppConfig, str]:
        cleaned = user_id.strip(_STRIP_CHARS)
        if not SNOWFLAKE_RE.fullmatch(cleaned):
            raise ValueError("remove must be a valid Discord user ID")
        gs = self._load_or_init_guild(server_id)
        if cleaned not in gs.people:
            raise ValueError(f"remove: person {cleaned} is not watched in this server")
        updated = replace(gs, people=tuple(pid for pid in gs.people if pid != cleaned))
        self._store.set_guild_setup(server_id, updated.to_json())
        safe_name = _sanitize_label(display_name or "")
        label = f"{escape_discord(safe_name)} ({cleaned})" if safe_name else cleaned
        return self.current_config(), f"Removed watched person: {label}."

    def add_dm_user(self, user_id: str) -> tuple[AppConfig, str]:
        if not SNOWFLAKE_RE.fullmatch(user_id):
            raise ValueError("user_id must be a valid 15-21 digit Discord user ID")
        cfg = self.current_config()
        current_dm = [
            uid for d in cfg.alerts if isinstance(d, DiscordDmAlertConfig) for uid in d.users
        ]
        if user_id not in current_dm:
            current_dm.append(user_id)
        g_state = self._load_global()
        updated = replace(g_state, dm_users=tuple(current_dm), dm_users_override=True)
        self._store.set_setup_global(updated.to_json())
        return self.current_config(), f"Added Discord DM recipient: `{user_id}`."

    def remove_dm_user(self, user_id: str) -> tuple[AppConfig, str]:
        cfg = self.current_config()
        current_dm = [
            uid
            for d in cfg.alerts
            if isinstance(d, DiscordDmAlertConfig)
            for uid in d.users
            if uid != user_id
        ]
        g_state = self._load_global()
        updated = replace(g_state, dm_users=tuple(current_dm), dm_users_override=True)
        self._store.set_setup_global(updated.to_json())
        return self.current_config(), f"Removed Discord DM recipient: `{user_id}`."

    def update_alert_options(
        self,
        *,
        telegram_chat_id: str | None = None,
        discord_mention_role: str | None = None,
        clear_discord_mention_role: bool = False,
        slack_mention: str | None = None,
        telegram_mention: str | None = None,
        dest_type: str | None = None,
        min_severity: str | None = None,
        server_id: str | None = None,
    ) -> tuple[AppConfig, str]:
        g_state = self._load_global()
        changes: list[str] = []

        next_tg_chat = g_state.telegram_chat_id
        if telegram_chat_id is not None:
            cleaned_chat = telegram_chat_id.strip(_STRIP_CHARS)
            if not TELEGRAM_CHAT_ID_RE.fullmatch(cleaned_chat):
                raise ValueError("telegram_chat_id must be a non-zero numeric chat ID")
            next_tg_chat = cleaned_chat
            changes.append(f"telegram_chat_id=`{cleaned_chat}`")

        next_wh_role = g_state.discord_webhook_mention_role
        next_wh_role_override = g_state.discord_webhook_mention_role_override
        if clear_discord_mention_role:
            next_wh_role = None
            next_wh_role_override = True
            changes.append("webhook_mention_role=cleared")
        elif discord_mention_role is not None:
            cleaned_role = discord_mention_role.strip(_STRIP_CHARS)
            if not SNOWFLAKE_RE.fullmatch(cleaned_role):
                raise ValueError("webhook_mention_role must be a valid Discord role ID")
            if server_id is not None and cleaned_role == server_id.strip(_STRIP_CHARS):
                raise ValueError("webhook_mention_role cannot be this server's @everyone role ID")
            next_wh_role = cleaned_role
            next_wh_role_override = True
            changes.append(f"webhook_mention_role=`{cleaned_role}`")

        next_slack_mention = g_state.slack_mention
        next_slack_mention_override = g_state.slack_mention_override
        if slack_mention is not None:
            cleaned_sm = slack_mention.strip(_STRIP_CHARS)
            if cleaned_sm.lower() in {"", "none", "clear"}:
                next_slack_mention = None
                next_slack_mention_override = True
                changes.append("slack_mention=cleared")
            else:
                next_slack_mention = validate_slack_mention(cleaned_sm)
                next_slack_mention_override = True
                changes.append(f"slack_mention=`{next_slack_mention}`")

        next_tg_mention = g_state.telegram_mention
        next_tg_mention_override = g_state.telegram_mention_override
        if telegram_mention is not None:
            cleaned_tm = telegram_mention.strip(_STRIP_CHARS)
            if cleaned_tm.lower() in {"", "none", "clear"}:
                next_tg_mention = None
                next_tg_mention_override = True
                changes.append("telegram_mention=cleared")
            else:
                next_tg_mention = validate_telegram_mention(cleaned_tm)
                next_tg_mention_override = True
                changes.append(f"telegram_mention=`{next_tg_mention}`")

        sev_map = dict(g_state.min_severity_by_type)
        if min_severity is not None:
            sev_val = min_severity.strip().lower()
            if sev_val not in {"low", "medium", "high"}:
                raise ValueError("min_severity must be low, medium, or high")
            if dest_type is not None:
                if dest_type not in _VALID_DEST_TYPES:
                    raise ValueError(f"Unknown destination type: {dest_type}")
                sev_map[dest_type] = sev_val
                changes.append(f"min_severity({dest_type})={sev_val}")
            else:
                for dt_key in _VALID_DEST_TYPES:
                    sev_map[dt_key] = sev_val
                changes.append(f"min_severity(all)={sev_val}")

        updated = replace(
            g_state,
            telegram_chat_id=next_tg_chat,
            discord_webhook_mention_role=next_wh_role,
            discord_webhook_mention_role_override=next_wh_role_override,
            slack_mention=next_slack_mention,
            slack_mention_override=next_slack_mention_override,
            telegram_mention=next_tg_mention,
            telegram_mention_override=next_tg_mention_override,
            min_severity_by_type=sev_map,
        )
        self._store.set_setup_global(updated.to_json())
        message = "Alert destination settings updated"
        if changes:
            message += f" ({', '.join(changes)})"
        token_missing = not self._env.get("TELEGRAM_BOT_TOKEN", "").strip(_STRIP_CHARS)
        if next_tg_chat is not None and token_missing:
            message += ". TELEGRAM_BOT_TOKEN is not set; Telegram stays inactive until it is set"
        elif next_tg_chat is not None and not validate_telegram_token(
            self._env["TELEGRAM_BOT_TOKEN"]
        ):
            message += (
                ". TELEGRAM_BOT_TOKEN isn't a valid bot token; Telegram stays inactive until "
                "it is corrected"
            )
        return self.current_config(), f"{message}."

    def format_status_summary(
        self,
        server_id: str,
        *,
        guild_name: str,
        watched_channel_count: int,
        channel_gaps: Sequence[str] = (),
        catchup_failing: Sequence[tuple[str, dt.datetime]] = (),
        audit_log_problem: str | None = None,
        active_modules: ModulesConfig | None = None,
    ) -> str:
        """Render a concise, secret-free status overview for `/setup status`."""
        cfg = self.current_config()
        tg_tok_set = bool(self._env.get("TELEGRAM_BOT_TOKEN", "").strip(_STRIP_CHARS))
        return format_config_status_summary(
            cfg,
            server_id=server_id,
            guild_name=guild_name,
            watched_channel_count=watched_channel_count,
            yaml_mode=False,
            telegram_token_present=tg_tok_set,
            channel_gaps=channel_gaps,
            catchup_failing=catchup_failing,
            audit_log_problem=audit_log_problem,
            active_modules=active_modules,
        )


def _format_catchup_health(
    catchup_failing: Sequence[tuple[str, dt.datetime]], problem: str | None
) -> str:
    """One status line: servers (IDs only) whose audit-log catch-up is failing, and since when."""
    if not catchup_failing:
        return f"Audit-log catch-up: **{problem}**" if problem else "Audit-log catch-up: ok"
    shown = ", ".join(
        f"`{sid}` since {since.astimezone(dt.UTC):%Y-%m-%d %H:%M} UTC"
        for sid, since in catchup_failing[:5]
    )
    more = f" (+{len(catchup_failing) - 5} more)" if len(catchup_failing) > 5 else ""
    return f"Audit-log catch-up: **failing in {len(catchup_failing)} server(s)**: {shown}{more}"


def _module_state(saved: bool, active: bool | None) -> str:
    saved_label = "on" if saved else "off"
    if active is None or active == saved:
        return saved_label
    active_label = "on" if active else "off"
    return f"{saved_label} (restart pending; {active_label} now)"


def format_config_status_summary(
    cfg: AppConfig,
    *,
    server_id: str,
    guild_name: str,
    watched_channel_count: int,
    yaml_mode: bool = False,
    telegram_token_present: bool = False,
    channel_gaps: Sequence[str] = (),
    catchup_failing: Sequence[tuple[str, dt.datetime]] = (),
    audit_log_problem: str | None = None,
    active_modules: ModulesConfig | None = None,
) -> str:
    """Render a secret-free status overview from any `AppConfig` (Zero-YAML or YAML mode)."""
    m = cfg.modules
    srv = next((s for s in cfg.servers if s.id == server_id), None)
    mode_label = "YAML config (read-only)" if yaml_mode else "Zero-YAML + /setup"

    bot_watch_active = active_modules.bot_watch.enabled if active_modules is not None else None
    offline_active = (
        active_modules.bot_watch.offline_enabled if active_modules is not None else None
    )
    bot_added_active = active_modules.bot_added if active_modules is not None else None
    channel_watch_active = active_modules.channel_watch if active_modules is not None else None
    people_watch_active = active_modules.people_watch if active_modules is not None else None
    access_watch_active = active_modules.access_watch if active_modules is not None else None
    safe_guild = escape_discord(_sanitize_label(guild_name))
    lines: list[str] = [
        f"**community-watcher setup — {safe_guild}** (`{server_id}`)",
        f"Mode: `{mode_label}`",
        _format_catchup_health(catchup_failing, audit_log_problem),
        "",
        "**Modules**",
        (
            f"- `bot_watch`: {_module_state(m.bot_watch.enabled, bot_watch_active)} "
            f"(offline: {_module_state(m.bot_watch.offline_enabled, offline_active)}, "
            f"after: {m.bot_watch.offline_after_seconds // 60}m)"
        ),
        f"- `bot_added`: {_module_state(m.bot_added, bot_added_active)}",
        f"- `channel_watch`: {_module_state(m.channel_watch, channel_watch_active)}",
        f"- `people_watch`: {_module_state(m.people_watch, people_watch_active)}",
        f"- `access_watch`: {_module_state(m.access_watch, access_watch_active)}",
        "",
        "**Watched bots in this server**",
    ]
    bots_at = people_at = len(lines)
    bot_lines: list[str] = []
    people_lines: list[str] = []
    if srv is not None and srv.bots:
        for bot in srv.bots:
            key_tag = f" `{bot.preset_key}`" if bot.preset_key else ""
            bot_lines.append(
                f"- {escape_discord(_sanitize_label(bot.name))}{key_tag} (`{bot.user_id}`)"
            )
    else:
        lines.append("- *(none — run `/setup bot-detect` or `/setup bot-add`)*")

    lines.append("")
    lines.append("**Watched people in this server** *(user IDs only)*")
    people_at = len(lines)
    if srv is not None and srv.people:
        people_lines = [f"- `{person_id}`" for person_id in srv.people]
    else:
        lines.append("- *(none — run `/setup people add:@member`)*")

    lines.append("")
    lines.append("**Watched channels in this server**")
    if srv is not None:
        ch = srv.channels
        lines.append(
            f"- Auto read-only/announcement: {'on' if ch.auto else 'off'} "
            f"({watched_channel_count} readable)"
        )
        lines.extend(f"- {gap}" for gap in channel_gaps)
        lines.append(f"- Member role: {f'`{ch.member_role}`' if ch.member_role else 'none'}")
        lines.append(
            f"- Include overrides: {len(ch.include)} | Exclude overrides: {len(ch.exclude)}"
        )
    else:
        lines.append("- *(server not yet enrolled)*")

    lines.append("")
    lines.append("**Alert destinations** *(secrets stay in Railway / host env vars)*")
    if cfg.alerts:
        for dest in cfg.alerts:
            if isinstance(dest, SlackAlertConfig):
                lines.append(f"- Slack (`{dest.webhook_env}` set, min={dest.min_severity.value})")
            elif isinstance(dest, TelegramAlertConfig):
                usable = validate_telegram_token(dest.token.get_secret_value()) is not None
                lines.append(
                    f"- Telegram (`{dest.token_env}` "
                    f"{'set' if usable else '**not a valid bot token: this destination is off**'}, "
                    f"chat=`{dest.chat_id}`, min={dest.min_severity.value})"
                )
            elif isinstance(dest, DiscordWebhookAlertConfig):
                lines.append(
                    f"- Discord webhook (`{dest.url_env}` set, min={dest.min_severity.value})"
                )
            else:
                lines.append(
                    f"- Discord DM ({len(dest.users)} user(s): "
                    f"{', '.join(f'`{u}`' for u in dest.users)}, min={dest.min_severity.value})"
                )
    else:
        lines.append("- *(none configured — add a DM user via `/setup alerts` or set env vars)*")

    if telegram_token_present and not any(isinstance(d, TelegramAlertConfig) for d in cfg.alerts):
        lines.append(
            "- *Tip: `TELEGRAM_BOT_TOKEN` is set; run `/setup alerts telegram_chat_id:...` "
            "to activate Telegram.*"
        )
    lines.append(
        f"- Heartbeat (`HEARTBEAT_URL`): {'configured' if cfg.heartbeat_url else 'not set'}"
    )
    # Discord allows 2,000 characters: shorten the long lists, never what comes after them.
    while True:
        text = "\n".join(
            [
                *lines[:bots_at],
                *_shortened(bot_lines, srv.bots if srv is not None else ()),
                *lines[bots_at:people_at],
                *_shortened(people_lines, srv.people if srv is not None else ()),
                *lines[people_at:],
            ]
        )
        longest = max(bot_lines, people_lines, key=len)
        if len(text) <= 1950 or not longest:
            return text if len(text) <= 1950 else f"{text[:1935]}\n*(cut short)*"
        longest.pop()


def _shortened(shown: Sequence[str], every: Sequence[object]) -> list[str]:
    missing = len(every) - len(shown)
    return [*shown, f"- *…and {missing} more*"] if missing else list(shown)

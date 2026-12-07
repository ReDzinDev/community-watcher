"""Bundled security-bot preset definitions and lookup helpers."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from pathlib import Path
from typing import cast
from urllib.parse import urlparse

import yaml

SNOWFLAKE_RE = re.compile(r"^[0-9]{15,21}\Z")
KEY_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\Z")
ISO_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")

_ALLOWED_TOP_KEYS = frozenset({"presets"})
_ALLOWED_ENTRY_KEYS = frozenset(
    {"key", "name", "category", "user_id", "application_id", "status_page", "sources", "checked"}
)


class PresetError(ValueError):
    """Raised when preset metadata fails validation."""


@dataclass(frozen=True, slots=True)
class BotPreset:
    """Verified preset bot metadata."""

    key: str
    name: str
    category: str
    user_id: str
    application_id: str | None
    status_page: str | None
    sources: tuple[str, ...]
    checked: str

    @property
    def effective_application_id(self) -> str:
        """Application ID to query on Discord's application RPC endpoint."""
        return self.application_id or self.user_id


def _validate_https_url(value: object, field: str, key: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PresetError(f"preset {key!r}: {field} must be a non-empty https URL")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise PresetError(f"preset {key!r}: {field} must not contain whitespace or control chars")
    parsed = urlparse(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise PresetError(f"preset {key!r}: {field} must use https:// with a host and no userinfo")
    return value


def _validate_snowflake(value: object, field: str, key: str) -> str:
    if not isinstance(value, str) or not SNOWFLAKE_RE.fullmatch(value):
        raise PresetError(f"preset {key!r}: {field} must be a 15-21 ASCII digit string")
    return value


def _parse_checked_date(value: object, key: str) -> str:
    if isinstance(value, dt.date) and not isinstance(value, dt.datetime):
        return value.isoformat()
    if not isinstance(value, str) or not ISO_DATE_RE.fullmatch(value):
        raise PresetError(f"preset {key!r}: checked must be an ISO YYYY-MM-DD date")
    try:
        parsed = dt.date.fromisoformat(value)
    except ValueError as exc:
        raise PresetError(f"preset {key!r}: checked must be a valid YYYY-MM-DD date") from exc
    return parsed.isoformat()


def _parse_preset_mapping(raw: object) -> dict[str, BotPreset]:
    if not isinstance(raw, Mapping):
        raise PresetError("presets file must be a YAML mapping")
    raw_map = cast(Mapping[object, object], raw)
    unknown_top = set(raw_map.keys()) - _ALLOWED_TOP_KEYS
    if unknown_top:
        raise PresetError(f"presets file contains unexpected keys: {sorted(map(str, unknown_top))}")
    entries = raw_map.get("presets")
    if not isinstance(entries, list) or not entries:
        raise PresetError("presets file must contain a non-empty 'presets' list")

    result: dict[str, BotPreset] = {}
    seen_user_ids: set[str] = set()
    seen_app_ids: set[str] = set()

    for idx, item in enumerate(cast(list[object], entries)):
        if not isinstance(item, Mapping):
            raise PresetError(f"preset entry {idx} must be a mapping")
        entry = cast(Mapping[object, object], item)

        key_obj = entry.get("key")
        if not isinstance(key_obj, str) or not KEY_RE.fullmatch(key_obj):
            raise PresetError(f"preset entry {idx}: invalid key")
        key = key_obj
        if key in result:
            raise PresetError(f"preset {key!r}: duplicate key")

        unknown_entry = set(entry.keys()) - _ALLOWED_ENTRY_KEYS
        if unknown_entry:
            raise PresetError(f"preset {key!r}: unexpected keys {sorted(map(str, unknown_entry))}")

        name_obj = entry.get("name")
        if not isinstance(name_obj, str) or not name_obj.strip():
            raise PresetError(f"preset {key!r}: name must be a non-empty string")

        category_obj = entry.get("category")
        if not isinstance(category_obj, str) or not category_obj.strip():
            raise PresetError(f"preset {key!r}: category must be a non-empty string")

        user_id = _validate_snowflake(entry.get("user_id"), "user_id", key)
        if user_id in seen_user_ids:
            raise PresetError(f"preset {key!r}: duplicate user_id {user_id}")
        seen_user_ids.add(user_id)

        app_id_raw = entry.get("application_id")
        application_id: str | None = None
        if app_id_raw is not None:
            application_id = _validate_snowflake(app_id_raw, "application_id", key)

        effective_app_id = application_id or user_id
        if effective_app_id in seen_app_ids:
            raise PresetError(f"preset {key!r}: duplicate application_id {effective_app_id}")
        seen_app_ids.add(effective_app_id)

        status_raw = entry.get("status_page")
        status_page: str | None = None
        if status_raw is not None:
            status_page = _validate_https_url(status_raw, "status_page", key)

        sources_raw = entry.get("sources")
        if not isinstance(sources_raw, list) or not sources_raw:
            raise PresetError(f"preset {key!r}: sources must be a non-empty list of URLs")
        sources = tuple(
            _validate_https_url(url, "sources", key) for url in cast(list[object], sources_raw)
        )

        checked = _parse_checked_date(entry.get("checked"), key)

        result[key] = BotPreset(
            key=key,
            name=name_obj.strip(),
            category=category_obj.strip(),
            user_id=user_id,
            application_id=application_id,
            status_page=status_page,
            sources=sources,
            checked=checked,
        )

    return result


def load_presets_from_text(text: str) -> dict[str, BotPreset]:
    """Parse and validate preset definitions from YAML text."""
    raw: object = yaml.safe_load(text)
    return _parse_preset_mapping(raw)


def load_presets_from_path(path: Path) -> dict[str, BotPreset]:
    """Load and validate preset definitions from a YAML file path."""
    return load_presets_from_text(path.read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _cached_bundled_presets() -> dict[str, BotPreset]:
    text = files("community_watcher").joinpath("presets.yaml").read_text(encoding="utf-8")
    return load_presets_from_text(text)


def load_presets() -> dict[str, BotPreset]:
    """Return a copy of the bundled bot presets keyed by preset key."""
    return dict(_cached_bundled_presets())


def get_preset(key: str) -> BotPreset | None:
    """Look up a bundled preset by its key."""
    return _cached_bundled_presets().get(key)


def preset_by_user_id(user_id: str) -> BotPreset | None:
    """Look up a bundled preset by its Discord bot user ID."""
    for preset in _cached_bundled_presets().values():
        if preset.user_id == user_id:
            return preset
    return None


def preset_by_application_id(application_id: str) -> BotPreset | None:
    """Look up a bundled preset by its Discord application ID."""
    for preset in _cached_bundled_presets().values():
        if preset.effective_application_id == application_id:
            return preset
    return None

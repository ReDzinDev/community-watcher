"""Tests for bundled bot presets."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

from community_watcher.presets import (
    SNOWFLAKE_RE,
    PresetError,
    get_preset,
    load_presets,
    load_presets_from_path,
    preset_by_application_id,
    preset_by_user_id,
)

BUNDLED_PRESETS = Path(__file__).resolve().parents[1] / "src" / "community_watcher" / "presets.yaml"


def _load_raw_presets() -> dict[str, Any]:
    raw: object = yaml.safe_load(BUNDLED_PRESETS.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    return cast(dict[str, Any], raw)


def test_bundled_presets_count_and_uniqueness() -> None:
    presets = load_presets()
    assert len(presets) == 18

    keys = [p.key for p in presets.values()]
    assert len(keys) == len(set(keys))

    user_ids = [p.user_id for p in presets.values()]
    assert len(user_ids) == len(set(user_ids))


def test_every_preset_has_valid_id_sources_and_check_date() -> None:
    presets = load_presets()
    for key, preset in presets.items():
        assert preset.key == key
        assert preset.name.strip()
        assert preset.category.strip()
        assert SNOWFLAKE_RE.fullmatch(preset.user_id), f"{key}: invalid user_id {preset.user_id!r}"
        if preset.application_id is not None:
            assert SNOWFLAKE_RE.fullmatch(preset.application_id), (
                f"{key}: invalid application_id {preset.application_id!r}"
            )
        assert len(preset.sources) >= 1, f"{key}: missing source URLs"
        for url in preset.sources:
            assert url.startswith("https://"), f"{key}: non-https source {url!r}"
        if preset.status_page is not None:
            assert preset.status_page.startswith("https://"), (
                f"{key}: non-https status_page {preset.status_page!r}"
            )
        parsed_date = dt.date.fromisoformat(preset.checked)
        assert parsed_date == dt.date(2026, 12, 7)


def test_dyno_and_dyno_premium_use_bot_user_ids_not_application_ids() -> None:
    dyno = get_preset("dyno")
    assert dyno is not None
    assert dyno.user_id == "155149108183695360"
    assert dyno.application_id == "161660517914509312"
    assert dyno.user_id != dyno.application_id
    assert dyno.effective_application_id == "161660517914509312"

    dyno_premium = get_preset("dyno-premium")
    assert dyno_premium is not None
    assert dyno_premium.user_id == "168274283414421504"
    assert dyno_premium.application_id == "168274214858653696"
    assert dyno_premium.user_id != dyno_premium.application_id
    assert dyno_premium.effective_application_id == "168274214858653696"


def test_lookup_by_user_id_and_application_id() -> None:
    wick = preset_by_user_id("536991182035746816")
    assert wick is not None
    assert wick.key == "wick"

    wick_prem = preset_by_user_id("548410451818708993")
    assert wick_prem is not None
    assert wick_prem.key == "wick-premium"

    dyno_by_app = preset_by_application_id("161660517914509312")
    assert dyno_by_app is not None
    assert dyno_by_app.key == "dyno"

    assert preset_by_user_id("161660517914509312") is None
    assert get_preset("does-not-exist") is None


def test_empty_source_urls_fails_loader(tmp_path: Path) -> None:
    raw = _load_raw_presets()
    raw["presets"][0]["sources"] = []
    bad_file = tmp_path / "presets.yaml"
    bad_file.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(PresetError, match="sources"):
        load_presets_from_path(bad_file)


def test_omitted_sources_key_fails_loader(tmp_path: Path) -> None:
    raw = _load_raw_presets()
    del raw["presets"][0]["sources"]
    bad_file = tmp_path / "presets.yaml"
    bad_file.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(PresetError, match="sources"):
        load_presets_from_path(bad_file)


def test_non_https_or_userinfo_source_url_fails_loader(tmp_path: Path) -> None:
    for bad_url in ["http://wickbot.com", "https://user:pass@wickbot.com", "https://:443"]:
        raw = _load_raw_presets()
        raw["presets"][0]["sources"] = [bad_url]
        bad_file = tmp_path / "presets.yaml"
        bad_file.write_text(json.dumps(raw), encoding="utf-8")

        with pytest.raises(PresetError, match="https://"):
            load_presets_from_path(bad_file)


def test_missing_or_compact_checked_date_fails_loader(tmp_path: Path) -> None:
    raw = _load_raw_presets()
    del raw["presets"][0]["checked"]
    bad_file = tmp_path / "presets.yaml"
    bad_file.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(PresetError, match="checked"):
        load_presets_from_path(bad_file)

    raw = _load_raw_presets()
    raw["presets"][0]["checked"] = "20261207"
    bad_file.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(PresetError, match="checked"):
        load_presets_from_path(bad_file)


def test_duplicate_key_fails_loader(tmp_path: Path) -> None:
    raw = _load_raw_presets()
    raw["presets"][1]["key"] = raw["presets"][0]["key"]
    bad_file = tmp_path / "presets.yaml"
    bad_file.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(PresetError, match="duplicate key"):
        load_presets_from_path(bad_file)


def test_duplicate_user_id_fails_loader(tmp_path: Path) -> None:
    raw = _load_raw_presets()
    raw["presets"][1]["user_id"] = raw["presets"][0]["user_id"]
    bad_file = tmp_path / "presets.yaml"
    bad_file.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(PresetError, match="duplicate user_id"):
        load_presets_from_path(bad_file)


@pytest.mark.parametrize(
    "bad_id",
    [
        "not-a-snowflake",
        "536991182035746816\n",
        "\u0665\u0663\u0666\u0669\u0669\u0661\u0661\u0668\u0662\u0660\u0663\u0665\u0667\u0664\u0666\u0668\u0661\u0666",
    ],
)
def test_invalid_user_id_fails_loader(tmp_path: Path, bad_id: str) -> None:
    raw = _load_raw_presets()
    raw["presets"][0]["user_id"] = bad_id
    bad_file = tmp_path / "presets.yaml"
    bad_file.write_text(json.dumps(raw), encoding="utf-8")

    with pytest.raises(PresetError, match="user_id"):
        load_presets_from_path(bad_file)


def test_trailing_newline_in_key_and_unexpected_keys_fail_loader(tmp_path: Path) -> None:
    raw = _load_raw_presets()
    raw["presets"][0]["key"] = "wick\n"
    bad_file = tmp_path / "presets.yaml"
    bad_file.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(PresetError, match="invalid key"):
        load_presets_from_path(bad_file)

    raw = _load_raw_presets()
    raw["presets"][0]["applicaton_id"] = "161660517914509312"
    bad_file.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(PresetError, match="unexpected keys"):
        load_presets_from_path(bad_file)

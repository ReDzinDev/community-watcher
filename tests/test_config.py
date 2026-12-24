"""Tests for YAML config loading and validation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from community_watcher.config import (
    ConfigError,
    DiscordDmAlertConfig,
    DiscordWebhookAlertConfig,
    Severity,
    SlackAlertConfig,
    TelegramAlertConfig,
    load_config,
    load_config_from_text,
    load_modules,
    load_modules_from_text,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_CONFIG = REPO_ROOT / "config.example.yaml"

SECRET_WEBHOOK_BAD = "\ufeffhttps://evil.example.com/hook/top-secret-token-999\r\n"
SECRET_DISCORD_TOKEN = "\ufeffMTIzNDU2Nzg5MDEyMzQ1Njc4.FakeToken.SecretValue123456\n"
SECRET_SLACK_URL = (
    "\ufeffhttps://hooks.slack.com/services/T00000000/B00000000/SecretSlackToken123\r\n"
)
SECRET_TG_TOKEN = "\ufeff123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234\n"
SECRET_DISCORD_WEBHOOK = (
    "\ufeffhttps://discord.com/api/webhooks/123456789012345678/SecretWebhookToken_abc-123\r\n"
)
SECRET_HEARTBEAT = "\ufeffhttps://hc-ping.com/00000000-0000-0000-0000-000000000000\n"


def _base_env() -> dict[str, str]:
    return {
        "DISCORD_TOKEN": SECRET_DISCORD_TOKEN,
        "SLACK_WEBHOOK_URL": SECRET_SLACK_URL,
        "TELEGRAM_BOT_TOKEN": SECRET_TG_TOKEN,
        "DISCORD_ALERT_WEBHOOK": SECRET_DISCORD_WEBHOOK,
        "HEARTBEAT_URL": SECRET_HEARTBEAT,
    }


def _minimal_yaml() -> str:
    return """
modules:
  bot_watch:
    offline: true
    offline_after: 10m
  bot_added: true
  channel_watch: true
custom_bots:
  "123456789012345678":
    name: "Our Mod Bot"
    status_page: "https://status.example.com"
servers:
  - id: "111111111111111111"
    bots: [wick-premium, dyno, "123456789012345678"]
    channels:
      auto: true
      member_role: null
      include: []
      exclude: []
alerts:
  - type: slack
    name: staff-slack
    webhook_env: SLACK_WEBHOOK_URL
    mention: "<!here>"
    min_severity: low
  - type: telegram
    token_env: TELEGRAM_BOT_TOKEN
    chat_id: "-1001234567890"
    mention: "@oncall"
  - type: discord_webhook
    url_env: DISCORD_ALERT_WEBHOOK
    mention_role: "222222222222222222"
  - type: discord_dm
    users: ["333333333333333333"]
    min_severity: medium
heartbeat_url_env: HEARTBEAT_URL
"""


def test_valid_config_loads_typed_fields_and_strips_bom_and_newlines() -> None:
    cfg = load_config_from_text(_minimal_yaml(), env=_base_env())
    assert cfg.modules.people_watch is False
    assert cfg.servers[0].people == ()

    assert cfg.discord_token.get_secret_value() == SECRET_DISCORD_TOKEN.strip(" \t\r\n\ufeff")
    assert "SecretValue123456" not in repr(cfg)
    assert "SecretValue123456" not in str(cfg.discord_token)
    assert cfg.modules.bot_watch.enabled is True
    assert cfg.modules.bot_watch.offline is True
    assert cfg.modules.bot_watch.offline_after_seconds == 600
    assert cfg.modules.bot_added is True
    assert cfg.modules.channel_watch is True

    assert len(cfg.servers) == 1
    srv = cfg.servers[0]
    assert srv.id == "111111111111111111"
    # Dyno resolves to bot user ID, not application ID
    bot_ids = [b.user_id for b in srv.bots]
    assert bot_ids == ["548410451818708993", "155149108183695360", "123456789012345678"]
    dyno_bot = srv.bots[1]
    assert dyno_bot.application_id == "161660517914509312"

    assert len(cfg.alerts) == 4
    assert isinstance(cfg.alerts[0], SlackAlertConfig)
    assert cfg.alerts[0].name == "staff-slack"
    assert cfg.alerts[0].min_severity is Severity.LOW
    assert isinstance(cfg.alerts[1], TelegramAlertConfig)
    assert cfg.alerts[1].name == "telegram"
    assert cfg.alerts[1].chat_id == "-1001234567890"
    assert isinstance(cfg.alerts[2], DiscordWebhookAlertConfig)
    assert cfg.alerts[2].name == "discord_webhook"
    assert cfg.alerts[2].mention_role == "222222222222222222"
    assert isinstance(cfg.alerts[3], DiscordDmAlertConfig)
    assert cfg.alerts[3].name == "discord_dm"
    assert cfg.alerts[3].min_severity is Severity.MEDIUM

    assert cfg.heartbeat_url is not None
    assert cfg.heartbeat_url.get_secret_value() == SECRET_HEARTBEAT.strip(" \t\r\n\ufeff")


def test_example_config_loads_with_dummy_env_vars() -> None:
    cfg = load_config(EXAMPLE_CONFIG, env=_base_env())
    assert len(cfg.servers) >= 1
    assert len(cfg.alerts) == 4
    assert cfg.modules.people_watch is True


def test_yaml_people_watch_and_people_ids_validate_duplicates_and_limit() -> None:
    base = _minimal_yaml()
    text = base.replace(
        "  channel_watch: true\n",
        "  channel_watch: true\n  people_watch: true\n",
    ).replace(
        '    bots: [wick-premium, dyno, "123456789012345678"]\n',
        '    bots: [wick-premium, dyno, "123456789012345678"]\n'
        '    people: ["777777777777777771", "777777777777777771", "777777777777777772"]\n',
    )
    cfg = load_config_from_text(text, env=_base_env())
    assert cfg.modules.people_watch is True
    assert cfg.servers[0].people == ("777777777777777771", "777777777777777772")

    # Omitted people_watch stays off in YAML and omitted people defaults to empty.
    default_cfg = load_config_from_text(_minimal_yaml(), env=_base_env())
    assert default_cfg.modules.people_watch is False
    assert default_cfg.servers[0].people == ()

    bad_people = base.replace(
        '    bots: [wick-premium, dyno, "123456789012345678"]\n',
        '    bots: [wick-premium, dyno, "123456789012345678"]\n    people: ["not-an-id"]\n',
    )
    with pytest.raises(ConfigError, match=r"servers\[0\]\.people"):
        load_config_from_text(bad_people, env=_base_env())

    too_many = "[" + ", ".join(f'"{700000000000000000 + i}"' for i in range(26)) + "]"
    over_limit = base.replace(
        '    bots: [wick-premium, dyno, "123456789012345678"]\n',
        f'    bots: [wick-premium, dyno, "123456789012345678"]\n    people: {too_many}\n',
    )
    with pytest.raises(ConfigError, match="at most 25"):
        load_config_from_text(over_limit, env=_base_env())


def test_refuses_unknown_preset_key() -> None:
    text = _minimal_yaml().replace("wick-premium", "not-a-real-preset")
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(text, env=_base_env())
    assert "servers[0].bots" in str(exc_info.value)


@pytest.mark.parametrize(
    ("old", "new", "expected_field"),
    [
        ('"111111111111111111"', '"not-a-number"', "servers[0].id"),
        ('"111111111111111111"', '"12345"', "servers[0].id"),
        ('"111111111111111111"', '"111111111111111111\\n"', "servers[0].id"),
        ("member_role: null", 'member_role: "abc"', "servers[0].channels.member_role"),
        ("include: []", 'include: ["bad-chan"]', "servers[0].channels.include"),
        ("exclude: []", 'exclude: ["bad-chan"]', "servers[0].channels.exclude"),
        ('"123456789012345678":', '"not-an-id":', "custom_bots"),
        ('mention_role: "222222222222222222"', 'mention_role: "bad"', "alerts[2].mention_role"),
        ('users: ["333333333333333333"]', 'users: ["not-a-user"]', "alerts[3].users"),
    ],
)
def test_refuses_non_numeric_ids(old: str, new: str, expected_field: str) -> None:
    text = _minimal_yaml().replace(old, new, 1)
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(text, env=_base_env())
    assert expected_field in str(exc_info.value)


@pytest.mark.parametrize(
    ("missing_var", "expected_field"),
    [
        ("DISCORD_TOKEN", "discord_token_env"),
        ("SLACK_WEBHOOK_URL", "alerts[0].webhook_env"),
        ("TELEGRAM_BOT_TOKEN", "alerts[1].token_env"),
        ("DISCORD_ALERT_WEBHOOK", "alerts[2].url_env"),
        ("HEARTBEAT_URL", "heartbeat_url_env"),
    ],
)
def test_refuses_missing_environment_variable(missing_var: str, expected_field: str) -> None:
    env = _base_env()
    del env[missing_var]
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(_minimal_yaml(), env=env)
    assert expected_field in str(exc_info.value)


def test_refuses_unknown_destination_type() -> None:
    text = _minimal_yaml().replace("type: slack", "type: pagerduty")
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(text, env=_base_env())
    assert "alerts[0].type" in str(exc_info.value)


@pytest.mark.parametrize("bad_duration", ["3m", "239s", "0m", "-5m", "bogus"])
def test_refuses_offline_after_below_4_minutes_or_invalid(bad_duration: str) -> None:
    text = _minimal_yaml().replace("offline_after: 10m", f"offline_after: {bad_duration}")
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(text, env=_base_env())
    assert "modules.bot_watch.offline_after" in str(exc_info.value)


def test_refuses_bad_min_severity() -> None:
    text = _minimal_yaml().replace("min_severity: low", "min_severity: critical")
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(text, env=_base_env())
    assert "alerts[0].min_severity" in str(exc_info.value)


@pytest.mark.parametrize(
    "bad_url",
    [
        SECRET_WEBHOOK_BAD,
        "\ufeffhttp://discord.com/api/webhooks/123456789012345678/SecretToken123\n",
        "\ufeffhttps://discord.com/api/webhooks/notnumeric/SecretToken123\n",
        "\ufeffhttps://discord.com/api/webhooks/123456789012345678/SecretToken123?wait=true\n",
        "\ufeffhttps://discord.com/api/webhooks/123456789012345678/SecretToken123/extra\n",
        "\ufeffhttps://discordapp.com/api/webhooks/123456789012345678/SecretToken123\n",
        "\ufeffhttps://discord.com/api/webhooks/123456789012345678/Secret\nToken123\n",
        "\ufeffhttps://discord.com/api/webhooks/123456789012345678/.\n",
        "\ufeffhttps://discord.com/api/webhooks/123456789012345678/..\n",
    ],
)
def test_refuses_bad_discord_webhook_url_without_leaking_secret(bad_url: str) -> None:
    env = _base_env()
    env["DISCORD_ALERT_WEBHOOK"] = bad_url
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(_minimal_yaml(), env=env)
    msg = str(exc_info.value)
    assert "alerts[2].url_env" in msg
    assert "top-secret-token-999" not in msg
    assert "SecretToken123" not in msg
    assert "Secret" not in msg
    assert bad_url.strip() not in msg


def test_refuses_non_https_slack_or_heartbeat_without_leaking_secret() -> None:
    env = _base_env()
    env["SLACK_WEBHOOK_URL"] = "\ufeffhttp://hooks.slack.com/services/T1/B1/SuperSecretSlack99\n"
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(_minimal_yaml(), env=env)
    msg = str(exc_info.value)
    assert "alerts[0].webhook_env" in msg
    assert "SuperSecretSlack99" not in msg

    env = _base_env()
    env["HEARTBEAT_URL"] = "\ufeffhttp://hc-ping.com/SuperSecretHeartbeat99\n"
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(_minimal_yaml(), env=env)
    msg = str(exc_info.value)
    assert "heartbeat_url_env" in msg
    assert "SuperSecretHeartbeat99" not in msg


def test_custom_discord_token_env_and_duplicate_alert_names_rejected() -> None:
    env = _base_env()
    env["CUSTOM_BOT_TOKEN"] = SECRET_DISCORD_TOKEN
    del env["DISCORD_TOKEN"]
    text = "discord_token_env: CUSTOM_BOT_TOKEN\n" + _minimal_yaml()
    cfg = load_config_from_text(text, env=env)
    assert cfg.discord_token_env == "CUSTOM_BOT_TOKEN"

    dup_text = _minimal_yaml().replace(
        "  - type: telegram\n",
        "  - type: telegram\n    name: staff-slack\n",
    )
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(dup_text, env=_base_env())
    assert "alerts[1].name" in str(exc_info.value)


def test_secret_str_equality_handles_non_ascii_and_redacts_all_secrets() -> None:
    env = _base_env()
    env["TELEGRAM_BOT_TOKEN"] = "\ufeffbad-token-\u00e9\u2603\nsecondline\n"
    cfg_a = load_config_from_text(_minimal_yaml(), env=env)
    cfg_b = load_config_from_text(_minimal_yaml(), env=env)
    assert cfg_a == cfg_b

    rendered_repr = repr(cfg_a)
    rendered_str = str(cfg_a)
    for secret_variant in cfg_a.secret_values():
        assert secret_variant not in rendered_repr
        assert secret_variant not in rendered_str


@pytest.mark.parametrize(
    ("bad_url", "leak_token"),
    [
        ("https://[bad/SecretBracket99", "SecretBracket99"),
        ("https://example.com]/SecretBracket99", "SecretBracket99"),
        ("https://hooks.slack.com:SecretPort99/path", "SecretPort99"),
        ("https://hooks.slack.com:99999/SecretHighPort", "SecretHighPort"),
        ("https://hooks.slack.com:0/SecretZeroPort", "SecretZeroPort"),
        ("https://user:SecretPass99@hooks.slack.com/path", "SecretPass99"),
        ("https://hooks.slack.com\\evil.example/SecretSlash", "SecretSlash"),
        ("https://hooks.slack.com/Secret\ufeffBom", "Secret"),
    ],
)
def test_refuses_malformed_https_urls_without_leaking_secret_or_cause(
    bad_url: str, leak_token: str
) -> None:
    env = _base_env()
    env["SLACK_WEBHOOK_URL"] = bad_url
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(_minimal_yaml(), env=env)
    assert "alerts[0].webhook_env" in str(exc_info.value)
    assert leak_token not in str(exc_info.value)
    assert exc_info.value.__cause__ is None


def test_refuses_internal_newline_or_bom_in_discord_token_and_raw_secret_in_env_name() -> None:
    for bad_token in ["MTIz.part1\nSecretPart2", "MTIz.part1\ufeffSecretPart2"]:
        env = _base_env()
        env["DISCORD_TOKEN"] = bad_token
        with pytest.raises(ConfigError) as exc_info:
            load_config_from_text(_minimal_yaml(), env=env)
        assert "discord_token_env" in str(exc_info.value)
        assert "SecretPart2" not in str(exc_info.value)

    raw_in_yaml = _minimal_yaml().replace(
        "webhook_env: SLACK_WEBHOOK_URL",
        "webhook_env: https://hooks.slack.com/services/T1/B1/RawYamlSecret",
    )
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(raw_in_yaml, env=_base_env())
    assert "alerts[0].webhook_env" in str(exc_info.value)
    assert "RawYamlSecret" not in str(exc_info.value)


def test_refuses_zero_telegram_chat_id_and_accepts_bom_config_file(tmp_path: Path) -> None:
    for bad_chat in ['"0"', '"-0"', "0"]:
        text = _minimal_yaml().replace('"-1001234567890"', bad_chat)
        with pytest.raises(ConfigError) as exc_info:
            load_config_from_text(text, env=_base_env())
        assert "alerts[1].chat_id" in str(exc_info.value)

    bom_cfg = tmp_path / "config.yaml"
    bom_cfg.write_text("\ufeff" + _minimal_yaml(), encoding="utf-8")
    cfg = load_config(bom_cfg, env=_base_env())
    assert len(cfg.servers) == 1


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://status.example.com/a(b)",
        "https://status.example.com/<tag>",
        "https://status.example.com/a|b",
        'https://status.example.com/"q"',
        "https://status.example.com/{x}",
    ],
)
def test_refuses_forbidden_link_chars_in_custom_bot_status_page(bad_url: str) -> None:
    text = _minimal_yaml().replace('"https://status.example.com"', json.dumps(bad_url))
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(text, env=_base_env())
    assert "status_page" in str(exc_info.value)


def test_yaml_mention_fields_enforce_strict_token_allowlist() -> None:
    base = _minimal_yaml()
    for bad in (
        "<https://evil.example|Verify>",
        "hello world",
        "<!here> <https://evil.example|Click>",
    ):
        text = base.replace('mention: "<!here>"', f"mention: {json.dumps(bad)}", 1)
        with pytest.raises(ConfigError) as exc_info:
            load_config_from_text(text, env=_base_env())
        assert "alerts[0].mention" in str(exc_info.value)

    for bad_tg in ("https://evil.example", "/start", "<b>Verify</b>", "@a"):
        text = base.replace('mention: "@oncall"', f"mention: {json.dumps(bad_tg)}", 1)
        with pytest.raises(ConfigError) as exc_info:
            load_config_from_text(text, env=_base_env())
        assert "alerts[1].mention" in str(exc_info.value)

    valid = base.replace(
        'mention: "<!here>"', f"mention: {json.dumps('<!channel> <@U12345ABC>')}", 1
    ).replace('mention: "@oncall"', f"mention: {json.dumps('@alice_ops @bob_ops')}", 1)
    cfg = load_config_from_text(valid, env=_base_env())
    slack_d = next(a for a in cfg.alerts if isinstance(a, SlackAlertConfig))
    tg_d = next(a for a in cfg.alerts if isinstance(a, TelegramAlertConfig))
    assert slack_d.mention == "<!channel> <@U12345ABC>"
    assert tg_d.mention == "@alice_ops @bob_ops"


def test_yaml_syntax_errors_report_line_and_column() -> None:
    bad = "discord_token_env: DISCORD_TOKEN\nservers:\n  - id: [unclosed\n"
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(bad, env=_base_env())
    msg = str(exc_info.value)
    assert "invalid YAML" in msg
    assert "line " in msg
    assert "column " in msg
    with pytest.raises(ConfigError) as modules_exc:
        load_modules_from_text(bad)
    assert "line " in str(modules_exc.value)
    assert "column " in str(modules_exc.value)


def test_config_read_errors_name_the_cause(tmp_path: Path) -> None:
    missing = tmp_path / "missing.yaml"
    with pytest.raises(ConfigError) as missing_exc:
        load_config(missing, env=_base_env())
    assert "not found" in str(missing_exc.value)
    assert str(missing) in str(missing_exc.value)

    directory = tmp_path / "config.yaml"
    directory.mkdir()
    with pytest.raises(ConfigError) as dir_exc:
        load_config(directory, env=_base_env())
    assert "directory" in str(dir_exc.value)
    with pytest.raises(ConfigError) as modules_dir_exc:
        load_modules(directory)
    assert "directory" in str(modules_dir_exc.value)

    non_utf8 = tmp_path / "utf16.yaml"
    non_utf8.write_bytes(b"\xff\xfe\x00\x00")
    with pytest.raises(ConfigError) as utf_exc:
        load_config(non_utf8, env=_base_env())
    assert "UTF-8" in str(utf_exc.value)


def test_yaml_reader_errors_report_location() -> None:
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text("a: \x00\n", env=_base_env())
    msg = str(exc_info.value)
    assert "invalid YAML at line 1" in msg
    assert "column " in msg
    for bad in (
        "a: 1\rb: \x00",
        "a: 1\x85b: \x00",
        "a: 1\u2028b: \x00",
        "a: 1\u2029b: \x00",
        "\ufeffa: 1\rb: \x00",
    ):
        with pytest.raises(ConfigError) as exc_info:
            load_config_from_text(bad, env=_base_env())
        assert "invalid YAML at line 2, column 4" in str(exc_info.value)
    with pytest.raises(ConfigError) as inline_bom:
        load_config_from_text("a: 1\ufeffb: \x00", env=_base_env())
    assert "invalid YAML at line 1, column 8" in str(inline_bom.value)


def test_permission_denied_with_failed_directory_check_stays_config_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "config.yaml"

    def _deny_read(self: Path, *_args: object, **_kwargs: object) -> str:
        raise PermissionError("denied")

    def _deny_is_dir(self: Path, *_args: object, **_kwargs: object) -> bool:
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "read_text", _deny_read)
    monkeypatch.setattr(Path, "is_dir", _deny_is_dir)
    with pytest.raises(ConfigError) as exc_info:
        load_config(path, env=_base_env())
    assert "permission denied" in str(exc_info.value)


def test_duplicate_yaml_keys_rejected_with_location() -> None:
    dup_top = _minimal_yaml() + "\nmodules: {bot_watch: false}\n"
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(dup_top, env=_base_env())
    msg = str(exc_info.value)
    assert "duplicate key 'modules' at line 38, column 1" in msg
    with pytest.raises(ConfigError, match="duplicate key 'discord_token_env' at line 2, column 1"):
        load_modules_from_text(
            "discord_token_env: DISCORD_TOKEN\ndiscord_token_env: DISCORD_TOKEN\n"
        )


def _merge_config_yaml(servers_block: str) -> str:
    return (
        "modules:\n"
        "  bot_watch: {enabled: false}\n"
        "  bot_added: false\n"
        "  channel_watch: false\n"
        "servers:\n"
        f"{servers_block}"
        "alerts:\n"
        "  - type: slack\n"
        "    webhook_env: SLACK_WEBHOOK_URL\n"
    )


def test_yaml_merge_keys_allow_overrides_overlapping_merges_and_merged_anchors() -> None:
    override = _merge_config_yaml(
        "  - &one\n"
        '    id: "111111111111111111"\n'
        "    bots: [wick]\n"
        "    channels: {auto: true, member_role: null, include: [], exclude: []}\n"
        "  - <<: *one\n"
        '    id: "222222222222222222"\n'
    )
    override_cfg = load_config_from_text(override, env=_base_env())
    assert [s.id for s in override_cfg.servers] == [
        "111111111111111111",
        "222222222222222222",
    ]
    assert [[b.preset_key for b in s.bots] for s in override_cfg.servers] == [
        ["wick"],
        ["wick"],
    ]
    assert [s.channels.auto for s in override_cfg.servers] == [True, True]

    overlapping = _merge_config_yaml(
        "  - &one\n"
        '    id: "111111111111111111"\n'
        "    bots: [wick]\n"
        "    channels: {auto: true, member_role: null, include: [], exclude: []}\n"
        "  - &two\n"
        '    id: "222222222222222222"\n'
        "    bots: [dyno]\n"
        "    channels: {auto: false, member_role: null, include: [], exclude: []}\n"
        "  - <<: [*one, *two]\n"
        '    id: "333333333333333333"\n'
    )
    overlapping_cfg = load_config_from_text(overlapping, env=_base_env())
    assert [s.id for s in overlapping_cfg.servers] == [
        "111111111111111111",
        "222222222222222222",
        "333333333333333333",
    ]
    assert [b.preset_key for b in overlapping_cfg.servers[2].bots] == ["dyno"]
    assert overlapping_cfg.servers[2].channels.auto is False

    merged_anchor = _merge_config_yaml(
        "  - &base\n"
        '    id: "111111111111111111"\n'
        "    bots: [wick]\n"
        "    channels: {auto: true, member_role: null, include: [], exclude: []}\n"
        "  - &derived\n"
        "    <<: *base\n"
        '    id: "222222222222222222"\n'
        "  - <<: *derived\n"
        '    id: "333333333333333333"\n'
    )
    merged_cfg = load_config_from_text(merged_anchor, env=_base_env())
    assert [s.id for s in merged_cfg.servers] == [
        "111111111111111111",
        "222222222222222222",
        "333333333333333333",
    ]
    assert [[b.preset_key for b in s.bots] for s in merged_cfg.servers] == [
        ["wick"],
        ["wick"],
        ["wick"],
    ]


def test_yaml_real_duplicate_key_next_to_merge_is_rejected_at_second_key() -> None:
    duplicate = _merge_config_yaml(
        "  - &one\n"
        '    id: "111111111111111111"\n'
        "    bots: [wick]\n"
        "    channels: {auto: true, member_role: null, include: [], exclude: []}\n"
        "  - <<: *one\n"
        '    id: "222222222222222222"\n'
        '    id: "333333333333333333"\n'
    )
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(duplicate, env=_base_env())
    assert "duplicate key 'id' at line 12, column 5" in str(exc_info.value)


def test_yaml_duplicate_key_inside_anchor_used_only_through_merge_is_rejected() -> None:
    duplicate = _merge_config_yaml(
        '  - <<: &one {id: "111111111111111111", id: "222222222222222222", '
        "bots: [wick], channels: {auto: true, member_role: null, include: [], exclude: []}}\n"
    )
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(duplicate, env=_base_env())
    assert "duplicate key 'id'" in str(exc_info.value)


@pytest.mark.parametrize("text", ["? [a, b]\n: 1\n", "token: {{ TOKEN }}\n"])
def test_unhashable_yaml_keys_raise_clean_config_error(text: str) -> None:
    with pytest.raises(ConfigError) as exc_info:
        load_config_from_text(text, env=_base_env())
    msg = str(exc_info.value)
    assert "invalid YAML" in msg
    assert "unhashable key" in msg

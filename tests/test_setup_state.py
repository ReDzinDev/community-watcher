"""Tests for Zero-YAML environment config and SQLite-backed /setup state."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest

from community_watcher.config import (
    ConfigError,
    DiscordDmAlertConfig,
    DiscordWebhookAlertConfig,
    Severity,
    SlackAlertConfig,
    TelegramAlertConfig,
)
from community_watcher.setup_state import (
    SetupController,
    format_config_status_summary,
    is_server_owner,
    load_zero_yaml_config,
)
from community_watcher.store import Store

SERVER_1 = "111111111111111111"
OWNER_1 = "222222222222222222"
OTHER_USER = "333333333333333333"
CUSTOM_BOT_ID = "444444444444444444"
MEMBER_ROLE_ID = "555555555555555555"
CH_1 = "666666666666666661"
CH_2 = "666666666666666662"
VALID_TG_TOKEN = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"


def test_is_server_owner_strictly_requires_matching_guild_owner_id() -> None:
    assert is_server_owner(OWNER_1, OWNER_1) is True
    assert is_server_owner(OTHER_USER, OWNER_1) is False
    assert is_server_owner(OWNER_1, None) is False
    assert is_server_owner("", "") is False


def test_zero_yaml_boots_with_only_discord_token_and_detects_env_destinations(
    tmp_path: Path,
) -> None:
    with Store(tmp_path / "watcher.db") as store:
        # 1. Missing DISCORD_TOKEN fails with ConfigError.
        with pytest.raises(ConfigError, match="DISCORD_TOKEN"):
            load_zero_yaml_config(env={}, store=store)

        # 2. Only DISCORD_TOKEN succeeds with all modules enabled and empty initial servers/alerts.
        cfg = load_zero_yaml_config(
            env={"DISCORD_TOKEN": "\ufeffFAKE_DISCORD_TOKEN_ONLY\r\n"},
            store=store,
        )
        assert cfg.discord_token.get_secret_value() == "FAKE_DISCORD_TOKEN_ONLY"
        assert cfg.modules.bot_watch.enabled is True
        assert cfg.modules.bot_watch.offline_enabled is True
        assert cfg.modules.bot_added is True
        assert cfg.modules.channel_watch is True
        assert cfg.modules.people_watch is True
        assert cfg.modules.access_watch is True
        assert cfg.servers == ()
        assert cfg.alerts == ()

        # 3. Detects all configured env destinations + flat module overrides without YAML.
        env_full = {
            "DISCORD_TOKEN": "FAKE_DISCORD_TOKEN_FULL",
            "WATCH_OFFLINE": "false",
            "WATCH_OFFLINE_AFTER": "15m",
            "WATCH_PEOPLE_WATCH": "false",
            "WATCH_ACCESS_WATCH": "false",
            "WATCH_SERVERS": SERVER_1,
            "WATCH_BOTS": "wick,beemo",
            "SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/T1/B1/SecretSlackEnv",
            "SLACK_MENTION": "<!here>",
            "SLACK_MIN_SEVERITY": "medium",
            "TELEGRAM_BOT_TOKEN": VALID_TG_TOKEN,
            "TELEGRAM_CHAT_ID": "-1001234567890",
            "DISCORD_ALERT_WEBHOOK": "https://discord.com/api/webhooks/111111111111111111/SecretWh",
            "DISCORD_WEBHOOK_MENTION_ROLE": MEMBER_ROLE_ID,
            "DISCORD_DM_USERS": f"{OWNER_1},{OTHER_USER}",
            "HEARTBEAT_URL": "https://hc-ping.com/SecretHeartbeatEnv",
        }
        cfg_full = load_zero_yaml_config(env=env_full, store=store)
        assert cfg_full.modules.bot_watch.offline is False
        assert cfg_full.modules.bot_watch.offline_after_seconds == 900
        assert cfg_full.modules.people_watch is False
        assert cfg_full.modules.access_watch is False
        assert len(cfg_full.servers) == 1
        assert cfg_full.servers[0].id == SERVER_1
        assert [b.preset_key for b in cfg_full.servers[0].bots] == ["wick", "beemo"]
        assert len(cfg_full.alerts) == 4
        assert isinstance(cfg_full.alerts[0], SlackAlertConfig)
        assert cfg_full.alerts[0].min_severity is Severity.MEDIUM
        assert isinstance(cfg_full.alerts[1], TelegramAlertConfig)
        assert isinstance(cfg_full.alerts[2], DiscordWebhookAlertConfig)
        assert cfg_full.alerts[2].mention_role == MEMBER_ROLE_ID
        assert isinstance(cfg_full.alerts[3], DiscordDmAlertConfig)
        assert cfg_full.alerts[3].users == (OWNER_1, OTHER_USER)
        assert cfg_full.heartbeat_url is not None


def test_setup_controller_persists_mutations_across_reopen_and_never_stores_secrets(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "setup.db"
    env = {
        "DISCORD_TOKEN": "SUPER_SECRET_DISCORD_TOK",
        "SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/T1/B1/SUPER_SECRET_SLACK",
        "TELEGRAM_BOT_TOKEN": VALID_TG_TOKEN,
        "DISCORD_ALERT_WEBHOOK": "https://discord.com/api/webhooks/111111111111111111/SUPER_SECRET_WH",
        "HEARTBEAT_URL": "https://hc-ping.com/SUPER_SECRET_HB",
    }

    with Store(db_path) as store:
        ctrl = SetupController(store=store, env=env)

        # Auto-enroll seeds preset bots; since Slack/Webhook env vars exist, does not force DM.
        cfg, enrolled = ctrl.auto_enroll_guild(
            SERVER_1,
            owner_id=OWNER_1,
            operator_ids={OWNER_1},
            detected_presets=("wick", "beemo"),
        )
        assert enrolled is True
        assert [b.preset_key for b in cfg.servers[0].bots] == ["wick", "beemo"]

        # Second auto_enroll_guild is a no-op (never overwrites user config on restart).
        cfg_again, enrolled_again = ctrl.auto_enroll_guild(
            SERVER_1,
            owner_id=OWNER_1,
            operator_ids={OWNER_1},
            detected_presets=("carl-bot",),
        )
        assert enrolled_again is False
        assert [b.preset_key for b in cfg_again.servers[0].bots] == ["wick", "beemo"]

        # Mutate modules, bots, channels, and alerts via /setup operations.
        cfg, _ = ctrl.update_modules(
            offline=False,
            offline_after_minutes=15,
            bot_added=True,
            channel_watch=True,
        )
        assert cfg.modules.bot_watch.offline is False
        assert cfg.modules.bot_watch.offline_after_seconds == 900

        cfg, _ = ctrl.add_bot(SERVER_1, ref="carl-bot")
        cfg, _ = ctrl.add_bot(SERVER_1, ref=CUSTOM_BOT_ID, custom_name="HouseMod")
        cfg, _ = ctrl.remove_bot(SERVER_1, ref="beemo")
        assert [b.preset_key or b.user_id for b in cfg.servers[0].bots] == [
            "wick",
            "carl-bot",
            CUSTOM_BOT_ID,
        ]
        assert next(b.name for b in cfg.servers[0].bots if b.user_id == CUSTOM_BOT_ID) == "HouseMod"

        cfg, _ = ctrl.update_channels(
            SERVER_1,
            auto=True,
            member_role=MEMBER_ROLE_ID,
            include_add=CH_1,
            exclude_add=CH_2,
        )
        assert cfg.servers[0].channels.member_role == MEMBER_ROLE_ID
        assert cfg.servers[0].channels.include == (CH_1,)
        assert cfg.servers[0].channels.exclude == (CH_2,)

        cfg, _ = ctrl.add_dm_user(OWNER_1)
        cfg, _ = ctrl.update_alert_options(
            telegram_chat_id="-100999888777",
            discord_mention_role=MEMBER_ROLE_ID,
            slack_mention="<!channel>",
            dest_type="slack",
            min_severity="high",
        )
        assert any(
            isinstance(d, TelegramAlertConfig) and d.chat_id == "-100999888777" for d in cfg.alerts
        )
        assert any(isinstance(d, DiscordDmAlertConfig) and OWNER_1 in d.users for d in cfg.alerts)
        slack_d = next(d for d in cfg.alerts if isinstance(d, SlackAlertConfig))
        assert slack_d.mention == "<!channel>"
        assert slack_d.min_severity is Severity.HIGH

        summary = ctrl.format_status_summary(
            SERVER_1,
            guild_name="Test Guild",
            watched_channel_count=3,
        )
        assert "Test Guild" in summary
        assert "HouseMod" in summary
        # Secrets MUST NEVER appear in status summary or raw SQLite meta values!
        raw_meta_dump = (store.get_setup_global() or "") + "".join(
            store.list_guild_setups().values()
        )
        for secret in (
            "SUPER_SECRET_DISCORD_TOK",
            "SUPER_SECRET_SLACK",
            VALID_TG_TOKEN,
            "SUPER_SECRET_WH",
            "SUPER_SECRET_HB",
        ):
            assert secret not in summary
            assert secret not in raw_meta_dump

    # Reopen SQLite Store (simulates container restart) -> all /setup changes persist!
    with Store(db_path) as reopened:
        cfg_reloaded = load_zero_yaml_config(env=env, store=reopened)
        assert cfg_reloaded.modules.bot_watch.offline is False
        assert cfg_reloaded.modules.bot_watch.offline_after_seconds == 900
        assert [b.preset_key or b.user_id for b in cfg_reloaded.servers[0].bots] == [
            "wick",
            "carl-bot",
            CUSTOM_BOT_ID,
        ]
        assert cfg_reloaded.servers[0].channels.member_role == MEMBER_ROLE_ID
        assert any(
            isinstance(d, TelegramAlertConfig) and d.chat_id == "-100999888777"
            for d in cfg_reloaded.alerts
        )


def test_auto_enroll_seeds_owner_dm_when_no_env_alert_destinations_exist(tmp_path: Path) -> None:
    env = {"DISCORD_TOKEN": "FAKE_DISCORD_ONLY_TOKEN"}
    with Store(tmp_path / "dm_seed.db") as store:
        ctrl = SetupController(store=store, env=env)
        cfg, enrolled = ctrl.auto_enroll_guild(
            SERVER_1,
            owner_id=OWNER_1,
            operator_ids={OWNER_1},
            detected_presets=("wick",),
        )
        assert enrolled is True
        assert len(cfg.alerts) == 1
        assert isinstance(cfg.alerts[0], DiscordDmAlertConfig)
        assert cfg.alerts[0].users == (OWNER_1,)

        # Owner can later remove themselves or add another user cleanly.
        cfg, _ = ctrl.add_dm_user(OTHER_USER)
        cfg, _ = ctrl.remove_dm_user(OWNER_1)
        assert isinstance(cfg.alerts[0], DiscordDmAlertConfig)
        assert cfg.alerts[0].users == (OTHER_USER,)

        # Disabling a server keeps it unwatched even across future auto_enroll_guild calls.
        cfg, msg = ctrl.set_server_enabled(SERVER_1, enabled=False)
        assert "disabled" in msg
        assert cfg.servers == ()
        cfg_re, enrolled_re = ctrl.auto_enroll_guild(
            SERVER_1, owner_id=OWNER_1, operator_ids={OWNER_1}, detected_presets=("wick",)
        )
        assert enrolled_re is False
        assert cfg_re.servers == ()


def test_untrusted_server_is_never_auto_enrolled(tmp_path: Path) -> None:
    server_2 = "111111111111111112"
    with Store(tmp_path / "trust.db") as store:
        # No WATCH_SERVERS: only servers owned by the application's owner or team count.
        ctrl = SetupController(store=store, env={"DISCORD_TOKEN": "tok"})
        cfg, enrolled = ctrl.auto_enroll_guild(
            SERVER_1, owner_id=OTHER_USER, operator_ids={OWNER_1}, detected_presets=("wick",)
        )
        assert enrolled is False
        assert cfg.servers == ()
        assert cfg.alerts == ()
        _, enrolled = ctrl.auto_enroll_guild(
            SERVER_1, owner_id=OTHER_USER, operator_ids=(), detected_presets=()
        )
        assert enrolled is False
        _, enrolled = ctrl.auto_enroll_guild(
            SERVER_1, owner_id=None, operator_ids={OWNER_1}, detected_presets=()
        )
        assert enrolled is False

        # WATCH_SERVERS set: the list decides, whoever owns the server.
        listed = SetupController(
            store=store, env={"DISCORD_TOKEN": "tok", "WATCH_SERVERS": SERVER_1}
        )
        _, enrolled = listed.auto_enroll_guild(
            server_2, owner_id=OWNER_1, operator_ids={OWNER_1}, detected_presets=()
        )
        assert enrolled is False
        cfg, enrolled = listed.auto_enroll_guild(
            SERVER_1, owner_id=OTHER_USER, operator_ids=(), detected_presets=()
        )
        assert enrolled is True
        assert [s.id for s in cfg.servers] == [SERVER_1]


def test_saved_setup_rows_never_widen_watch_servers(tmp_path: Path) -> None:
    server_2 = "111111111111111112"
    env = {"DISCORD_TOKEN": "tok", "WATCH_SERVERS": SERVER_1}
    with Store(tmp_path / "allowlist.db") as store:
        ctrl = SetupController(store=store, env=env)
        cfg, _ = ctrl.set_server_enabled(server_2, enabled=True)
        assert [s.id for s in cfg.servers] == [SERVER_1]
        cfg, _ = ctrl.update_channels(server_2, auto=True)
        assert [s.id for s in cfg.servers] == [SERVER_1]


def test_zero_yaml_non_ascii_digit_duration_is_a_config_error() -> None:
    """A value like '²²²' passes str.isdigit() but isn't a number; it must not crash startup."""
    with pytest.raises(ConfigError, match="WATCH_OFFLINE_AFTER"):
        load_zero_yaml_config(
            env={"DISCORD_TOKEN": "fake-token", "WATCH_OFFLINE_AFTER": "²²²"},
            store=None,
        )


def test_people_watch_add_remove_limit_ids_only_status_and_old_state_loads(
    tmp_path: Path,
) -> None:
    import json

    db_path = tmp_path / "people.db"
    env = {"DISCORD_TOKEN": "FAKE_PEOPLE_TOKEN", "WATCH_SERVERS": SERVER_1}
    people = [str(700000000000000000 + i) for i in range(26)]
    with Store(db_path) as store:
        # State saved before people_watch existed (no people or people_watch keys) still loads.
        old_meta: dict[str, object] = {
            "server_id": SERVER_1,
            "enabled": True,
            "bot_refs": [],
            "channels": {"auto": True},
        }
        store.set_guild_setup(SERVER_1, json.dumps(old_meta))
        store.set_setup_global(json.dumps({"bot_added": False}))
        old_cfg = load_zero_yaml_config(env=env, store=store)
        assert old_cfg.modules.people_watch is True
        assert old_cfg.modules.access_watch is True
        assert old_cfg.servers[0].people == ()

        ctrl = SetupController(store=store, env=env)
        cfg, msg = ctrl.update_modules(people_watch=True)
        assert cfg.modules.people_watch is True
        assert "people_watch=on" in msg

        cfg, added_msg = ctrl.add_person(
            SERVER_1, user_id=f"\ufeff{people[0]} ", display_name="Alice\n<script>"
        )
        assert cfg.servers[0].people == (people[0],)
        assert people[0] in added_msg
        assert "Alice" in added_msg
        assert "\n" not in added_msg
        raw_saved = store.get_guild_setup(SERVER_1) or ""
        assert people[0] in raw_saved
        assert "Alice" not in raw_saved and "script" not in raw_saved
        assert set(json.loads(raw_saved)) == {
            "server_id",
            "enabled",
            "bot_refs",
            "custom_bot_names",
            "channels",
            "people",
        }

        _, duplicate_msg = ctrl.add_person(SERVER_1, user_id=people[0])
        assert "already watched" in duplicate_msg
        for person_id in people[1:25]:
            ctrl.add_person(SERVER_1, user_id=person_id)
        with pytest.raises(ValueError, match="at most 25"):
            ctrl.add_person(SERVER_1, user_id=people[25])

        with pytest.raises(ValueError, match="valid Discord user ID"):
            ctrl.remove_person(SERVER_1, user_id="not-an-id")
        with pytest.raises(ValueError, match="not watched"):
            ctrl.remove_person(SERVER_1, user_id=people[25])

        cfg, removed_msg = ctrl.remove_person(
            SERVER_1, user_id=f" {people[0]}\r\n", display_name="Alice"
        )
        assert people[0] not in cfg.servers[0].people
        assert len(cfg.servers[0].people) == 24
        assert people[0] in removed_msg
        assert "Alice" in removed_msg

        summary = ctrl.format_status_summary(
            SERVER_1, guild_name="Test Guild", watched_channel_count=0
        )
        assert "- `people_watch`: on" in summary
        assert "**Watched people in this server** *(user IDs only)*" in summary
        assert f"- `{people[1]}`" in summary
        assert "Alice" not in summary

    with Store(db_path) as reopened:
        cfg = load_zero_yaml_config(env=env, store=reopened)
        assert cfg.modules.people_watch is True
        assert people[0] not in cfg.servers[0].people
        assert people[1] in cfg.servers[0].people


def test_status_summary_shows_servers_with_failing_catchup() -> None:
    cfg = load_zero_yaml_config(env={"DISCORD_TOKEN": "SUPER_SECRET_DISCORD_TOK"}, store=None)
    healthy = format_config_status_summary(
        cfg, server_id=SERVER_1, guild_name="Test Guild", watched_channel_count=0
    )
    assert "Audit-log catch-up: ok" in healthy

    since = dt.datetime(2026, 12, 13, 9, 30, tzinfo=dt.UTC)
    failing = format_config_status_summary(
        cfg,
        server_id=SERVER_1,
        guild_name="Test Guild",
        watched_channel_count=0,
        catchup_failing=((SERVER_1, since),),
    )
    assert (
        f"Audit-log catch-up: **failing in 1 server(s)**: `{SERVER_1}` since 2026-12-13 09:30 UTC"
        in failing
    )


def test_setup_rejects_mention_injection_and_persists_explicit_clear_overrides(
    tmp_path: Path,
) -> None:
    env = {
        "DISCORD_TOKEN": "FAKE_MENTION_TEST_TOKEN",
        "SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/T1/B1/SecretSlackMention",
        "SLACK_MENTION": "<!here>",
        "TELEGRAM_BOT_TOKEN": VALID_TG_TOKEN,
        "TELEGRAM_CHAT_ID": "-1001234567890",
        "TELEGRAM_MENTION": "@oncall_ops",
        "DISCORD_ALERT_WEBHOOK": "https://discord.com/api/webhooks/111111111111111111/SecretWh",
        "DISCORD_WEBHOOK_MENTION_ROLE": MEMBER_ROLE_ID,
    }
    with Store(tmp_path / "mentions.db") as store:
        ctrl = SetupController(store=store, env=env)

        # Rejects phishing links, arbitrary mrkdwn, URLs, and slash commands in mentions.
        for bad_slack in (
            "<https://evil.example|Verify>",
            "hello world",
            "<!here>\n<https://evil.example|Click>",
        ):
            with pytest.raises(ValueError, match="slack_mention"):
                ctrl.update_alert_options(slack_mention=bad_slack)

        for bad_tg in (
            "https://evil.example",
            "/start",
            "<b>Verify</b>",
            "@a",
        ):
            with pytest.raises(ValueError, match="telegram_mention"):
                ctrl.update_alert_options(telegram_mention=bad_tg)

        # Rejects invalid mentions in Zero-YAML env vars too.
        with pytest.raises(ConfigError, match="SLACK_MENTION"):
            load_zero_yaml_config(
                env={**env, "SLACK_MENTION": "<https://evil.example|Verify>"},
                store=store,
            )
        with pytest.raises(ConfigError, match="TELEGRAM_MENTION"):
            load_zero_yaml_config(
                env={**env, "TELEGRAM_MENTION": "https://evil.example"},
                store=store,
            )

        # Valid tokens succeed and produce an itemized non-secret summary.
        cfg, summary = ctrl.update_alert_options(
            slack_mention="<!channel> <@U12345ABC>",
            telegram_mention="@alice_ops @bob_ops",
            dest_type="slack",
            min_severity="high",
        )
        assert "slack_mention=`<!channel> <@U12345ABC>`" in summary
        assert "telegram_mention=`@alice_ops @bob_ops`" in summary
        assert "min_severity(slack)=high" in summary
        slack_d = next(d for d in cfg.alerts if isinstance(d, SlackAlertConfig))
        tg_d = next(d for d in cfg.alerts if isinstance(d, TelegramAlertConfig))
        assert slack_d.mention == "<!channel> <@U12345ABC>"
        assert tg_d.mention == "@alice_ops @bob_ops"

        # Explicit clearing stays cleared even when env vars remain set!
        cfg, clear_summary = ctrl.update_alert_options(
            slack_mention="none",
            telegram_mention="clear",
            clear_discord_mention_role=True,
        )
        assert "slack_mention=cleared" in clear_summary
        assert "telegram_mention=cleared" in clear_summary
        assert "webhook_mention_role=cleared" in clear_summary
        slack_d = next(d for d in cfg.alerts if isinstance(d, SlackAlertConfig))
        tg_d = next(d for d in cfg.alerts if isinstance(d, TelegramAlertConfig))
        wh_d = next(d for d in cfg.alerts if isinstance(d, DiscordWebhookAlertConfig))
        assert slack_d.mention is None
        assert tg_d.mention is None
        assert wh_d.mention_role is None


def test_setup_controller_rejects_unknown_channel_override_and_bad_webhook_role(
    tmp_path: Path,
) -> None:
    env = {"DISCORD_TOKEN": "FAKE_VALIDATE_SETUP_TOKEN", "WATCH_SERVERS": SERVER_1}
    with Store(tmp_path / "validate_setup.db") as store:
        ctrl = SetupController(store=store, env=env)
        before_guilds = store.list_guild_setups()
        with pytest.raises(ValueError, match="not in"):
            ctrl.update_channels(SERVER_1, remove_override="600000000000000099")
        assert store.list_guild_setups() == before_guilds

        before_global = store.get_setup_global()
        for bad_role in ("letters", "12345", "<@&222222222222222222>", "@everyone", SERVER_1):
            with pytest.raises(ValueError, match="webhook_mention_role"):
                ctrl.update_alert_options(
                    discord_mention_role=bad_role,
                    server_id=SERVER_1,
                )
            assert store.get_setup_global() == before_global


def test_setup_escapes_markdown_links_and_isolates_custom_bot_names_per_guild(
    tmp_path: Path,
) -> None:
    server_2 = "111111111111111112"
    env = {"DISCORD_TOKEN": "FAKE_ISOLATION_TOKEN"}
    with Store(tmp_path / "iso.db") as store:
        ctrl = SetupController(store=store, env=env)
        phish_name = "[Verify Now](https://evil.example/login)"

        cfg, add_msg = ctrl.add_bot(SERVER_1, ref=CUSTOM_BOT_ID, custom_name=phish_name)
        assert "[Verify Now](" not in add_msg
        assert "https://evil.example" not in add_msg

        cfg, det_msg = ctrl.apply_detected_bots(
            SERVER_1,
            preset_keys=(),
            other_bots=(("444444444444444445", phish_name),),
        )
        assert "[Verify Now](" not in det_msg
        assert "https://evil.example" not in det_msg

        status = ctrl.format_status_summary(
            SERVER_1,
            guild_name=phish_name,
            watched_channel_count=0,
        )
        assert "[Verify Now](" not in status
        assert "https://evil.example" not in status

        # Guild 2 watches the same bot ID with its own name; Guild 1's name must not bleed over.
        cfg, _ = ctrl.add_bot(server_2, ref=CUSTOM_BOT_ID, custom_name="GuildTwoBot")
        cfg, _ = ctrl.set_server_enabled(SERVER_1, enabled=False)
        assert [s.id for s in cfg.servers] == [server_2]
        assert cfg.servers[0].bots[0].name == "GuildTwoBot"


@pytest.mark.parametrize(("token", "works"), [(VALID_TG_TOKEN, True), ("not-a-token", False)])
def test_setup_says_when_the_telegram_token_cannot_work(
    tmp_path: Path, token: str, works: bool
) -> None:
    env = {"DISCORD_TOKEN": "FAKE", "TELEGRAM_BOT_TOKEN": token, "WATCH_SERVERS": SERVER_1}
    with Store(tmp_path / "telegram_token.db") as store:
        ctrl = SetupController(store=store, env=env)
        _, reply = ctrl.update_alert_options(telegram_chat_id="-1001234567890")
        status = ctrl.format_status_summary(SERVER_1, guild_name="Test", watched_channel_count=0)
    assert ("isn't a valid bot token" in reply) is not works
    assert ("not a valid bot token: this destination is off" in status) is not works
    assert token not in reply + status


def test_long_status_shortens_the_lists_and_keeps_what_follows(tmp_path: Path) -> None:
    env = {"DISCORD_TOKEN": "FAKE", "HEARTBEAT_URL": "https://example.com/hb"}
    with Store(tmp_path / "long_status.db") as store:
        ctrl = SetupController(store=store, env=env)
        for i in range(18):
            ctrl.add_bot(SERVER_1, ref=str(5 * 10**17 + i), custom_name=f"Security Protection {i}")
        for i in range(25):
            ctrl.add_person(SERVER_1, user_id=str(7 * 10**17 + i))
        status = ctrl.format_status_summary(SERVER_1, guild_name="Test", watched_channel_count=0)
    assert len(status) <= 1950
    assert status.endswith("- Heartbeat (`HEARTBEAT_URL`): configured")
    assert "**Alert destinations**" in status
    bots, people = status.split("**Watched people in this server**")
    assert bots.count("(`5000") == 18
    assert f"- *…and {25 - people.count('- `7000')} more*" in people

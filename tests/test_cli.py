"""Tests for the community-watcher CLI commands and entry point."""

from __future__ import annotations

import ast
import asyncio
import contextlib
import datetime as dt
import io
import logging
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from aiohttp import web

from community_watcher import cli
from community_watcher.config import AppConfig, load_config_from_text
from community_watcher.delivery.discord_dm import DiscordDmSender
from community_watcher.delivery.discord_webhook import DiscordWebhookSender
from community_watcher.delivery.slack import SlackSender
from community_watcher.delivery.telegram import TelegramSender
from community_watcher.gateway import (
    BotAccountStatus,
    DiscordAuthError,
    DiscoveredBot,
    DiscoveredGuild,
    DiscoveryReport,
    GuildCheckInfo,
    GuildSnapshot,
    LiveCheckReport,
    MemberDetails,
    MemberLookupOutcome,
    MemberLookupStatus,
    SelfMemberSnapshot,
    WatcherRuntime,
)
from community_watcher.health import EX_CONFIG
from community_watcher.store import Store

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_CONFIG = REPO_ROOT / "config.example.yaml"
SRC_PKG_DIR = REPO_ROOT / "src" / "community_watcher"

VALID_TG_TOKEN = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
WATCHED_SERVER = "111111111111111111"
STAFF_SERVER = "222222222222222222"


_DEFAULT_DISCORD_SECRET = "DISCORD_SECRET_TOKEN_ABC123"
_DEFAULT_SLACK_URL = "https://hooks.slack.com/services/T000/B000/SLACK_SECRET_XYZ"
_DEFAULT_DISCORD_WEBHOOK = "https://discord.com/api/webhooks/111111111111111111/WEBHOOK_SECRET_999"
_DEFAULT_HEARTBEAT_URL = "https://hc-ping.com/HEARTBEAT_SECRET_777"


def _dummy_env(
    *,
    discord_token: str = _DEFAULT_DISCORD_SECRET,
    slack_url: str = _DEFAULT_SLACK_URL,
    tg_token: str = VALID_TG_TOKEN,
    discord_webhook: str = _DEFAULT_DISCORD_WEBHOOK,
    heartbeat_url: str = _DEFAULT_HEARTBEAT_URL,
) -> dict[str, str]:
    return {
        "DISCORD_TOKEN": discord_token,
        "SLACK_WEBHOOK_URL": slack_url,
        "TELEGRAM_BOT_TOKEN": tg_token,
        "DISCORD_ALERT_WEBHOOK": discord_webhook,
        "HEARTBEAT_URL": heartbeat_url,
    }


async def _start_server(app: web.Application) -> tuple[web.AppRunner, str]:
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    site = web.SockSite(runner, sock)
    await site.start()
    return runner, f"http://127.0.0.1:{port}"


def _run_cli(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    deps: cli.CliDeps | None = None,
) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    code = cli.main(
        argv,
        env={} if env is None else env,
        stdout=stdout,
        stderr=stderr,
        deps=deps,
    )
    return code, stdout.getvalue(), stderr.getvalue()


async def _run_cli_async(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    deps: cli.CliDeps | None = None,
) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    code = await cli.run_cli_async(
        argv,
        env={} if env is None else env,
        stdout=stdout,
        stderr=stderr,
        deps=deps,
    )
    return code, stdout.getvalue(), stderr.getvalue()


def test_only_gateway_imports_discord() -> None:
    """Spec section 7: gateway.py is the sole module importing discord.py."""
    offenders: list[str] = []
    for py_file in sorted(SRC_PKG_DIR.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "discord" or alias.name.startswith("discord."):
                        offenders.append(py_file.name)
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod == "discord" or mod.startswith("discord."):
                    offenders.append(py_file.name)
    assert set(offenders) == {"gateway.py"}


def test_permissions_all_modules_prints_four_intents_and_66688() -> None:
    code, out, err = _run_cli(
        [
            "permissions",
            "--config",
            str(EXAMPLE_CONFIG),
            "--application-id",
            "123456789012345678",
        ],
        env={},  # Must work before secrets are configured.
    )
    assert code == 0, err
    assert "Guilds" in out
    assert "Guild Moderation" in out
    assert "Guild Presences (privileged)" in out
    assert "Guild Messages" in out
    assert "View Audit Log" in out
    assert "View Channel" in out
    assert "Read Message History" in out
    expected_int = 128 + 1024 + 65536
    assert expected_int == 66688
    assert f"permissions={expected_int}" in out
    assert (
        "https://discord.com/oauth2/authorize"
        "?client_id=123456789012345678&scope=bot%20applications.commands&permissions=66688" in out
    )


def test_permissions_turning_each_module_off_drops_only_what_it_needed(tmp_path: Path) -> None:
    # 1. Turn offline off -> drops only Guild Presences (privileged); perms stay 66688.
    cfg_no_offline = tmp_path / "no_offline.yaml"
    cfg_no_offline.write_text(
        "modules:\n  bot_watch: {offline: false}\n  bot_added: true\n  channel_watch: true\n",
        encoding="utf-8",
    )
    code, out, err = _run_cli(["permissions", "--config", str(cfg_no_offline)])
    assert code == 0, err
    assert "Guilds" in out
    assert "Guild Moderation" in out
    assert "Guild Presences" not in out
    assert "Guild Messages" in out
    assert "permissions=66688" in out
    assert "client_id=<APPLICATION_ID>" in out

    # 2. Turn channel_watch off -> drops Guild Messages, View Channel, Read Message History; 128.
    cfg_no_ch = tmp_path / "no_ch.yaml"
    cfg_no_ch.write_text(
        "modules:\n  bot_watch: {offline: true}\n  bot_added: true\n  channel_watch: false\n",
        encoding="utf-8",
    )
    code, out, err = _run_cli(["permissions", "--config", str(cfg_no_ch)])
    assert code == 0, err
    assert "Guilds" in out
    assert "Guild Moderation" in out
    assert "Guild Presences (privileged)" in out
    assert "Guild Messages" not in out
    assert "View Audit Log" in out
    assert "View Channel" not in out
    assert "Read Message History" not in out
    assert "permissions=128" in out

    # 3. Turn bot_watch & bot_added off -> drops Guild Moderation, Presences, View Audit Log; 66560.
    cfg_only_ch = tmp_path / "only_ch.yaml"
    cfg_only_ch.write_text(
        "modules:\n  bot_watch: false\n  bot_added: false\n  channel_watch: true\n",
        encoding="utf-8",
    )
    code, out, err = _run_cli(["permissions", "--config", str(cfg_only_ch)])
    assert code == 0, err
    assert "Guilds" in out
    assert "Guild Moderation" not in out
    assert "Guild Presences" not in out
    assert "Guild Messages" in out
    assert "View Audit Log" not in out
    assert "View Channel" in out
    assert "Read Message History" in out
    assert f"permissions={1024 + 65536}" in out

    # 4. Turn only bot_watch off (bot_added still on) -> drops Presences, keeps Moderation + 66688.
    cfg_no_bw = tmp_path / "no_bw.yaml"
    cfg_no_bw.write_text(
        "modules:\n  bot_watch: false\n  bot_added: true\n  channel_watch: true\n",
        encoding="utf-8",
    )
    code, out, err = _run_cli(["permissions", "--config", str(cfg_no_bw)])
    assert code == 0, err
    assert "Guild Moderation" in out
    assert "Guild Presences" not in out
    assert "permissions=66688" in out

    # 5. Invalid application ID rejected with EX_CONFIG.
    code, _, err = _run_cli(
        ["permissions", "--config", str(EXAMPLE_CONFIG), "--application-id", "not-a-snowflake"]
    )
    assert code == EX_CONFIG
    assert "application-id" in err

    # 6. All modules disabled -> Guilds intent only and permissions=0.
    cfg_none = tmp_path / "all_off.yaml"
    cfg_none.write_text(
        "modules:\n  bot_watch: false\n  bot_added: false\n  channel_watch: false\n",
        encoding="utf-8",
    )
    code, out, err = _run_cli(["permissions", "--config", str(cfg_none)])
    assert code == 0, err
    assert "Guilds" in out
    assert "Guild Moderation" not in out
    assert "Guild Presences" not in out
    assert "Guild Messages" not in out
    assert "(none)" in out
    assert "permissions=0" in out


def test_check_offline_passes_on_example_config_without_secret_leaks() -> None:
    env = _dummy_env(
        discord_token="\ufeffDISCORD_BOM_SECRET_123\r\n",
        slack_url="\ufeffhttps://hooks.slack.com/services/T1/B1/SLACK_BOM_SECRET\r\n",
        tg_token=f"\ufeff{VALID_TG_TOKEN}\r\n",
        discord_webhook="\ufeffhttps://discord.com/api/webhooks/111111111111111111/WH_BOM_SECRET\r\n",
        heartbeat_url="\ufeffhttps://hc-ping.com/HB_BOM_SECRET\r\n",
    )
    code, out, err = _run_cli(
        ["check", "--offline", "--config", str(EXAMPLE_CONFIG)],
        env=env,
    )
    assert code == 0, err
    assert "OK" in out
    combined = out + err
    for marker in [
        "DISCORD_BOM_SECRET_123",
        "SLACK_BOM_SECRET",
        VALID_TG_TOKEN,
        "WH_BOM_SECRET",
        "HB_BOM_SECRET",
    ]:
        assert marker not in combined


@pytest.mark.parametrize(
    ("yaml_text", "env_override", "expected_field"),
    [
        (
            """
modules: {bot_watch: true}
servers:
  - id: "111111111111111111"
    bots: [totally-unknown-preset]
alerts:
  - {type: slack, webhook_env: SLACK_WEBHOOK_URL}
""",
            {},
            "servers[0].bots[0]",
        ),
        (
            """
modules: {bot_watch: true}
servers:
  - id: "not-numeric"
    bots: [wick]
alerts:
  - {type: slack, webhook_env: SLACK_WEBHOOK_URL}
""",
            {},
            "servers[0].id",
        ),
        (
            """
modules: {bot_watch: true}
servers:
  - id: "111111111111111111"
    bots: [wick]
alerts:
  - {type: slack, webhook_env: MISSING_SLACK_ENV}
""",
            {},
            "alerts[0].webhook_env",
        ),
        (
            """
modules: {bot_watch: true}
servers:
  - id: "111111111111111111"
    bots: [wick]
alerts:
  - {type: pagerduty}
""",
            {},
            "alerts[0].type",
        ),
        (
            """
modules: {bot_watch: true}
servers:
  - id: "111111111111111111"
    bots: [wick]
alerts:
  - {type: discord_webhook, url_env: DISCORD_ALERT_WEBHOOK}
""",
            {"DISCORD_ALERT_WEBHOOK": "https://evil.example/BAD_WEBHOOK_SECRET_LEAK"},
            "alerts[0].url_env",
        ),
        (
            """
modules:
  bot_watch: {offline: true, offline_after: 2m}
servers:
  - id: "111111111111111111"
    bots: [wick]
alerts:
  - {type: slack, webhook_env: SLACK_WEBHOOK_URL}
""",
            {},
            "modules.bot_watch.offline_after",
        ),
        (
            """
modules: {bot_watch: true}
servers:
  - id: "111111111111111111"
    bots: [wick]
alerts:
  - {type: slack, webhook_env: SLACK_WEBHOOK_URL, min_severity: critical}
""",
            {},
            "alerts[0].min_severity",
        ),
    ],
)
def test_check_offline_rejects_invalid_config_naming_field_without_secrets(
    tmp_path: Path,
    yaml_text: str,
    env_override: dict[str, str],
    expected_field: str,
) -> None:
    cfg_path = tmp_path / "invalid.yaml"
    cfg_path.write_text(yaml_text, encoding="utf-8")
    env = _dummy_env()
    env.update(env_override)
    code, out, err = _run_cli(["check", "--offline", "--config", str(cfg_path)], env=env)
    assert code == EX_CONFIG
    assert expected_field in err
    combined = out + err
    assert "BAD_WEBHOOK_SECRET_LEAK" not in combined
    assert "DISCORD_SECRET_TOKEN_ABC123" not in combined
    assert "SLACK_SECRET_XYZ" not in combined


def test_check_offline_warns_on_all_discord_and_bad_telegram_token(tmp_path: Path) -> None:
    cfg_path = tmp_path / "discord_only.yaml"
    cfg_path.write_text(
        """
modules: {bot_watch: true}
servers:
  - id: "111111111111111111"
    bots: [wick]
alerts:
  - {type: discord_dm, users: ["333333333333333333"]}
""",
        encoding="utf-8",
    )
    code, out, err = _run_cli(["check", "--offline", "--config", str(cfg_path)], env=_dummy_env())
    assert code == 0, err
    assert "WARNING:" in out
    assert "Discord" in out

    cfg_tg = tmp_path / "bad_tg.yaml"
    cfg_tg.write_text(
        """
modules: {bot_watch: true}
servers:
  - id: "111111111111111111"
    bots: [wick]
alerts:
  - {type: telegram, token_env: TELEGRAM_BOT_TOKEN, chat_id: "-1001234567890"}
""",
        encoding="utf-8",
    )
    bad_secret = "not-a-valid-tg-SECRET_TOKEN_LEAK"
    code, out, err = _run_cli(
        ["check", "--offline", "--config", str(cfg_tg)],
        env=_dummy_env(tg_token=bad_secret),
    )
    assert code == 0, err
    assert "WARNING:" in out
    assert "telegram" in out.lower()
    assert bad_secret not in out + err


def test_check_live_validates_intents_permissions_bot_accounts_and_live_warnings() -> None:
    async def _exercise() -> None:
        app = web.Application()

        async def _wh_get(_req: web.Request) -> web.Response:
            return web.json_response({"id": "111111111111111111", "guild_id": WATCHED_SERVER})

        app.router.add_get("/webhook", _wh_get)
        runner, base_url = await _start_server(app)
        try:
            # 1. Happy path with warnings: non-bot account, webhook in server, DM no shared guild.
            async def _fake_inspect_ok(_cfg: AppConfig) -> LiveCheckReport:
                return LiveCheckReport(
                    application_id="999999999999999999",
                    presence_intent_enabled=True,
                    guilds=(
                        GuildCheckInfo(
                            guild_id=WATCHED_SERVER,
                            name="Test Server",
                            present=True,
                            has_audit_log=True,
                            unreadable_channels=(),
                            watched_channel_count=2,
                        ),
                    ),
                    watched_bots=(
                        BotAccountStatus(user_id="548410451818708993", found=True, is_bot=True),
                        BotAccountStatus(user_id="515067662028636170", found=True, is_bot=True),
                        BotAccountStatus(user_id="123456789012345678", found=True, is_bot=False),
                    ),
                    shared_guilds_by_user={"333333333333333333": {WATCHED_SERVER}},
                )

            deps = cli.CliDeps(
                live_checker=_fake_inspect_ok,
                webhook_endpoint_overrides={"discord_webhook": f"{base_url}/webhook"},
            )
            code, out, err = await _run_cli_async(
                ["check", "--config", str(EXAMPLE_CONFIG)],
                env=_dummy_env(),
                deps=deps,
            )
            assert code == 0, err
            assert "not a Discord bot account" in out
            assert "inside watched server" in out
            assert "no unwatched server" in out

            # 2. Privileged Guild Presences intent disabled when offline=true -> EX_CONFIG.
            async def _fake_no_presence(_cfg: AppConfig) -> LiveCheckReport:
                return LiveCheckReport(
                    application_id="999999999999999999",
                    presence_intent_enabled=False,
                    guilds=(),
                    watched_bots=(),
                    shared_guilds_by_user={},
                )

            code, _, err = await _run_cli_async(
                ["check", "--config", str(EXAMPLE_CONFIG)],
                env=_dummy_env(),
                deps=cli.CliDeps(
                    live_checker=_fake_no_presence,
                    webhook_endpoint_overrides={"discord_webhook": f"{base_url}/webhook"},
                ),
            )
            assert code == EX_CONFIG
            assert "modules.bot_watch.offline" in err

            # 3. Missing View Audit Log, unreadable channel, invalid channels.include -> EX_CONFIG.
            async def _fake_bad_perms(_cfg: AppConfig) -> LiveCheckReport:
                return LiveCheckReport(
                    application_id="999999999999999999",
                    presence_intent_enabled=True,
                    guilds=(
                        GuildCheckInfo(
                            guild_id=WATCHED_SERVER,
                            name="Test Server",
                            present=True,
                            has_audit_log=False,
                            unreadable_channels=(("777777777777777777", "announcements"),),
                            watched_channel_count=1,
                            invalid_included_channels=("888888888888888888",),
                        ),
                    ),
                    watched_bots=(),
                    shared_guilds_by_user={},
                )

            code, _, err = await _run_cli_async(
                ["check", "--config", str(EXAMPLE_CONFIG)],
                env=_dummy_env(),
                deps=cli.CliDeps(
                    live_checker=_fake_bad_perms,
                    webhook_endpoint_overrides={"discord_webhook": f"{base_url}/webhook"},
                ),
            )
            assert code == EX_CONFIG
            assert "View Audit Log" in err
            assert "777777777777777777" in err
            assert "channels.include" in err
            assert "888888888888888888" in err

            # 4. Rejected token -> EX_CONFIG without leaking token.
            async def _fake_auth_fail(_cfg: AppConfig) -> LiveCheckReport:
                raise DiscordAuthError("invalid token")

            code, out, err = await _run_cli_async(
                ["check", "--config", str(EXAMPLE_CONFIG)],
                env=_dummy_env(discord_token="SUPER_SECRET_REJECTED_TOKEN"),
                deps=cli.CliDeps(live_checker=_fake_auth_fail),
            )
            assert code == EX_CONFIG
            assert "discord_token" in err
            assert "SUPER_SECRET_REJECTED_TOKEN" not in out + err
        finally:
            await runner.cleanup()

    asyncio.run(_exercise())


def test_check_live_reports_zero_channels_when_channel_watch_disabled(tmp_path: Path) -> None:
    async def _exercise() -> None:
        cfg_path = tmp_path / "no_ch.yaml"
        cfg_path.write_text(
            """
modules:
  bot_watch: {offline: false}
  bot_added: false
  channel_watch: false
servers:
  - id: "111111111111111111"
    bots: [wick]
alerts:
  - {type: slack, name: staff, webhook_env: SLACK_WEBHOOK_URL}
""",
            encoding="utf-8",
        )

        async def _fake_inspect(_cfg: AppConfig) -> LiveCheckReport:
            return LiveCheckReport(
                application_id="999999999999999999",
                presence_intent_enabled=False,
                guilds=(
                    GuildCheckInfo(
                        guild_id=WATCHED_SERVER,
                        name="Server",
                        present=True,
                        has_audit_log=True,
                        unreadable_channels=(("777777777777777777", "announcements"),),
                        watched_channel_count=5,
                        invalid_included_channels=("888888888888888888",),
                    ),
                ),
                watched_bots=(),
                shared_guilds_by_user={},
            )

        code, out, err = await _run_cli_async(
            ["check", "--config", str(cfg_path)],
            env=_dummy_env(),
            deps=cli.CliDeps(live_checker=_fake_inspect),
        )
        assert code == 0, err
        assert "0 watched channel(s)" in out

    asyncio.run(_exercise())


def test_discover_prints_starter_config_accepted_by_check_unchanged(tmp_path: Path) -> None:
    report = DiscoveryReport(
        application_id="999999999999999999",
        owner_id="333333333333333333",
        guilds=(
            DiscoveredGuild(
                guild_id=WATCHED_SERVER,
                name="Community\n\u2028Injected\u2029: true # Guild",
                owner_id="444444444444444444",
                preset_bots=(
                    DiscoveredBot(
                        user_id="536991182035746816",
                        name="Wick",
                        preset_key="wick",
                    ),
                ),
                other_bots=(
                    DiscoveredBot(
                        user_id="888888888888888888",
                        name='Custom: "Mod"\u2028\nBot',
                        preset_key=None,
                    ),
                ),
                auto_channels=(("777777777777777777", "announcements"),),
            ),
        ),
    )

    async def _fake_discover(_token: str) -> DiscoveryReport:
        return report

    # Case A: ONLY DISCORD_TOKEN set -> owner DM fallback passes `check --offline` unchanged.
    env_minimal = {"DISCORD_TOKEN": "DISCORD_SECRET_ONLY"}
    code, yaml_out, err = _run_cli(
        ["discover"],
        env=env_minimal,
        deps=cli.CliDeps(discoverer=_fake_discover),
    )
    assert code == 0, err
    assert "DISCORD_SECRET_ONLY" not in yaml_out
    assert "wick" in yaml_out
    assert "888888888888888888" in yaml_out
    assert "777777777777777777" in yaml_out

    discovered_cfg = tmp_path / "discovered_minimal.yaml"
    discovered_cfg.write_text(yaml_out, encoding="utf-8")
    check_code, _, check_err = _run_cli(
        ["check", "--offline", "--config", str(discovered_cfg)],
        env=env_minimal,
    )
    assert check_code == 0, check_err
    parsed = load_config_from_text(yaml_out, env=env_minimal)
    assert parsed.servers[0].id == WATCHED_SERVER
    assert [b.user_id for b in parsed.servers[0].bots] == [
        "536991182035746816",
        "888888888888888888",
    ]
    custom_bot = next(b for b in parsed.servers[0].bots if b.user_id == "888888888888888888")
    assert custom_bot.name == 'Custom: "Mod" Bot'

    # Case B: Slack + Discord webhook + Heartbeat env vars set -> emits env var refs, zero secrets.
    env_full = _dummy_env()
    code, yaml_full, err = _run_cli(
        ["discover"],
        env=env_full,
        deps=cli.CliDeps(discoverer=_fake_discover),
    )
    assert code == 0, err
    for secret in env_full.values():
        assert secret not in yaml_full
    assert "SLACK_WEBHOOK_URL" in yaml_full
    assert "DISCORD_ALERT_WEBHOOK" in yaml_full
    assert "HEARTBEAT_URL" in yaml_full
    discovered_full = tmp_path / "discovered_full.yaml"
    discovered_full.write_text(yaml_full, encoding="utf-8")
    check_code, _, check_err = _run_cli(
        ["check", "--offline", "--config", str(discovered_full)],
        env=env_full,
    )
    assert check_code == 0, check_err

    # Case C: Bot in zero servers -> exits non-zero cleanly.
    async def _fake_empty(_token: str) -> DiscoveryReport:
        return DiscoveryReport(application_id="999999999999999999", owner_id=None, guilds=())

    code, _, err = _run_cli(
        ["discover"],
        env=env_minimal,
        deps=cli.CliDeps(discoverer=_fake_empty),
    )
    assert code != 0
    assert "no servers" in err.lower()

    # Case D: Token with internal newline/control char rejected with EX_CONFIG, zero secret leak.
    bad_tok = "PART1_SECRET\nPART2_SECRET"
    code, out, err = _run_cli(
        ["discover"],
        env={"DISCORD_TOKEN": bad_tok},
        deps=cli.CliDeps(discoverer=_fake_discover),
    )
    assert code == EX_CONFIG
    assert "DISCORD_TOKEN" in err
    assert "PART1_SECRET" not in out + err
    assert "PART2_SECRET" not in out + err


def test_test_alerts_delivers_marked_samples_without_mentions_regardless_of_min_severity(
    tmp_path: Path,
) -> None:
    async def _exercise() -> None:
        received_slack: list[dict[str, Any]] = []
        received_tg: list[dict[str, Any]] = []
        received_wh: list[dict[str, Any]] = []
        received_dm: list[tuple[str, str, dict[str, list[str]]]] = []

        app = web.Application()

        async def _slack(req: web.Request) -> web.Response:
            received_slack.append(await req.json())
            return web.Response(text="ok")

        async def _tg(req: web.Request) -> web.Response:
            received_tg.append(await req.json())
            return web.json_response({"ok": True, "result": {"message_id": 1}})

        async def _wh(req: web.Request) -> web.Response:
            received_wh.append(await req.json())
            return web.Response(status=204)

        app.router.add_post("/slack", _slack)
        app.router.add_post(f"/bot{VALID_TG_TOKEN}/sendMessage", _tg)
        app.router.add_post("/discord-wh", _wh)

        runner, base_url = await _start_server(app)
        try:
            cfg_path = tmp_path / "config.yaml"
            cfg_path.write_text(
                """
modules:
  bot_watch: {offline: true, offline_after: 10m}
  bot_added: true
  channel_watch: true
servers:
  - id: "111111111111111111"
    bots: [wick]
alerts:
  - type: slack
    name: s1
    webhook_env: SLACK_WEBHOOK_URL
    mention: "<!here>"
    min_severity: high
  - type: telegram
    name: t1
    token_env: TELEGRAM_BOT_TOKEN
    chat_id: "-1001234567890"
    mention: "@oncall"
    min_severity: high
  - type: discord_webhook
    name: w1
    url_env: DISCORD_ALERT_WEBHOOK
    mention_role: "222222222222222222"
    min_severity: high
  - type: discord_dm
    name: d1
    users: ["333333333333333333"]
    min_severity: high
""",
                encoding="utf-8",
            )

            async def _fake_dm(
                user_id: str, content: str, allowed_mentions: dict[str, list[str]]
            ) -> None:
                received_dm.append((user_id, content, allowed_mentions))

            def _make_senders(cfg: AppConfig) -> dict[str, Any]:
                out: dict[str, Any] = {}
                for dest in cfg.alerts:
                    if dest.type == "slack":
                        out[dest.name] = SlackSender(dest, endpoint_override=f"{base_url}/slack")
                    elif dest.type == "telegram":
                        out[dest.name] = TelegramSender(dest, api_base=base_url)
                    elif dest.type == "discord_webhook":
                        out[dest.name] = DiscordWebhookSender(
                            dest, endpoint_override=f"{base_url}/discord-wh"
                        )
                    else:
                        out[dest.name] = DiscordDmSender(dest, transport=_fake_dm)
                return out

            env = _dummy_env()
            code, out, err = await _run_cli_async(
                ["test-alerts", "--config", str(cfg_path), "--data-dir", str(tmp_path / "data")],
                env=env,
                deps=cli.CliDeps(sender_factory=_make_senders),
            )
            assert code == 0, err
            expected_count = len(cli.build_test_alert_samples())
            assert expected_count >= 5
            assert len(received_slack) == expected_count
            assert len(received_tg) == expected_count
            assert len(received_wh) == expected_count
            assert len(received_dm) == expected_count

            for payload in received_slack:
                assert "[TEST]" in payload["text"]
                assert "<!here>" not in payload["text"]
            for payload in received_tg:
                assert "[TEST]" in payload["text"]
                assert "@oncall" not in payload["text"]
            for payload in received_wh:
                assert "[TEST]" in payload["content"]
                assert "<@&222222222222222222>" not in payload["content"]
                assert payload["allowed_mentions"] == {"parse": [], "roles": [], "users": []}
            for uid, content, allowed in received_dm:
                assert uid == "333333333333333333"
                assert "[TEST]" in content
                assert allowed == {"parse": [], "roles": [], "users": []}

            combined = out + err
            for secret in env.values():
                assert secret not in combined
        finally:
            await runner.cleanup()

    asyncio.run(_exercise())


def test_test_alerts_returns_nonzero_on_partial_refusal_or_invalid_telegram_token(
    tmp_path: Path,
) -> None:
    async def _exercise() -> None:
        calls = {"count": 0}
        app = web.Application()

        async def _slack_flaky(_req: web.Request) -> web.Response:
            calls["count"] += 1
            if calls["count"] == 1:
                return web.Response(status=400, text="bad payload")
            return web.Response(text="ok")

        app.router.add_post("/slack", _slack_flaky)
        runner, base_url = await _start_server(app)
        try:
            cfg_path = tmp_path / "fail.yaml"
            cfg_path.write_text(
                """
modules: {bot_watch: true}
servers:
  - id: "111111111111111111"
    bots: [wick]
alerts:
  - {type: slack, name: flaky-slack, webhook_env: SLACK_WEBHOOK_URL}
  - {type: telegram, name: bad-tg, token_env: TELEGRAM_BOT_TOKEN, chat_id: "-1001234567890"}
""",
                encoding="utf-8",
            )

            def _make_senders(cfg: AppConfig) -> dict[str, Any]:
                out: dict[str, Any] = {}
                for dest in cfg.alerts:
                    if dest.type == "slack":
                        out[dest.name] = SlackSender(dest, endpoint_override=f"{base_url}/slack")
                    elif dest.type == "telegram":
                        out[dest.name] = TelegramSender(dest, api_base=base_url)
                return out

            bad_tg_secret = "NOT_A_VALID_TG_SECRET_12345"
            code, out, err = await _run_cli_async(
                ["test-alerts", "--config", str(cfg_path), "--data-dir", str(tmp_path / "data")],
                env=_dummy_env(tg_token=bad_tg_secret),
                deps=cli.CliDeps(sender_factory=_make_senders),
            )
            assert code == 1
            assert "flaky-slack" in err
            assert "bad-tg" in err
            assert bad_tg_secret not in out + err
        finally:
            await runner.cleanup()

    asyncio.run(_exercise())


def test_telegram_chats_lists_unique_chats_and_redacts_token_on_errors(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def _exercise() -> None:
        app = web.Application()
        mode = {"status": 200}

        async def _get_updates(_req: web.Request) -> web.Response:
            if mode["status"] == 500:
                return web.json_response(
                    {"ok": False, "description": f"error with {VALID_TG_TOKEN}"},
                    status=500,
                )
            return web.json_response(
                {
                    "ok": True,
                    "result": [
                        {
                            "update_id": 1,
                            "my_chat_member": {
                                "chat": {
                                    "id": -1001234567890,
                                    "type": "supergroup",
                                    "title": "Staff Alerts",
                                }
                            },
                        },
                        {
                            "update_id": 2,
                            "message": {
                                "chat": {
                                    "id": -1001234567890,
                                    "type": "supergroup",
                                    "title": "Staff Alerts",
                                }
                            },
                        },
                        {
                            "update_id": 3,
                            "message": {
                                "chat": {
                                    "id": 987654321,
                                    "type": "private",
                                    "username": "admin_user",
                                }
                            },
                        },
                    ],
                }
            )

        app.router.add_get(f"/bot{VALID_TG_TOKEN}/getUpdates", _get_updates)
        runner, base_url = await _start_server(app)
        try:
            bom_token = f"\ufeff{VALID_TG_TOKEN}\r\n"
            code, out, err = await _run_cli_async(
                ["telegram-chats", "--token-env", "TELEGRAM_BOT_TOKEN"],
                env={"TELEGRAM_BOT_TOKEN": bom_token},
                deps=cli.CliDeps(telegram_api_base=base_url),
            )
            assert code == 0, err
            assert "-1001234567890" in out
            assert "Staff Alerts" in out
            assert "987654321" in out
            assert out.count("-1001234567890") == 1
            assert VALID_TG_TOKEN not in out + err

            # Invalid token format rejected without leaking secret.
            bad_tok = "bad_SECRET_TG_TOKEN_VALUE"
            code, out, err = await _run_cli_async(
                ["telegram-chats", "--token-env", "TELEGRAM_BOT_TOKEN"],
                env={"TELEGRAM_BOT_TOKEN": bad_tok},
                deps=cli.CliDeps(telegram_api_base=base_url),
            )
            assert code == EX_CONFIG
            assert "TELEGRAM_BOT_TOKEN" in err
            assert bad_tok not in out + err

            # HTTP 500 error does not leak token even if Telegram echoes it in description.
            mode["status"] = 500
            with caplog.at_level(logging.DEBUG):
                code, out, err = await _run_cli_async(
                    ["telegram-chats", "--token-env", "TELEGRAM_BOT_TOKEN"],
                    env={"TELEGRAM_BOT_TOKEN": bom_token},
                    deps=cli.CliDeps(telegram_api_base=base_url),
                )
            assert code == 1
            assert VALID_TG_TOKEN not in out + err + caplog.text
        finally:
            await runner.cleanup()

    asyncio.run(_exercise())


def test_run_handles_fatal_error_with_24h_dedup_no_heartbeat_and_exit_78(
    tmp_path: Path,
) -> None:
    async def _exercise() -> None:
        received_slack: list[dict[str, Any]] = []
        heartbeat_pings: list[str] = []
        app = web.Application()

        async def _slack(req: web.Request) -> web.Response:
            received_slack.append(await req.json())
            return web.Response(text="ok")

        async def _hb(req: web.Request) -> web.Response:
            heartbeat_pings.append(req.path)
            return web.Response(text="ok")

        app.router.add_post("/slack", _slack)
        app.router.add_get("/hb", _hb)
        runner, base_url = await _start_server(app)
        try:
            cfg_path = tmp_path / "run.yaml"
            cfg_path.write_text(
                """
modules:
  bot_watch: {offline: true}
servers:
  - id: "111111111111111111"
    bots: [wick]
alerts:
  - {type: slack, name: staff, webhook_env: SLACK_WEBHOOK_URL, min_severity: high}
heartbeat_url_env: HEARTBEAT_URL
""",
                encoding="utf-8",
            )
            data_dir = tmp_path / "data"

            class _FailingClient:
                runtime: Any = None
                watcher_user_id: str = "999999999999999999"

                def is_connected(self) -> bool:
                    return False

                def get_guild(self, server_id: str) -> GuildSnapshot | None:
                    if server_id != WATCHED_SERVER:
                        return None
                    return GuildSnapshot(
                        guild_id=WATCHED_SERVER,
                        name="Example Server",
                        available=True,
                        everyone_role_id=WATCHED_SERVER,
                        role_permissions={WATCHED_SERVER: 0, "555555555555555555": 128},
                        channels=(),
                    )

                async def fetch_self_member(self, _server_id: str) -> SelfMemberSnapshot:
                    return SelfMemberSnapshot(
                        user_id=self.watcher_user_id,
                        role_ids=(WATCHED_SERVER, "555555555555555555"),
                    )

                async def fetch_member(self, _server_id: str, user_id: str) -> MemberLookupOutcome:
                    return MemberLookupOutcome(
                        status=MemberLookupStatus.FOUND,
                        member=MemberDetails(
                            user_id=user_id,
                            username="Wick",
                            display_name="Wick",
                            is_bot=True,
                            role_ids=(WATCHED_SERVER,),
                            role_names=(),
                            joined_at=None,
                        ),
                    )

                async def start(self, _token: str) -> None:
                    raise cli.SimulatedFatalDiscordError("privileged_intent_refused")

                async def close(self) -> None:
                    return None

                async def send_dm(self, _u: str, _c: str, _a: dict[str, list[str]]) -> None:
                    return None

            def _make_senders(cfg: AppConfig) -> dict[str, Any]:
                return {
                    dest.name: SlackSender(dest, endpoint_override=f"{base_url}/slack")
                    for dest in cfg.alerts
                    if dest.type == "slack"
                }

            fixed_now = dt.datetime(2026, 12, 7, 15, 0, tzinfo=dt.UTC)
            deps = cli.CliDeps(
                sender_factory=_make_senders,
                heartbeat_endpoint_override=f"{base_url}/hb",
                client_factory=lambda _cfg, _cb: _FailingClient(),
                utc_clock=lambda: fixed_now,
            )

            # First fatal start -> sends HIGH alert, exits 78, does NOT ping heartbeat.
            code1, _, _ = await _run_cli_async(
                ["run", "--config", str(cfg_path), "--data-dir", str(data_dir)],
                env=_dummy_env(),
                deps=deps,
            )
            assert code1 == EX_CONFIG
            assert len(received_slack) == 1
            assert "Fatal error:" in received_slack[0]["text"]
            assert "Exiting with code 78" in received_slack[0]["text"]
            assert heartbeat_pings == []

            # Second crash-loop start within 24h -> suppressed, still 0 heartbeat pings.
            code2, _, _ = await _run_cli_async(
                ["run", "--config", str(cfg_path), "--data-dir", str(data_dir)],
                env=_dummy_env(),
                deps=deps,
            )
            assert code2 == EX_CONFIG
            assert len(received_slack) == 1
            assert heartbeat_pings == []

            store = Store(data_dir / "watcher.db")
            try:
                assert store.get_meta("last_fatal:privileged_intent_refused") is not None
            finally:
                store.close()
        finally:
            await runner.cleanup()

    asyncio.run(_exercise())


def test_run_emits_startup_notice_triggers_immediate_poll_and_shuts_down_cleanly(
    tmp_path: Path,
) -> None:
    async def _exercise() -> None:
        received_slack: list[dict[str, Any]] = []
        delivered_evt = asyncio.Event()
        heartbeat_evt = asyncio.Event()
        app = web.Application()

        async def _slack(req: web.Request) -> web.Response:
            received_slack.append(await req.json())
            delivered_evt.set()
            return web.Response(text="ok")

        async def _hb(_req: web.Request) -> web.Response:
            heartbeat_evt.set()
            return web.Response(text="ok")

        app.router.add_post("/slack", _slack)
        app.router.add_get("/hb", _hb)
        runner, base_url = await _start_server(app)
        try:
            cfg_path = tmp_path / "run_ok.yaml"
            cfg_path.write_text(
                """
modules:
  bot_watch: {offline: false}
servers:
  - id: "111111111111111111"
    bots: [wick]
alerts:
  - {type: slack, name: staff, webhook_env: SLACK_WEBHOOK_URL, min_severity: low}
heartbeat_url_env: HEARTBEAT_URL
""",
                encoding="utf-8",
            )

            class _ReadyThenStopClient:
                runtime: Any = None
                watcher_user_id: str = "999999999999999999"

                def __init__(self, on_ready_cb: Any) -> None:
                    self._on_ready_cb = on_ready_cb
                    self.closed = False
                    self._connected = False

                def is_connected(self) -> bool:
                    return self._connected

                def get_guild(self, server_id: str) -> GuildSnapshot | None:
                    if server_id != WATCHED_SERVER:
                        return None
                    return GuildSnapshot(
                        guild_id=WATCHED_SERVER,
                        name="Example Server",
                        available=True,
                        everyone_role_id=WATCHED_SERVER,
                        role_permissions={WATCHED_SERVER: 0, "555555555555555555": 128},
                        channels=(),
                    )

                async def fetch_self_member(self, _server_id: str) -> SelfMemberSnapshot:
                    return SelfMemberSnapshot(
                        user_id=self.watcher_user_id,
                        role_ids=(WATCHED_SERVER, "555555555555555555"),
                    )

                async def fetch_member(self, _server_id: str, user_id: str) -> MemberLookupOutcome:
                    return MemberLookupOutcome(
                        status=MemberLookupStatus.FOUND,
                        member=MemberDetails(
                            user_id=user_id,
                            username="Wick",
                            display_name="Wick",
                            is_bot=True,
                            role_ids=(WATCHED_SERVER,),
                            role_names=(),
                            joined_at=None,
                        ),
                    )

                async def start(self, _token: str) -> None:
                    # Wait briefly before becoming ready to prove startup grace holds poll #1,
                    # then on_ready immediately wakes poll #1 without waiting 15s or 120s.
                    await asyncio.sleep(0.05)
                    self._connected = True
                    await self._on_ready_cb(self)
                    await asyncio.wait_for(delivered_evt.wait(), timeout=5.0)
                    await asyncio.wait_for(heartbeat_evt.wait(), timeout=2.0)
                    raise asyncio.CancelledError()

                async def close(self) -> None:
                    self.closed = True

            def _make_senders(cfg: AppConfig) -> dict[str, Any]:
                return {
                    dest.name: SlackSender(dest, endpoint_override=f"{base_url}/slack")
                    for dest in cfg.alerts
                    if dest.type == "slack"
                }

            created: list[_ReadyThenStopClient] = []

            def _make_client(_cfg: AppConfig, cb: Any) -> _ReadyThenStopClient:
                c = _ReadyThenStopClient(cb)
                created.append(c)
                return c

            code, _, err = await _run_cli_async(
                ["run", "--config", str(cfg_path), "--data-dir", str(tmp_path / "data")],
                env=_dummy_env(),
                deps=cli.CliDeps(
                    sender_factory=_make_senders,
                    heartbeat_endpoint_override=f"{base_url}/hb",
                    client_factory=_make_client,
                ),
            )
            assert code == 0, err
            assert created and created[0].closed
            assert heartbeat_evt.is_set()
            assert len(received_slack) == 1
            assert "Watching 1 bots and 0 channels in 1 servers" in received_slack[0]["text"]
        finally:
            await runner.cleanup()

    asyncio.run(_exercise())


def test_run_heartbeat_skips_when_cant_check_incident_cannot_reach_high_only_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _exercise() -> None:
        heartbeat_hits: list[str] = []

        async def _hb(req: web.Request) -> web.Response:
            heartbeat_hits.append(req.path)
            return web.Response(text="ok")

        app = web.Application()
        app.router.add_get("/hb", _hb)
        runner, base_url = await _start_server(app)
        try:
            cfg_path = tmp_path / "heartbeat_undeliverable.yaml"
            cfg_path.write_text(
                """
modules:
  bot_watch: {offline: false}
  bot_added: false
  channel_watch: false
servers:
  - id: "111111111111111111"
    bots: []
alerts:
  - {type: slack, name: staff, webhook_env: SLACK_WEBHOOK_URL, min_severity: high}
heartbeat_url_env: HEARTBEAT_URL
""",
                encoding="utf-8",
            )
            mono = [1000.0]
            utc = [dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=dt.UTC)]
            polls_done = asyncio.Event()
            poll_count = {"n": 0}

            class _FastRuntime(WatcherRuntime):
                def __init__(self, **kwargs: Any) -> None:
                    kwargs["mono_clock"] = lambda: mono[0]
                    kwargs["utc_clock"] = lambda: utc[0]
                    kwargs["startup_grace_seconds"] = 0.0
                    super().__init__(**kwargs)

                async def _wait_poll_interval(self, seconds: float) -> None:
                    _ = seconds
                    poll_count["n"] += 1
                    if poll_count["n"] >= 10:
                        polls_done.set()
                        await asyncio.Event().wait()
                    mono[0] += 120.0
                    utc[0] += dt.timedelta(seconds=120)
                    await asyncio.sleep(0)

            monkeypatch.setattr(cli, "WatcherRuntime", _FastRuntime)

            async def _no_status(_url: str, *, session: Any) -> str | None:
                _ = session
                return None

            monkeypatch.setattr(cli, "fetch_statuspage_summary", _no_status)

            class _DisconnectedClient:
                runtime: Any = None
                watcher_user_id: str = "999999999999999999"

                def __init__(self, cfg: AppConfig, cb: Any) -> None:
                    self._cfg = cfg
                    self._cb = cb

                def is_connected(self) -> bool:
                    return False

                def get_guild(self, server_id: str) -> GuildSnapshot | None:
                    _ = server_id
                    return None

                async def start(self, _token: str) -> None:
                    await asyncio.wait_for(polls_done.wait(), timeout=5.0)
                    raise asyncio.CancelledError()

                async def close(self) -> None:
                    return None

            def _make_client(cfg: AppConfig, cb: Any) -> _DisconnectedClient:
                return _DisconnectedClient(cfg, cb)

            code, _, err = await _run_cli_async(
                ["run", "--config", str(cfg_path), "--data-dir", str(tmp_path / "data")],
                env=_dummy_env(),
                deps=cli.CliDeps(
                    client_factory=_make_client,
                    heartbeat_endpoint_override=f"{base_url}/hb",
                ),
            )
            assert code == 0, err
            assert poll_count["n"] == 10
            assert len(heartbeat_hits) == 9
        finally:
            await runner.cleanup()

    asyncio.run(_exercise())


def test_run_heartbeat_skips_when_no_servers_are_watched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _exercise() -> None:
        heartbeat_hits: list[str] = []

        async def _hb(req: web.Request) -> web.Response:
            heartbeat_hits.append(req.path)
            return web.Response(text="ok")

        app = web.Application()
        app.router.add_get("/hb", _hb)
        runner, base_url = await _start_server(app)
        try:
            monkeypatch.chdir(tmp_path)
            polls_done = asyncio.Event()
            poll_count = {"n": 0}

            class _FastRuntime(WatcherRuntime):
                def __init__(self, **kwargs: Any) -> None:
                    kwargs["mono_clock"] = lambda: 1000.0
                    kwargs["utc_clock"] = lambda: dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=dt.UTC)
                    kwargs["startup_grace_seconds"] = 0.0
                    super().__init__(**kwargs)

                async def _wait_poll_interval(self, seconds: float) -> None:
                    _ = seconds
                    poll_count["n"] += 1
                    if poll_count["n"] >= 2:
                        polls_done.set()
                        await asyncio.Event().wait()
                    await asyncio.sleep(0)

            monkeypatch.setattr(cli, "WatcherRuntime", _FastRuntime)

            class _DisconnectedClient:
                runtime: Any = None
                watcher_user_id: str = "999999999999999999"

                def __init__(self, cfg: AppConfig, cb: Any) -> None:
                    self._cfg = cfg
                    self._cb = cb

                def is_connected(self) -> bool:
                    return False

                def get_guild(self, server_id: str) -> GuildSnapshot | None:
                    _ = server_id
                    return None

                async def start(self, _token: str) -> None:
                    await asyncio.wait_for(polls_done.wait(), timeout=5.0)
                    raise asyncio.CancelledError()

                async def close(self) -> None:
                    return None

            def _make_client(cfg: AppConfig, cb: Any) -> _DisconnectedClient:
                return _DisconnectedClient(cfg, cb)

            code, _, err = await _run_cli_async(
                ["run", "--data-dir", str(tmp_path / "zero_data")],
                env={
                    "DISCORD_TOKEN": "FAKE_ZERO_YAML_HEARTBEAT_TOKEN",
                    "SLACK_WEBHOOK_URL": _DEFAULT_SLACK_URL,
                    "HEARTBEAT_URL": _DEFAULT_HEARTBEAT_URL,
                },
                deps=cli.CliDeps(
                    client_factory=_make_client,
                    heartbeat_endpoint_override=f"{base_url}/hb",
                ),
            )
            assert code == 0, err
            assert poll_count["n"] == 2
            assert heartbeat_hits == []
        finally:
            await runner.cleanup()

    asyncio.run(_exercise())


def test_console_script_entry_point_invokes_cli() -> None:
    exe = Path(sys.executable).parent / (
        "community-watcher.exe" if sys.platform == "win32" else "community-watcher"
    )
    assert exe.exists(), f"Expected installed entry point at {exe}"
    proc = subprocess.run(  # noqa: S603
        [str(exe), "permissions", "--config", str(EXAMPLE_CONFIG)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "permissions=66688" in proc.stdout


def test_run_retries_transient_gateway_errors_without_exiting_and_isolates_warning_errors(
    tmp_path: Path,
) -> None:
    async def _exercise() -> None:
        received_slack: list[dict[str, Any]] = []
        delivered_evt = asyncio.Event()
        app = web.Application()

        async def _slack(req: web.Request) -> web.Response:
            received_slack.append(await req.json())
            delivered_evt.set()
            return web.Response(text="ok")

        app.router.add_post("/slack", _slack)
        runner, base_url = await _start_server(app)
        try:
            cfg_path = tmp_path / "retry.yaml"
            cfg_path.write_text(
                """
modules:
  bot_watch: {offline: false}
servers:
  - id: "111111111111111111"
    bots: [wick]
alerts:
  - {type: slack, name: staff, webhook_env: SLACK_WEBHOOK_URL, min_severity: low}
  - {type: discord_dm, name: dm, users: ["333333333333333333"], min_severity: high}
""",
                encoding="utf-8",
            )
            attempts = {"count": 0}
            closed_count = {"count": 0}

            class _FlakyClient:
                runtime: Any = None
                watcher_user_id: str = "999999999999999999"

                def __init__(self, on_ready_cb: Any, attempt_no: int) -> None:
                    self._on_ready_cb = on_ready_cb
                    self._attempt_no = attempt_no
                    self._connected = False

                def is_connected(self) -> bool:
                    return self._connected

                def get_guild(self, server_id: str) -> GuildSnapshot | None:
                    if server_id != WATCHED_SERVER:
                        return None
                    return GuildSnapshot(
                        guild_id=WATCHED_SERVER,
                        name="Example Server",
                        available=True,
                        everyone_role_id=WATCHED_SERVER,
                        role_permissions={WATCHED_SERVER: 0, "555555555555555555": 128},
                        channels=(),
                    )

                async def fetch_self_member(self, _server_id: str) -> SelfMemberSnapshot:
                    return SelfMemberSnapshot(
                        user_id=self.watcher_user_id,
                        role_ids=(WATCHED_SERVER, "555555555555555555"),
                    )

                async def fetch_member(self, _server_id: str, user_id: str) -> MemberLookupOutcome:
                    return MemberLookupOutcome(
                        status=MemberLookupStatus.FOUND,
                        member=MemberDetails(
                            user_id=user_id,
                            username="Wick",
                            display_name="Wick",
                            is_bot=True,
                            role_ids=(WATCHED_SERVER,),
                            role_names=(),
                            joined_at=None,
                        ),
                    )

                async def shared_guild_ids_for_user(self, _uid: str) -> set[str]:
                    raise TimeoutError("transient DM warning check failure")

                async def start(self, _token: str) -> None:
                    if self._attempt_no <= 2:
                        raise OSError("temporary Discord outage")
                    self._connected = True
                    await self._on_ready_cb(self)
                    await asyncio.wait_for(delivered_evt.wait(), timeout=5.0)
                    raise asyncio.CancelledError()

                async def close(self) -> None:
                    closed_count["count"] += 1

            def _make_client(_cfg: AppConfig, cb: Any) -> _FlakyClient:
                attempts["count"] += 1
                return _FlakyClient(cb, attempts["count"])

            def _make_senders(cfg: AppConfig) -> dict[str, Any]:
                out: dict[str, Any] = {}
                for dest in cfg.alerts:
                    if dest.type == "slack":
                        out[dest.name] = SlackSender(dest, endpoint_override=f"{base_url}/slack")
                    elif dest.type == "discord_dm":
                        out[dest.name] = DiscordDmSender(dest, transport=None)
                return out

            code, _, err = await _run_cli_async(
                ["run", "--config", str(cfg_path), "--data-dir", str(tmp_path / "data")],
                env=_dummy_env(),
                deps=cli.CliDeps(
                    sender_factory=_make_senders,
                    client_factory=_make_client,
                    gateway_retry_delay_seconds=0.01,
                ),
            )
            assert code == 0, err
            assert attempts["count"] == 3
            assert closed_count["count"] >= 3
            assert len(received_slack) == 1
            assert "Watching 1 bots and 0 channels in 1 servers" in received_slack[0]["text"]
        finally:
            await runner.cleanup()

    asyncio.run(_exercise())


def test_check_reports_zero_bots_when_bot_watch_disabled(tmp_path: Path) -> None:
    cfg_path = tmp_path / "no_bw.yaml"
    cfg_path.write_text(
        """
modules:
  bot_watch: false
  bot_added: false
  channel_watch: true
servers:
  - id: "111111111111111111"
    bots: [wick]
alerts:
  - {type: slack, name: staff, webhook_env: SLACK_WEBHOOK_URL}
""",
        encoding="utf-8",
    )
    code, out, err = _run_cli(["check", "--offline", "--config", str(cfg_path)], env=_dummy_env())
    assert code == 0, err
    assert "0 watched bot(s)" in out


def test_config_yaml_env_var_works_for_check_permissions_and_precedence(tmp_path: Path) -> None:
    yaml_text = """
modules:
  bot_watch: false
  bot_added: false
  channel_watch: true
servers:
  - id: "111111111111111111"
    bots: [wick]
alerts:
  - {type: slack, name: staff, webhook_env: SLACK_WEBHOOK_URL}
"""
    env = _dummy_env()
    env["CONFIG_YAML"] = "\ufeff" + yaml_text

    # 1. check --offline loads from CONFIG_YAML when --config and CONFIG_PATH are unset.
    code, out, err = _run_cli(["check", "--offline"], env=env)
    assert code == 0, err
    assert "OK (offline)" in out

    # 2. permissions loads modules from CONFIG_YAML (channel_watch only -> 66560).
    code, out, err = _run_cli(["permissions"], env={"CONFIG_YAML": yaml_text})
    assert code == 0, err
    assert "Guild Messages" in out
    assert "Guild Moderation" not in out
    assert "permissions=66560" in out

    # 3. Invalid CONFIG_YAML fails with EX_CONFIG naming the field and zero secret leaks.
    bad_env = _dummy_env()
    bad_env["CONFIG_YAML"] = yaml_text.replace("wick", "not-a-preset")
    code, out, err = _run_cli(["check", "--offline"], env=bad_env)
    assert code == EX_CONFIG
    assert "servers[0].bots[0]" in err
    assert "DISCORD_SECRET_TOKEN_ABC123" not in out + err

    # 4. Explicit CONFIG_PATH takes precedence over CONFIG_YAML (fails closed if missing).
    env_with_path = dict(env)
    env_with_path["CONFIG_PATH"] = str(tmp_path / "missing.yaml")
    code, _, err = _run_cli(["check", "--offline"], env=env_with_path)
    assert code == EX_CONFIG
    assert "missing.yaml" in err

    # 5. Explicit --config takes precedence over both CONFIG_PATH and CONFIG_YAML.
    code, out, err = _run_cli(
        ["check", "--offline", "--config", str(EXAMPLE_CONFIG)],
        env=env_with_path,
    )
    assert code == 0, err
    assert "OK (offline)" in out


def test_configure_logging_redacts_secrets_on_child_loggers() -> None:
    stream = io.StringIO()
    secret = "\ufeffCHILD_LOG_SECRET_TOKEN\r\n"
    handler = cli.configure_logging(secrets=(secret,), stream=stream)
    try:
        child = logging.getLogger("discord.gateway.test_redaction")
        child.error("failed with token=%s", secret)
        child.error("stripped=%s", "CHILD_LOG_SECRET_TOKEN")
    finally:
        logging.getLogger().removeHandler(handler)
    logged = stream.getvalue()
    assert "CHILD_LOG_SECRET_TOKEN" not in logged
    assert "[REDACTED]" in logged


def test_zero_yaml_check_test_alerts_and_run_auto_enrolls_server_and_owner_dm(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Ensure no ./config.yaml exists in CWD so Zero-YAML fallback activates.
    monkeypatch.chdir(tmp_path)

    # 1. check --offline succeeds with ONLY DISCORD_TOKEN.
    code, out, err = _run_cli(
        ["check", "--offline", "--data-dir", str(tmp_path / "data")],
        env={"DISCORD_TOKEN": "FAKE_ZERO_YAML_ONLY_TOKEN"},
    )
    assert code == 0, err
    assert "OK (offline): 0 server(s), 0 watched bot(s), 0 alert destination(s)." in out

    # 2. Explicit --config to a missing file still fails closed with EX_CONFIG.
    code, _, err = _run_cli(
        ["check", "--offline", "--config", str(tmp_path / "missing.yaml")],
        env={"DISCORD_TOKEN": "FAKE_ZERO_YAML_ONLY_TOKEN"},
    )
    assert code == EX_CONFIG
    assert "missing.yaml" in err

    # 3. test-alerts with zero alert destinations fails clearly with EX_CONFIG.
    code, _, err = _run_cli(
        ["test-alerts", "--data-dir", str(tmp_path / "data")],
        env={"DISCORD_TOKEN": "FAKE_ZERO_YAML_ONLY_TOKEN"},
    )
    assert code == EX_CONFIG
    assert "no alert destinations configured" in err

    # 4. run boots with ONLY DISCORD_TOKEN, auto-enrolls guild + wick + owner DM, sends notice!
    async def _exercise_zero_yaml_run() -> None:
        dm_sent: list[tuple[str, str]] = []
        dm_evt = asyncio.Event()
        lookup_retry_evt = asyncio.Event()
        owner_id = "222222222222222222"

        class _ZeroYamlClient:
            runtime: Any = None
            watcher_user_id: str = "999999999999999999"

            def __init__(self, cfg: AppConfig, on_ready_cb: Any) -> None:
                self._cfg = cfg
                self._on_ready_cb = on_ready_cb
                self._connected = False
                self.operator_ids = frozenset({owner_id})
                self.updated_configs: list[AppConfig] = []

            def is_connected(self) -> bool:
                return self._connected

            def update_config(self, new_cfg: AppConfig) -> None:
                self._cfg = new_cfg
                self.updated_configs.append(new_cfg)

            async def discover_joined_guilds_for_setup(
                self,
                *,
                skip_server_ids: Any = (),
            ) -> list[tuple[str, str | None, tuple[str, ...]]]:
                if WATCHED_SERVER in set(skip_server_ids):
                    return []
                return [(WATCHED_SERVER, owner_id, ("wick",))]

            def get_guild(self, server_id: str) -> GuildSnapshot | None:
                if server_id != WATCHED_SERVER:
                    return None
                return GuildSnapshot(
                    guild_id=WATCHED_SERVER,
                    name="Zero YAML Guild",
                    available=True,
                    everyone_role_id=WATCHED_SERVER,
                    role_permissions={WATCHED_SERVER: 0, "555555555555555555": 128},
                    channels=(),
                )

            async def fetch_self_member(self, _server_id: str) -> SelfMemberSnapshot:
                return SelfMemberSnapshot(
                    user_id=self.watcher_user_id,
                    role_ids=(WATCHED_SERVER, "555555555555555555"),
                )

            async def fetch_member(self, _server_id: str, user_id: str) -> MemberLookupOutcome:
                return MemberLookupOutcome(
                    status=MemberLookupStatus.FOUND,
                    member=MemberDetails(
                        user_id=user_id,
                        username="Wick",
                        display_name="Wick",
                        is_bot=True,
                        role_ids=(WATCHED_SERVER,),
                        role_names=(),
                        joined_at=None,
                    ),
                )

            async def query_members_with_presences(
                self, _server_id: str, user_ids: list[str]
            ) -> dict[str, Any]:
                from community_watcher.gateway import PresenceState

                return {uid: PresenceState.ONLINE for uid in user_ids}

            async def send_dm(
                self, user_id: str, content: str, _allowed: dict[str, list[str]]
            ) -> None:
                dm_sent.append((user_id, content))
                dm_evt.set()

            async def retry_operator_lookup(self) -> None:
                lookup_retry_evt.set()

            async def start(self, _token: str) -> None:
                self._connected = True
                await self._on_ready_cb(self)
                await asyncio.wait_for(dm_evt.wait(), timeout=5.0)
                # Each completed poll gives a failed owner lookup another chance.
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(lookup_retry_evt.wait(), timeout=5.0)
                raise asyncio.CancelledError()

            async def close(self) -> None:
                return None

        created: list[_ZeroYamlClient] = []

        def _make_client(cfg: AppConfig, cb: Any) -> _ZeroYamlClient:
            c = _ZeroYamlClient(cfg, cb)
            created.append(c)
            return c

        data_dir = tmp_path / "run_data"
        code_r, _, err_r = await _run_cli_async(
            ["run", "--data-dir", str(data_dir)],
            env={"DISCORD_TOKEN": "FAKE_ZERO_YAML_RUN_TOKEN"},
            deps=cli.CliDeps(client_factory=_make_client),
        )
        assert code_r == 0, err_r
        assert len(dm_sent) == 1
        assert dm_sent[0][0] == owner_id
        assert "Watching 1 bots and 0 channels in 1 servers" in dm_sent[0][1]
        assert created and len(created[0].updated_configs) == 1
        assert lookup_retry_evt.is_set()

        # Persisted setup survives restart and is visible to `check --offline`.
        code_c, out_c, err_c = await _run_cli_async(
            ["check", "--offline", "--data-dir", str(data_dir)],
            env={"DISCORD_TOKEN": "FAKE_ZERO_YAML_RUN_TOKEN"},
        )
        assert code_c == 0, err_c
        assert "OK (offline): 1 server(s), 1 watched bot(s), 1 alert destination(s)." in out_c

    asyncio.run(_exercise_zero_yaml_run())


def test_zero_yaml_redacts_telegram_token_without_chat_id_and_secret_suffixes() -> None:
    from community_watcher.setup_state import zero_yaml_env_secrets

    tg_tok = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
    wh_url = "https://discord.com/api/webhooks/111111111111111111/SECRET_WEBHOOK_SUFFIX_999"
    env = {
        "DISCORD_TOKEN": "FAKE_ZERO_YAML_DISCORD_SECRET",
        "TELEGRAM_BOT_TOKEN": f"\ufeff{tg_tok}\r\n",
        "DISCORD_ALERT_WEBHOOK": wh_url,
    }
    secrets = zero_yaml_env_secrets(env)
    stream = io.StringIO()
    handler = cli.configure_logging(secrets=secrets, stream=stream)
    try:
        child = logging.getLogger("community_watcher.test_zero_yaml_redaction")
        child.error("full=%s", tg_tok)
        child.error("suffix=%s", "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890")
        child.error("wh_suffix=%s", "SECRET_WEBHOOK_SUFFIX_999")
        # Adding a newly registered secret at runtime updates the active filter.
        from community_watcher.delivery.outbox import SecretRedactingFilter

        for flt in handler.filters:
            if isinstance(flt, SecretRedactingFilter):
                flt.add_secrets(("RUNTIME_SECRET_TOKEN_XYZ",))
        child.error("runtime=%s", "RUNTIME_SECRET_TOKEN_XYZ")
    finally:
        logging.getLogger().removeHandler(handler)

    logged = stream.getvalue()
    assert tg_tok not in logged
    assert "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890" not in logged
    assert "SECRET_WEBHOOK_SUFFIX_999" not in logged
    assert "RUNTIME_SECRET_TOKEN_XYZ" not in logged
    assert logged.count("[REDACTED]") >= 4


def test_permissions_people_watch_only_asks_moderation_and_view_audit_log(tmp_path: Path) -> None:
    cfg_path = tmp_path / "people_only.yaml"
    cfg_path.write_text(
        "modules:\n"
        "  bot_watch: false\n"
        "  bot_added: false\n"
        "  channel_watch: false\n"
        "  people_watch: true\n"
        "servers:\n"
        '  - id: "111111111111111111"\n'
        '    people: ["777777777777777771"]\n',
        encoding="utf-8",
    )
    code, out, err = _run_cli(
        ["permissions", "--config", str(cfg_path), "--application-id", "123456789012345678"]
    )
    assert code == 0, err
    assert "Guilds" in out
    assert "Guild Moderation" in out
    assert "Guild Presences" not in out
    assert "Guild Messages" not in out
    assert "View Audit Log (128)" in out
    assert "View Channel" not in out
    assert "Read Message History" not in out
    assert "permissions=128" in out
    assert (
        "https://discord.com/oauth2/authorize"
        "?client_id=123456789012345678&scope=bot%20applications.commands&permissions=128" in out
    )


def test_check_people_watch_requires_view_audit_log(tmp_path: Path) -> None:
    async def _exercise() -> None:
        cfg_path = tmp_path / "people_check.yaml"
        cfg_path.write_text(
            "modules:\n"
            "  bot_watch: false\n"
            "  bot_added: false\n"
            "  channel_watch: false\n"
            "  people_watch: true\n"
            "servers:\n"
            '  - id: "111111111111111111"\n'
            '    people: ["777777777777777771"]\n'
            "alerts:\n"
            "  - type: discord_dm\n"
            '    users: ["333333333333333333"]\n',
            encoding="utf-8",
        )

        async def _fake_check(_cfg: AppConfig) -> LiveCheckReport:
            return LiveCheckReport(
                application_id="999999999999999999",
                presence_intent_enabled=False,
                guilds=(
                    GuildCheckInfo(
                        guild_id=WATCHED_SERVER,
                        name="Test Server",
                        present=True,
                        has_audit_log=False,
                        unreadable_channels=(),
                        watched_channel_count=0,
                    ),
                ),
                watched_bots=(),
                shared_guilds_by_user={},
            )

        code, out, err = await _run_cli_async(
            ["check", "--config", str(cfg_path)],
            env={"DISCORD_TOKEN": _DEFAULT_DISCORD_SECRET},
            deps=cli.CliDeps(live_checker=_fake_check),
        )
        assert code == EX_CONFIG
        assert "View Audit Log" in err
        assert _DEFAULT_DISCORD_SECRET not in out + err

    asyncio.run(_exercise())

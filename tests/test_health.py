"""Tests for watcher health: startup notice, heartbeat, fatal crash-loop guard, and warnings."""

from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import logging
import socket
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp import web

from community_watcher.alerts.model import Alert
from community_watcher.config import (
    AppConfig,
    BotWatchModuleConfig,
    ChannelWatchConfig,
    DiscordDmAlertConfig,
    DiscordWebhookAlertConfig,
    ModulesConfig,
    SecretStr,
    ServerConfig,
    Severity,
    SlackAlertConfig,
)
from community_watcher.core.channels import ChannelCounts
from community_watcher.core.incidents import (
    IncidentKey,
    IncidentKind,
    IncidentRecord,
    IncidentState,
    severity_for_kind,
)
from community_watcher.delivery.base import MAX_RESPONSE_BYTES
from community_watcher.health import (
    EX_CONFIG,
    HeartbeatPinger,
    build_startup_notice,
    collect_live_startup_warnings,
    collect_static_startup_warnings,
    fetch_discord_webhook_guild_id,
    handle_fatal_error,
    watcher_unhealthy_reason,
)
from community_watcher.store import Store, StoreError

UTC = dt.UTC
WATCHED_SERVER = "111111111111111111"
STAFF_SERVER = "222222222222222222"


async def _start_server(app: web.Application) -> tuple[web.AppRunner, str]:
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    site = web.SockSite(runner, sock)
    await site.start()
    return runner, f"http://127.0.0.1:{port}"


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_config(*, alerts: tuple[Any, ...]) -> AppConfig:
    return AppConfig(
        discord_token_env="DISCORD_TOKEN",
        discord_token=SecretStr("fake-token"),
        modules=ModulesConfig(
            bot_watch=BotWatchModuleConfig(enabled=True, offline=True),
            bot_added=True,
            channel_watch=True,
        ),
        servers=(
            ServerConfig(
                id=WATCHED_SERVER,
                bots=(),
                channels=ChannelWatchConfig(auto=True),
            ),
        ),
        alerts=alerts,
    )


def test_startup_notice_includes_counts_and_carried_over_incidents() -> None:
    empty = build_startup_notice(bot_count=3, channel_count=5, server_count=2)
    assert empty.severity is Severity.LOW
    assert empty.mention is False
    assert empty.title == "Watching 3 bots and 5 channels in 2 servers"

    with_carried = build_startup_notice(
        bot_count=3,
        channel_count=5,
        server_count=2,
        carried_over=("Carried over (open): bot_offline server=111 target=222",),
    )
    assert any("bot_offline" in line for line in with_carried.lines)


def test_heartbeat_url_validation_and_unconfigured_noop() -> None:
    for bad_url in [
        "http://hc-ping.com/SECRET_HB_BAD",
        "https://",
        "https://user:SECRET_HB_BAD@hc-ping.com/uuid",
        "https://hc-ping.com\\@evil.com/SECRET_HB_BAD",
        "https://hc-ping.com/SECRET_HB_BAD\nline2",
        "https://hc-ping.com:99999/SECRET_HB_BAD",
    ]:
        with pytest.raises(ValueError, match="https://") as exc_info:
            HeartbeatPinger(
                heartbeat_url=SecretStr(bad_url),
                all_destinations_failing=lambda: False,
            )
        assert "SECRET_HB_BAD" not in str(exc_info.value)

    async def _run_noop() -> None:
        pinger = HeartbeatPinger(heartbeat_url=None, all_destinations_failing=lambda: False)
        assert pinger.configured is False
        async with aiohttp.ClientSession() as session:
            assert await pinger.ping(session) is False

    asyncio.run(_run_noop())


def test_heartbeat_pings_stops_when_all_failing_and_never_leaks_secret_across_errors(
    caplog: Any,
) -> None:
    secret_tok = "SECRET_HEARTBEAT_UUID_999"

    async def _run() -> None:
        release = asyncio.Event()
        pings = 0
        redirect_target_hits = 0
        mode = "ok"

        async def handle_ping(request: web.Request) -> web.Response:
            nonlocal pings
            pings += 1
            if mode == "ok":
                return web.Response(status=200, text="OK")
            if mode == "big":
                return web.Response(status=200, body=b"X" * (MAX_RESPONSE_BYTES + 100_000))
            if mode == "500":
                return web.Response(status=500, text="err")
            if mode == "302":
                return web.Response(status=302, headers={"Location": "/redirected"})
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(release.wait(), timeout=5.0)
            return web.Response(status=200, text="late")

        async def handle_redirected(request: web.Request) -> web.Response:
            nonlocal redirect_target_hits
            redirect_target_hits += 1
            return web.Response(text="should not be reached")

        app = web.Application()
        app.router.add_get(f"/{secret_tok}", handle_ping)
        app.router.add_get("/redirected", handle_redirected)
        runner, base = await _start_server(app)

        all_failing = False
        try:
            # Embed the actual secret token in the endpoint URL sent to aiohttp!
            pinger = HeartbeatPinger(
                heartbeat_url=None,
                all_destinations_failing=lambda: all_failing,
                endpoint_override=f"{base}/{secret_tok}",
                timeout_seconds=5.0,
            )
            slow_pinger = HeartbeatPinger(
                heartbeat_url=None,
                all_destinations_failing=lambda: False,
                endpoint_override=f"{base}/{secret_tok}",
                timeout_seconds=0.1,
            )
            dead_port = _unused_port()
            dead_pinger = HeartbeatPinger(
                heartbeat_url=None,
                all_destinations_failing=lambda: False,
                endpoint_override=f"http://127.0.0.1:{dead_port}/{secret_tok}",
                timeout_seconds=0.2,
            )
            async with aiohttp.ClientSession() as session:
                assert await pinger.ping(session) is True
                assert pings == 1

                # Every destination failing -> MUST NOT ping!
                all_failing = True
                assert await pinger.ping(session) is False
                assert pings == 1

                # >1 MB response capped cleanly
                all_failing = False
                mode = "big"
                assert await pinger.ping(session) is True

                # 500 error -> logged without URL, returns False
                mode = "500"
                assert await pinger.ping(session) is False

                # 302 redirect -> NOT followed, returns False
                mode = "302"
                assert await pinger.ping(session) is False
                assert redirect_target_hits == 0

                # Timeout -> caught, logged without URL, returns False
                mode = "slow"
                assert await slow_pinger.ping(session) is False

                # Connection refused -> ClientConnectorError caught, logged without URL
                assert await dead_pinger.ping(session) is False
        finally:
            release.set()
            await runner.cleanup()

    with caplog.at_level(logging.DEBUG):
        asyncio.run(_run())
    health_records = [r for r in caplog.records if r.name == "community_watcher.health"]
    assert len(health_records) >= 4
    for rec in caplog.records:
        assert secret_tok not in rec.getMessage()


def test_heartbeat_skips_when_watcher_unhealthy_and_resumes_when_healthy(caplog: Any) -> None:
    async def _run() -> None:
        hits = 0

        async def handle_ping(request: web.Request) -> web.Response:
            nonlocal hits
            hits += 1
            return web.Response(text="ok")

        app = web.Application()
        app.router.add_get("/hb", handle_ping)
        runner, base = await _start_server(app)
        try:
            reason: str | None = "no_servers_watched"
            pinger = HeartbeatPinger(
                heartbeat_url=None,
                all_destinations_failing=lambda: False,
                endpoint_override=f"{base}/hb",
                unhealthy_reason=lambda: reason,
            )
            async with aiohttp.ClientSession() as session:
                assert await pinger.ping(session) is False
                assert hits == 0
                reason = None
                assert await pinger.ping(session) is True
                assert hits == 1
        finally:
            await runner.cleanup()

    with caplog.at_level(logging.WARNING):
        asyncio.run(_run())
    assert any(
        "heartbeat_skipped reason=no_servers_watched" in rec.getMessage() for rec in caplog.records
    )


def test_watcher_unhealthy_reason_covers_zero_servers_and_undeliverable_cant_check() -> None:
    def _record(
        kind: IncidentKind,
        severity: Severity,
        *,
        posted: bool = True,
        state: IncidentState = IncidentState.OPEN,
    ) -> IncidentRecord:
        return IncidentRecord(
            key=IncidentKey(kind, WATCHED_SERVER, WATCHED_SERVER),
            severity=severity,
            state=state,
            first_seen=0.0,
            posted=posted,
        )

    def accepts_all(_severity: Severity) -> bool:
        return True

    def accepts_high_only(severity: Severity) -> bool:
        return severity is Severity.HIGH

    def accepts_none(_severity: Severity) -> bool:
        return False

    assert (
        watcher_unhealthy_reason(
            watched_server_count=0,
            active_incidents=(),
            any_destination_accepts=accepts_all,
        )
        == "no_servers_watched"
    )
    cant_check = _record(IncidentKind.CANT_CHECK_SERVER, Severity.MEDIUM)
    assert (
        watcher_unhealthy_reason(
            watched_server_count=1,
            active_incidents=(cant_check,),
            any_destination_accepts=accepts_high_only,
        )
        == "cant_check_alert_undeliverable"
    )
    assert (
        watcher_unhealthy_reason(
            watched_server_count=1,
            active_incidents=(cant_check,),
            any_destination_accepts=accepts_all,
        )
        is None
    )
    pending = _record(IncidentKind.CANT_CHECK_SERVER, Severity.MEDIUM, posted=False)
    assert (
        watcher_unhealthy_reason(
            watched_server_count=1,
            active_incidents=(pending,),
            any_destination_accepts=accepts_none,
        )
        is None
    )
    clearing = _record(
        IncidentKind.CANT_CHECK_SERVER, Severity.MEDIUM, state=IncidentState.CLEARING
    )
    assert (
        watcher_unhealthy_reason(
            watched_server_count=1,
            active_incidents=(clearing,),
            any_destination_accepts=accepts_high_only,
        )
        == "cant_check_alert_undeliverable"
    )
    # Everything else is about the server, not the watcher: muting it must not look like a crash.
    for kind in set(IncidentKind) - {IncidentKind.CANT_CHECK_SERVER}:
        assert (
            watcher_unhealthy_reason(
                watched_server_count=1,
                active_incidents=(_record(kind, severity_for_kind(kind)),),
                any_destination_accepts=accepts_high_only,
            )
            is None
        ), kind


def test_fatal_crash_loop_posts_once_per_reason_per_24h_persists_and_rolls_back(
    tmp_path: Path,
) -> None:
    t0 = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
    db_path = tmp_path / "fatal.db"
    emitted: list[Alert] = []

    with Store(db_path) as store:
        # Naive datetime fails consistently with StoreError
        with pytest.raises(StoreError, match="timezone-aware"):
            handle_fatal_error(
                store=store,
                reason="token_rejected",
                message="bad",
                enqueue_alert=emitted.append,
                utc_now=dt.datetime(2026, 12, 7, 12, 0, 0),
            )

        # If enqueue_alert fails, meta writes roll back atomically!
        def fail_enqueue(_alert: Alert) -> None:
            raise RuntimeError("enqueue failed")

        with pytest.raises(RuntimeError, match="enqueue failed"):
            handle_fatal_error(
                store=store,
                reason="token_rejected",
                message="Discord rejected the bot token.",
                enqueue_alert=fail_enqueue,
                utc_now=t0,
            )
        assert store.get_meta("last_fatal:token_rejected") is None

        # 1st real occurrence -> posts HIGH (bypassing min_severity) and returns EX_CONFIG (78)
        posted1, code1 = handle_fatal_error(
            store=store,
            reason="token_rejected",
            message="Discord rejected the bot token.",
            enqueue_alert=emitted.append,
            utc_now=t0,
        )
        assert posted1 is True
        assert code1 == EX_CONFIG
        assert len(emitted) == 1
        assert emitted[0].severity is Severity.HIGH
        assert emitted[0].mention is True
        assert emitted[0].bypass_min_severity is True

    # Reopen SQLite from disk (simulated process crash-loop restart 1h later)
    with Store(db_path) as store:
        posted2, code2 = handle_fatal_error(
            store=store,
            reason="token_rejected",
            message="Discord rejected the bot token.",
            enqueue_alert=emitted.append,
            utc_now=t0 + dt.timedelta(hours=1),
        )
        assert posted2 is False
        assert code2 == EX_CONFIG
        assert len(emitted) == 1

        # 23h59m later -> still suppressed
        posted3, _ = handle_fatal_error(
            store=store,
            reason="token_rejected",
            message="Discord rejected the bot token.",
            enqueue_alert=emitted.append,
            utc_now=t0 + dt.timedelta(hours=23, minutes=59),
        )
        assert posted3 is False
        assert len(emitted) == 1

        # Different fatal reason -> posts immediately
        posted_diff, code_diff = handle_fatal_error(
            store=store,
            reason="privileged_intent_refused",
            message="Guild Presences intent is disabled.",
            enqueue_alert=emitted.append,
            utc_now=t0 + dt.timedelta(hours=2),
        )
        assert posted_diff is True
        assert code_diff == EX_CONFIG
        assert len(emitted) == 2

        # 24h later -> original reason posts again
        posted4, code4 = handle_fatal_error(
            store=store,
            reason="token_rejected",
            message="Discord rejected the bot token.",
            enqueue_alert=emitted.append,
            utc_now=t0 + dt.timedelta(hours=24),
        )
        assert posted4 is True
        assert code4 == EX_CONFIG
        assert len(emitted) == 3


def test_startup_warnings_positive_and_negative_cases() -> None:
    wh_cfg = DiscordWebhookAlertConfig(
        name="ops-wh",
        url_env="WH",
        webhook_url=SecretStr("https://discord.com/api/webhooks/123456789012345678/tok"),
        webhook_id="123456789012345678",
    )
    dm_cfg = DiscordDmAlertConfig(name="ops-dm", users=("301", "302", "303"))
    slack_cfg = SlackAlertConfig(
        name="staff-slack",
        webhook_env="SLACK",
        webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok"),
    )

    discord_only_cfg = _make_config(alerts=(wh_cfg, dm_cfg))
    assert any(
        w.code == "all_destinations_discord"
        for w in collect_static_startup_warnings(discord_only_cfg)
    )

    mixed_cfg = _make_config(alerts=(slack_cfg, wh_cfg, dm_cfg))
    assert collect_static_startup_warnings(mixed_cfg) == ()

    async def fake_wh_watched(_dest: DiscordWebhookAlertConfig) -> str | None:
        return WATCHED_SERVER

    async def fake_wh_staff(_dest: DiscordWebhookAlertConfig) -> str | None:
        return STAFF_SERVER

    async def fake_shared_guilds(user_id: str) -> set[str]:
        if user_id == "301":
            return {WATCHED_SERVER}
        if user_id == "303":
            return set()  # shares no servers at all -> warns!
        return {WATCHED_SERVER, STAFF_SERVER}  # shares unwatched server -> OK!

    live_warnings = asyncio.run(
        collect_live_startup_warnings(
            mixed_cfg,
            fetch_webhook_guild_id=fake_wh_watched,
            shared_guild_ids_for_user=fake_shared_guilds,
        )
    )
    codes = [w.code for w in live_warnings]
    assert "webhook_in_watched_server" in codes
    dm_msgs = [w.message for w in live_warnings if w.code == "dm_no_unwatched_shared_server"]
    assert len(dm_msgs) == 2
    assert any("301" in m for m in dm_msgs)
    assert any("303" in m for m in dm_msgs)
    assert not any("302" in m for m in dm_msgs)

    # Negative webhook check: webhook in unwatched STAFF_SERVER -> no webhook warning
    staff_warnings = asyncio.run(
        collect_live_startup_warnings(
            mixed_cfg,
            fetch_webhook_guild_id=fake_wh_staff,
            shared_guild_ids_for_user=fake_shared_guilds,
        )
    )
    assert not any(w.code == "webhook_in_watched_server" for w in staff_warnings)


def test_fetch_discord_webhook_guild_id_validation_errors_and_secret_safety(caplog: Any) -> None:
    secret_tok = "SECRET_WH_CHECK_TOKEN_888"

    async def _run() -> None:
        release = asyncio.Event()
        mode = "ok"
        redirect_hits = 0

        async def handle_get(request: web.Request) -> web.Response:
            if mode == "ok":
                return web.json_response({"id": "123456789012345678", "guild_id": WATCHED_SERVER})
            if mode == "bad_type":
                return web.json_response({"guild_id": {"unexpected": True}})
            if mode == "bad_json":
                return web.Response(text="not-json")
            if mode == "500":
                return web.Response(status=500, text="boom")
            if mode == "302":
                return web.Response(status=302, headers={"Location": "/redir"})
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(release.wait(), timeout=5.0)
            return web.json_response({"guild_id": WATCHED_SERVER})

        async def handle_redir(request: web.Request) -> web.Response:
            nonlocal redirect_hits
            redirect_hits += 1
            return web.json_response({"guild_id": WATCHED_SERVER})

        app = web.Application()
        app.router.add_get(f"/{secret_tok}", handle_get)
        app.router.add_get("/redir", handle_redir)
        runner, base = await _start_server(app)

        try:
            # Traversal/invalid URL without override is rejected without any network call
            bad_wh = DiscordWebhookAlertConfig(
                name="bad-wh",
                url_env="WH",
                webhook_url=SecretStr("https://discord.com/api/webhooks/../../users/@me"),
                webhook_id="123456789012345678",
            )
            wh_cfg = DiscordWebhookAlertConfig(
                name="ops-wh",
                url_env="WH",
                webhook_url=SecretStr(
                    f"https://discord.com/api/webhooks/123456789012345678/{secret_tok}"
                ),
                webhook_id="123456789012345678",
            )
            dead_port = _unused_port()
            async with aiohttp.ClientSession() as session:
                assert await fetch_discord_webhook_guild_id(bad_wh, session=session) is None

                ep = f"{base}/{secret_tok}"
                assert (
                    await fetch_discord_webhook_guild_id(
                        wh_cfg, session=session, endpoint_override=ep, timeout_seconds=5.0
                    )
                    == WATCHED_SERVER
                )

                for err_mode in ("bad_type", "bad_json", "500", "302", "slow"):
                    mode = err_mode
                    assert (
                        await fetch_discord_webhook_guild_id(
                            wh_cfg,
                            session=session,
                            endpoint_override=ep,
                            timeout_seconds=0.1 if err_mode == "slow" else 5.0,
                        )
                        is None
                    )
                assert redirect_hits == 0

                # Connection error with secret in endpoint URL
                assert (
                    await fetch_discord_webhook_guild_id(
                        wh_cfg,
                        session=session,
                        endpoint_override=f"http://127.0.0.1:{dead_port}/{secret_tok}",
                        timeout_seconds=0.2,
                    )
                    is None
                )
        finally:
            release.set()
            await runner.cleanup()

    with caplog.at_level(logging.DEBUG):
        asyncio.run(_run())
    health_records = [r for r in caplog.records if r.name == "community_watcher.health"]
    assert len(health_records) >= 4
    for rec in caplog.records:
        assert secret_tok not in rec.getMessage()


def test_static_startup_warnings_cover_missing_destinations_and_half_telegram() -> None:
    cfg = _make_config(alerts=())
    codes = {w.code for w in collect_static_startup_warnings(cfg)}
    assert "no_alert_destinations" in codes

    half = collect_static_startup_warnings(
        cfg, env={"TELEGRAM_BOT_TOKEN": "123:abc", "TELEGRAM_CHAT_ID": ""}
    )
    assert any(
        w.code == "telegram_half_configured" and "TELEGRAM_CHAT_ID" in w.message for w in half
    )
    half2 = collect_static_startup_warnings(cfg, env={"TELEGRAM_CHAT_ID": "-1001"})
    assert any(
        w.code == "telegram_half_configured" and "TELEGRAM_BOT_TOKEN" in w.message for w in half2
    )


def test_saved_telegram_chat_without_token_warns_and_mentions_in_setup_reply(
    tmp_path: Path,
) -> None:
    from community_watcher.setup_state import SetupController, load_zero_yaml_config

    env = {"DISCORD_TOKEN": "FAKE_DISCORD_TOKEN_ONLY"}
    with Store(tmp_path / "saved_telegram.db") as store:
        ctrl = SetupController(store=store, env=env)
        _, reply = ctrl.update_alert_options(telegram_chat_id="-1009876543210")
        assert "TELEGRAM_BOT_TOKEN" in reply
        assert "not set" in reply

        cfg = load_zero_yaml_config(env=env, store=store)
        warnings = collect_static_startup_warnings(cfg, env=env)
        assert any(
            w.code == "telegram_half_configured" and "TELEGRAM_BOT_TOKEN" in w.message
            for w in warnings
        )


def test_startup_notice_lists_channels_that_are_not_watched() -> None:
    gaps = ChannelCounts(readable=5, unreadable=2, hidden_unknown=4).gaps()
    notice = build_startup_notice(
        bot_count=0, channel_count=5, server_count=1, carried_over=("Carried",), channel_gaps=gaps
    )
    assert notice.lines[0] == "Channels that should be watched but can't be read: 2."
    assert notice.lines[1].startswith("Channels hidden from the watcher: 4.")
    assert notice.lines[-1] == "Carried"
    assert ChannelCounts(readable=5).gaps() == ()

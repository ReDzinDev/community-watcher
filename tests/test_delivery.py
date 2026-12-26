"""Tests for persisted outbox, independent destination workers, failure handling, and secrets."""

from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import logging
import socket
import sqlite3
import sys
from pathlib import Path
from typing import Any, cast

import aiohttp
import pytest
from aiohttp import web

from community_watcher.alerts.model import Alert
from community_watcher.config import (
    DiscordDmAlertConfig,
    DiscordWebhookAlertConfig,
    SecretStr,
    Severity,
    SlackAlertConfig,
    TelegramAlertConfig,
    load_config_from_text,
)
from community_watcher.delivery import outbox
from community_watcher.delivery.base import (
    MAX_RESPONSE_BYTES,
    Delivered,
    DeliveryOutcome,
    PartialRetry,
    RateLimited,
    Refused,
    TransientError,
    parse_retry_after,
    read_capped,
)
from community_watcher.delivery.discord_dm import DiscordDmSender, DmSendError
from community_watcher.delivery.discord_webhook import DiscordWebhookSender
from community_watcher.delivery.outbox import (
    DeliveryManager,
    SecretRedactingFilter,
    compute_backoff_seconds,
)
from community_watcher.delivery.slack import SlackSender
from community_watcher.delivery.telegram import (
    TelegramSender,
    sanitize_telegram_description,
    validate_telegram_token,
)
from community_watcher.store import Store

UTC = dt.UTC


def _dest_failing(mgr: DeliveryManager, name: str) -> bool:
    return bool(cast(Any, mgr)._states[name].failing)


async def _start_server(app: web.Application) -> tuple[web.AppRunner, str]:
    runner = web.AppRunner(app)
    await runner.setup()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    site = web.SockSite(runner, sock)
    await site.start()
    return runner, f"http://127.0.0.1:{port}"


def test_destinations_are_independent_slow_telegram_does_not_delay_slack(tmp_path: Path) -> None:
    async def _run() -> None:
        slack_received = asyncio.Event()
        release_telegram = asyncio.Event()
        slack_bodies: list[dict[str, Any]] = []
        tg_bodies: list[dict[str, Any]] = []

        async def handle_slack(request: web.Request) -> web.Response:
            slack_bodies.append(await request.json())
            slack_received.set()
            return web.Response(text="ok")

        async def handle_tg(request: web.Request) -> web.Response:
            await release_telegram.wait()
            tg_bodies.append(await request.json())
            return web.json_response({"ok": True, "result": {"message_id": 1}})

        app = web.Application()
        app.router.add_post("/slack", handle_slack)
        app.router.add_post("/bot{token}/sendMessage", handle_tg)
        runner, base = await _start_server(app)

        try:
            slack_cfg = SlackAlertConfig(
                name="staff-slack",
                webhook_env="SLACK",
                webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/SecretSlack1"),
            )
            tg_cfg = TelegramAlertConfig(
                name="staff-tg",
                token_env="TG",
                token=SecretStr("123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234"),
                chat_id="-100123",
            )
            with Store(tmp_path / "outbox.db") as store:
                mgr = DeliveryManager(
                    store=store,
                    destinations=(slack_cfg, tg_cfg),
                    senders={
                        "staff-slack": SlackSender(slack_cfg, endpoint_override=f"{base}/slack"),
                        "staff-tg": TelegramSender(tg_cfg, api_base=base),
                    },
                )
                await mgr.start()
                try:
                    mgr.enqueue(
                        Alert(severity=Severity.HIGH, title="Bot kicked", lines=("Details",))
                    )
                    await asyncio.wait_for(slack_received.wait(), timeout=2.0)
                    assert len(slack_bodies) == 1
                    assert len(tg_bodies) == 0

                    release_telegram.set()
                    await mgr.wait_until_drained(timeout=2.0)
                    assert len(tg_bodies) == 1
                    assert tg_bodies[0]["disable_web_page_preview"] is True
                    assert tg_bodies[0]["disable_notification"] is False
                finally:
                    await mgr.stop()
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_telegram_parse_entities_fallback_migrate_and_429_retry(tmp_path: Path) -> None:
    async def _run() -> None:
        tg_calls: list[dict[str, Any]] = []
        slack_calls: list[dict[str, Any]] = []
        call_num = 0

        async def handle_tg(request: web.Request) -> web.Response:
            nonlocal call_num
            call_num += 1
            body = await request.json()
            tg_calls.append(body)

            if call_num == 1:
                return web.json_response(
                    {
                        "ok": False,
                        "description": "Too Many Requests",
                        "parameters": {"retry_after": 0.05},
                    },
                    status=429,
                )
            if call_num == 2:
                return web.json_response(
                    {"ok": False, "description": "Bad Request: can't parse entities at byte 10"},
                    status=400,
                )
            if call_num == 3:
                assert "parse_mode" not in body
                return web.json_response({"ok": True, "result": {"message_id": 10}})
            if call_num == 4:
                return web.json_response(
                    {
                        "ok": False,
                        "description": "Bad Request: group chat was upgraded to a supergroup chat",
                        "parameters": {"migrate_to_chat_id": -100999888777},
                    },
                    status=400,
                )
            assert str(body["chat_id"]) == "-100999888777"
            return web.json_response({"ok": True, "result": {"message_id": 11}})

        async def handle_slack(request: web.Request) -> web.Response:
            slack_calls.append(await request.json())
            return web.Response(text="ok")

        app = web.Application()
        app.router.add_post("/bot{token}/sendMessage", handle_tg)
        app.router.add_post("/slack", handle_slack)
        runner, base = await _start_server(app)

        try:
            slack_cfg = SlackAlertConfig(
                name="slack",
                webhook_env="SLACK",
                webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok"),
                min_severity=Severity.HIGH,
            )
            tg_cfg = TelegramAlertConfig(
                name="tg",
                token_env="TG",
                token=SecretStr("123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234"),
                chat_id="-100111",
            )
            with Store(tmp_path / "tg.db") as store:
                mgr = DeliveryManager(
                    store=store,
                    destinations=(slack_cfg, tg_cfg),
                    senders={
                        "slack": SlackSender(slack_cfg, endpoint_override=f"{base}/slack"),
                        "tg": TelegramSender(tg_cfg, api_base=base),
                    },
                )
                await mgr.start()
                try:
                    mgr.enqueue(Alert(severity=Severity.LOW, title="Startup", lines=("Low",)))
                    mgr.enqueue(Alert(severity=Severity.MEDIUM, title="Alert 2", lines=("Body 2",)))
                    await mgr.wait_until_drained(timeout=3.0)
                    # First alert was LOW -> disable_notification must be True
                    assert tg_calls[0]["disable_notification"] is True
                    # Second alert was MEDIUM -> disable_notification must be False
                    assert tg_calls[3]["disable_notification"] is False
                    # Migration MEDIUM notice MUST bypass min_severity=HIGH on Slack too!
                    assert any("-100999888777" in str(c.get("text", "")) for c in slack_calls)
                    assert any("-100999888777" in str(c.get("text", "")) for c in tg_calls)
                finally:
                    await mgr.stop()
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_telegram_parse_entities_retries_at_most_once_and_rejects_zero_migration() -> None:
    async def _run() -> None:
        calls = 0

        async def handle_parse_loop(request: web.Request) -> web.Response:
            nonlocal calls
            calls += 1
            return web.json_response(
                {"ok": False, "description": "Bad Request: can't parse entities"},
                status=400,
            )

        async def handle_zero_mig(request: web.Request) -> web.Response:
            return web.json_response(
                {
                    "ok": False,
                    "description": "Bad Request: invalid migrate",
                    "parameters": {"migrate_to_chat_id": 0},
                },
                status=400,
            )

        app = web.Application()
        app.router.add_post("/loop/bot{token}/sendMessage", handle_parse_loop)
        app.router.add_post("/zero/bot{token}/sendMessage", handle_zero_mig)
        runner, base = await _start_server(app)
        try:
            tg_cfg = TelegramAlertConfig(
                name="tg",
                token_env="TG",
                token=SecretStr("123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234"),
                chat_id="-100111",
            )
            async with aiohttp.ClientSession() as session:
                s1 = TelegramSender(tg_cfg, api_base=f"{base}/loop")
                out1 = await s1.send('{"html":"<b>x</b>","plain":"x"}', session=session)
                assert isinstance(out1, Refused)
                assert calls == 2  # initial HTML + 1 plain-text retry, then refused

                s2 = TelegramSender(tg_cfg, api_base=f"{base}/zero")
                out2 = await s2.send('{"html":"x","plain":"x"}', session=session)
                assert isinstance(out2, Refused)
                assert cast(Any, s2)._chat_id == "-100111"
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_telegram_bad_token_disables_telegram_alerts_others_and_never_leaks_secret(
    tmp_path: Path, caplog: Any
) -> None:
    bad_token_raw = "\ufeffbad-tg-token\nSUPER_SECRET_TG_TOKEN_999\r\n"
    assert validate_telegram_token(bad_token_raw) is None

    async def _run() -> None:
        slack_calls: list[dict[str, Any]] = []

        async def handle_slack(request: web.Request) -> web.Response:
            slack_calls.append(await request.json())
            return web.Response(text="ok")

        app = web.Application()
        app.router.add_post("/slack", handle_slack)
        runner, base = await _start_server(app)
        try:
            slack_cfg = SlackAlertConfig(
                name="slack",
                webhook_env="SLACK",
                webhook_url=SecretStr(
                    "https://hooks.slack.com/services/T1/B1/SUPER_SECRET_SLACK_999",
                    raw="\ufeffhttps://hooks.slack.com/services/T1/B1/SUPER_SECRET_SLACK_999\n",
                ),
                min_severity=Severity.HIGH,
            )
            tg_cfg = TelegramAlertConfig(
                name="tg",
                token_env="TG",
                token=SecretStr(bad_token_raw.strip(" \t\r\n\ufeff"), raw=bad_token_raw),
                chat_id="-100111",
            )
            with Store(tmp_path / "badtg.db") as store:
                mgr = DeliveryManager(
                    store=store,
                    destinations=(slack_cfg, tg_cfg),
                    senders={
                        "slack": SlackSender(slack_cfg, endpoint_override=f"{base}/slack"),
                        "tg": TelegramSender(tg_cfg, api_base=base),
                    },
                )
                await mgr.start()
                try:
                    await mgr.wait_until_drained(timeout=2.0)
                    assert len(slack_calls) == 1
                    text = str(slack_calls[0]["text"])
                    assert "Telegram destination not started" in text
                    assert "SUPER_SECRET_TG_TOKEN_999" not in text
                    assert "SUPER_SECRET_SLACK_999" not in text
                finally:
                    await mgr.stop()
        finally:
            await runner.cleanup()

    with caplog.at_level(logging.DEBUG):
        asyncio.run(_run())
    for rec in caplog.records:
        assert "SUPER_SECRET_TG_TOKEN_999" not in rec.getMessage()
        assert "SUPER_SECRET_SLACK_999" not in rec.getMessage()


def test_refusal_50007_partial_retry_and_recovery(tmp_path: Path, caplog: Any) -> None:
    secret_wh = "\ufeffhttps://discord.com/api/webhooks/123456789012345678/SECRET_WH_BOM_NL\r\n"

    async def _run() -> None:
        slack_texts: list[str] = []
        wh_status = 403

        async def handle_slack(request: web.Request) -> web.Response:
            body = await request.json()
            slack_texts.append(str(body["text"]))
            return web.Response(text="ok")

        async def handle_wh(request: web.Request) -> web.Response:
            return web.Response(status=wh_status, text="forbidden" if wh_status == 403 else "")

        app = web.Application()
        app.router.add_post("/slack", handle_slack)
        app.router.add_post("/wh", handle_wh)
        runner, base = await _start_server(app)

        dm_fail_301 = True
        dm_rate_limit_302_once = True
        dm_delivered: list[tuple[str, str]] = []

        async def fake_dm_send(
            user_id: str, content: str, allowed_mentions: dict[str, list[str]]
        ) -> None:
            nonlocal dm_rate_limit_302_once
            if dm_fail_301 and user_id == "301":
                raise DmSendError(status=403, error_code=50007)
            if dm_rate_limit_302_once and user_id == "302":
                dm_rate_limit_302_once = False
                raise DmSendError(status=429, retry_after=0.05)
            dm_delivered.append((user_id, content))

        try:
            slack_cfg = SlackAlertConfig(
                name="slack",
                webhook_env="SLACK",
                webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/SECRET_SLACK_2"),
                min_severity=Severity.HIGH,
            )
            wh_cfg = DiscordWebhookAlertConfig(
                name="ops-webhook",
                url_env="WH",
                webhook_url=SecretStr(secret_wh.strip(" \t\r\n\ufeff"), raw=secret_wh),
                webhook_id="123456789012345678",
            )
            dm_cfg = DiscordDmAlertConfig(name="ops-dm", users=("301", "302"))

            with Store(tmp_path / "fail.db") as store:
                mgr = DeliveryManager(
                    store=store,
                    destinations=(slack_cfg, wh_cfg, dm_cfg),
                    senders={
                        "slack": SlackSender(slack_cfg, endpoint_override=f"{base}/slack"),
                        "ops-webhook": DiscordWebhookSender(wh_cfg, endpoint_override=f"{base}/wh"),
                        "ops-dm": DiscordDmSender(dm_cfg, transport=fake_dm_send),
                    },
                )
                await mgr.start()
                try:
                    # 1. ops-webhook returns 403 (refused once, NOT retried);
                    #    ops-dm: 301 hits 50007, 302 hits 429 then succeeds on retry.
                    #    Because 301 was refused on that batch, ops-dm MUST stay failing (no false
                    #    recovery!) while 302 receives the alert.
                    mgr.enqueue(Alert(severity=Severity.HIGH, title="Incident 1", lines=("Line",)))
                    await mgr.wait_until_drained(timeout=3.0)
                    assert all(uid == "302" for uid, _ in dm_delivered)
                    assert any("Incident 1" in txt for _, txt in dm_delivered)
                    assert any("Can't deliver to ops-webhook" in t for t in slack_texts)
                    assert any("Can't deliver to ops-dm" in t for t in slack_texts)
                    assert not any("ops-dm is delivering again" in t for t in slack_texts)
                    assert _dest_failing(mgr, "ops-dm") is True

                    # 2. Both recover cleanly -> "is delivering again" posted once each!
                    wh_status = 204
                    dm_fail_301 = False
                    mgr.enqueue(Alert(severity=Severity.HIGH, title="Incident 2", lines=("Line",)))
                    await mgr.wait_until_drained(timeout=3.0)
                    assert any("ops-webhook is delivering again" in t for t in slack_texts)
                    assert any("ops-dm is delivering again" in t for t in slack_texts)
                    assert mgr.all_destinations_failing() is False
                finally:
                    await mgr.stop()
        finally:
            await runner.cleanup()

    with caplog.at_level(logging.DEBUG):
        asyncio.run(_run())
    for rec in caplog.records:
        assert "SECRET_WH_BOM_NL" not in rec.getMessage()
        assert "SECRET_SLACK_2" not in rec.getMessage()


def test_destination_accepts_severity_respects_min_severity_and_enabled_sender(
    tmp_path: Path,
) -> None:
    slack_high = SlackAlertConfig(
        name="high-slack",
        webhook_env="SLACK",
        webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok"),
        min_severity=Severity.HIGH,
    )
    bad_tg = TelegramAlertConfig(
        name="bad-tg",
        token_env="TG",
        token=SecretStr("not-a-valid-token"),
        chat_id="-100111",
    )
    with Store(tmp_path / "accepts.db") as store:
        mgr = DeliveryManager(store=store, destinations=(slack_high,))
        assert mgr.any_destination_accepts(Severity.HIGH) is True
        assert mgr.any_destination_accepts(Severity.MEDIUM) is False

        # The disabled Telegram sender does not count even though its min_severity is LOW.
        mgr_with_disabled = DeliveryManager(store=store, destinations=(slack_high, bad_tg))
        assert mgr_with_disabled.any_destination_accepts(Severity.MEDIUM) is False

        empty = DeliveryManager(store=store, destinations=())
        assert empty.any_destination_accepts(Severity.HIGH) is False


def _meta_rows(store: Store) -> list[tuple[str, str]]:
    """Every meta row but `delivery_targets`, which is always there once a manager was built."""
    rows = cast(Any, store)._conn.execute(
        "SELECT key, value FROM meta WHERE key != 'delivery_targets' ORDER BY key ASC"
    )
    return [(str(row[0]), str(row[1])) for row in rows]


def test_refused_destination_stays_failing_after_restart_until_first_success(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        class _RefusingSender:
            name = "slack"
            is_enabled = True
            startup_disabled_reason = None

            async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> Any:
                _ = (payload_json, session)
                return Refused(error_type="HttpRefused", status=403)

        class _DeliveringSender:
            name = "slack"
            is_enabled = True
            startup_disabled_reason = None

            async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> Any:
                _ = (payload_json, session)
                return Delivered()

        secret_url = "https://hooks.slack.com/services/T1/B1/SECRET_META_FAILURE_TOKEN"
        slack_cfg = SlackAlertConfig(
            name="slack",
            webhook_env="SLACK",
            webhook_url=SecretStr(secret_url),
            min_severity=Severity.MEDIUM,
        )
        db_path = tmp_path / "restart_refused.db"
        with Store(db_path) as store:
            dm1 = DeliveryManager(
                store=store,
                destinations=(slack_cfg,),
                senders={"slack": _RefusingSender()},
            )
            await dm1.start()
            try:
                dm1.enqueue(Alert(severity=Severity.HIGH, title="Refused", lines=("x",)))
                await dm1.wait_until_drained(timeout=3.0)
                assert dm1.all_destinations_failing() is True
                rows = _meta_rows(store)
                assert [k for k, _ in rows if k != "schema_version"] != []
                for key, value in rows:
                    assert "SECRET_META_FAILURE_TOKEN" not in key
                    assert "SECRET_META_FAILURE_TOKEN" not in value
                    assert "hooks.slack.com" not in value
            finally:
                await dm1.stop()

        with Store(db_path) as store:
            dm2 = DeliveryManager(
                store=store,
                destinations=(slack_cfg,),
                senders={"slack": _RefusingSender()},
            )
            assert dm2.all_destinations_failing() is True
            await dm2.start()
            try:
                assert dm2.all_destinations_failing() is True
            finally:
                await dm2.stop()

        with Store(db_path) as store:
            dm3 = DeliveryManager(
                store=store,
                destinations=(slack_cfg,),
                senders={"slack": _DeliveringSender()},
            )
            assert dm3.all_destinations_failing() is True
            await dm3.start()
            try:
                dm3.enqueue(Alert(severity=Severity.HIGH, title="Recovered", lines=("x",)))
                await dm3.wait_until_drained(timeout=3.0)
                assert dm3.all_destinations_failing() is False
                assert _meta_rows(store) == [("schema_version", "1")]
            finally:
                await dm3.stop()

    asyncio.run(_run())


def test_refused_destination_failure_marker_after_config_change(tmp_path: Path) -> None:
    async def _run() -> None:
        class _RefusingSender:
            name = "slack"
            is_enabled = True
            startup_disabled_reason = None

            async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> Any:
                _ = (payload_json, session)
                return Refused(error_type="HttpRefused", status=403)

        class _DeliveringSender:
            name = "slack"
            is_enabled = True
            startup_disabled_reason = None

            async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> Any:
                _ = (payload_json, session)
                return Delivered()

        original_cfg = SlackAlertConfig(
            name="slack",
            webhook_env="SLACK",
            webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/OLD_URL_TOKEN"),
            min_severity=Severity.LOW,
        )
        changed_cfg = SlackAlertConfig(
            name="slack",
            webhook_env="SLACK",
            webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/NEW_URL_TOKEN"),
            min_severity=Severity.HIGH,
        )
        db_runtime = tmp_path / "changed_runtime.db"
        with Store(db_runtime) as store:
            dm = DeliveryManager(
                store=store,
                destinations=(original_cfg,),
                senders={"slack": _RefusingSender()},
            )
            await dm.start()
            try:
                dm.enqueue(Alert(severity=Severity.HIGH, title="Refused", lines=("x",)))
                await dm.wait_until_drained(timeout=3.0)
                assert dm.all_destinations_failing() is True
                await dm.update_destinations((changed_cfg,), allowed_status_urls=())
                assert dm.all_destinations_failing() is False
                assert _meta_rows(store) == [("schema_version", "1")]
            finally:
                await dm.stop()

        # Across a restart a changed destination stays failing until something is delivered:
        # the marker holds names only, and a new URL is not proof that it works.
        db_restart = tmp_path / "changed_restart.db"
        with Store(db_restart) as store:
            first = DeliveryManager(
                store=store,
                destinations=(original_cfg,),
                senders={"slack": _RefusingSender()},
            )
            await first.start()
            try:
                first.enqueue(Alert(severity=Severity.HIGH, title="Refused", lines=("x",)))
                await first.wait_until_drained(timeout=3.0)
                assert first.all_destinations_failing() is True
                assert ("delivery_failing", '["slack"]') in _meta_rows(store)
            finally:
                await first.stop()

        with Store(db_restart) as store:
            dm_restart = DeliveryManager(
                store=store,
                destinations=(changed_cfg,),
                senders={"slack": _DeliveringSender()},
            )
            assert dm_restart.all_destinations_failing() is True
            await dm_restart.start()
            try:
                dm_restart.enqueue(Alert(severity=Severity.HIGH, title="Works", lines=("x",)))
                await dm_restart.wait_until_drained(timeout=3.0)
                assert dm_restart.all_destinations_failing() is False
                assert _meta_rows(store) == [("schema_version", "1")]
            finally:
                await dm_restart.stop()

        # A destination that no longer exists leaves nothing behind, nor does an unreadable marker.
        for stale in ('["gone"]', "not json", '{"slack": 1}'):
            with Store(db_restart) as store:
                store.set_meta("delivery_failing", stale)
                dm_stale = DeliveryManager(
                    store=store,
                    destinations=(changed_cfg,),
                    senders={"slack": _DeliveringSender()},
                )
                assert dm_stale.all_destinations_failing() is False
                assert _meta_rows(store) == [("schema_version", "1")]

    asyncio.run(_run())


def test_http_safety_redirect_refused_4xx_not_retried_1mb_cap_timeout_and_all_failing(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        release = asyncio.Event()
        redirect_target_hits = 0
        fourxx_hits = 0

        async def handle_redirect(request: web.Request) -> web.Response:
            return web.Response(status=302, headers={"Location": "/redirected"})

        async def handle_redirected(request: web.Request) -> web.Response:
            nonlocal redirect_target_hits
            redirect_target_hits += 1
            return web.Response(text="should never be reached")

        async def handle_400(request: web.Request) -> web.Response:
            nonlocal fourxx_hits
            fourxx_hits += 1
            return web.Response(status=400, text="bad request")

        async def handle_big(request: web.Request) -> web.Response:
            return web.Response(body=b"A" * (MAX_RESPONSE_BYTES + 200_000))

        async def handle_slow(request: web.Request) -> web.Response:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(release.wait(), timeout=5.0)
            return web.Response(text="too slow")

        app = web.Application()
        app.router.add_post("/redir", handle_redirect)
        app.router.add_post("/redirected", handle_redirected)
        app.router.add_get("/redirected", handle_redirected)
        app.router.add_post("/bad", handle_400)
        app.router.add_get("/big", handle_big)
        app.router.add_post("/slow", handle_slow)
        runner, base = await _start_server(app)

        try:
            slack_cfg = SlackAlertConfig(
                name="slack",
                webhook_env="SLACK",
                webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok"),
            )
            async with aiohttp.ClientSession() as session:
                # 1. Redirect is NOT followed and refused immediately as HttpRedirect
                redir_sender = SlackSender(slack_cfg, endpoint_override=f"{base}/redir")
                out_redir = await redir_sender.send('{"text":"hi"}', session=session)
                assert isinstance(out_redir, Refused)
                assert out_redir.error_type == "HttpRedirect"
                assert redirect_target_hits == 0

                # 2. 1 MB response cap stops strictly at MAX_RESPONSE_BYTES
                async with session.get(f"{base}/big") as resp:
                    capped = await read_capped(resp)
                    assert len(capped) == MAX_RESPONSE_BYTES

                # 3. Timeout yields TransientError
                slow_sender = SlackSender(
                    slack_cfg, endpoint_override=f"{base}/slow", timeout_seconds=0.05
                )
                out_timeout = await slow_sender.send('{"text":"hi"}', session=session)
                assert isinstance(out_timeout, TransientError)

            # 4. Non-429 4xx never retried (hits == 1) and all_destinations_failing() is True
            with Store(tmp_path / "allfail.db") as store:
                mgr = DeliveryManager(
                    store=store,
                    destinations=(slack_cfg,),
                    senders={"slack": SlackSender(slack_cfg, endpoint_override=f"{base}/bad")},
                )
                await mgr.start()
                try:
                    mgr.enqueue(Alert(severity=Severity.HIGH, title="Fail", lines=("x",)))
                    await mgr.wait_until_drained(timeout=2.0)
                    assert fourxx_hits == 1
                    assert mgr.all_destinations_failing() is True
                finally:
                    await mgr.stop()
        finally:
            release.set()
            await runner.cleanup()

    asyncio.run(_run())


def test_15m_stall_backoff_schedule_and_worker_exception_resilience(tmp_path: Path) -> None:
    assert [compute_backoff_seconds(i) for i in range(8)] == [
        5.0,
        10.0,
        20.0,
        40.0,
        80.0,
        160.0,
        300.0,
        300.0,
    ]
    assert parse_retry_after("7.5", float("nan")) == 7.5

    async def _run() -> None:
        slack_texts: list[str] = []

        async def handle_slack(request: web.Request) -> web.Response:
            body = await request.json()
            slack_texts.append(str(body["text"]))
            return web.Response(text="ok")

        async def handle_down(request: web.Request) -> web.Response:
            return web.Response(status=503, text="down")

        app = web.Application()
        app.router.add_post("/slack", handle_slack)
        app.router.add_post("/down", handle_down)
        runner, base = await _start_server(app)

        now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
        try:
            slack_cfg = SlackAlertConfig(
                name="slack",
                webhook_env="SLACK",
                webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok"),
            )
            wh_cfg = DiscordWebhookAlertConfig(
                name="down-wh",
                url_env="WH",
                webhook_url=SecretStr("https://discord.com/api/webhooks/123456789012345678/tok"),
                webhook_id="123456789012345678",
            )
            with Store(tmp_path / "stall.db") as store:
                row_id = store.enqueue_outbox(
                    "down-wh",
                    '{"content":"stuck","allowed_mentions":{"parse":[],"roles":[],"users":[]}}',
                    created_at=now - dt.timedelta(minutes=16),
                    next_attempt_at=now - dt.timedelta(seconds=1),
                )
                mgr = DeliveryManager(
                    store=store,
                    destinations=(slack_cfg, wh_cfg),
                    senders={
                        "slack": SlackSender(slack_cfg, endpoint_override=f"{base}/slack"),
                        "down-wh": DiscordWebhookSender(wh_cfg, endpoint_override=f"{base}/down"),
                    },
                    clock=lambda: now,
                )
                await mgr.start()
                try:
                    await asyncio.sleep(0.25)
                    assert any("Can't deliver to down-wh" in t for t in slack_texts)
                    assert _dest_failing(mgr, "down-wh") is True
                    row = store.peek_oldest_outbox("down-wh")
                    assert row is not None
                    assert row.id == row_id
                    assert row.attempts == 1
                    assert row.next_attempt_at == now + dt.timedelta(seconds=5)
                finally:
                    await mgr.stop()
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_secret_redacting_filter_scrubs_exc_info_repr_and_telegram_description() -> None:
    raw = "\ufeffhttps://discord.com/api/webhooks/123456789012345678/SecretTok\r\n"
    sec = SecretStr(raw.strip(" \t\r\n\ufeff"), raw=raw)
    filt = SecretRedactingFilter(sec.raw_variants())

    # 1. Plain & %r formatted multiline secret in message
    rec1 = logging.LogRecord("test", logging.ERROR, "x.py", 1, "raw=%r", (raw,), None)
    assert filt.filter(rec1) is True
    assert "SecretTok" not in rec1.getMessage()

    # 2. exc_info=True containing secret
    try:
        raise RuntimeError(f"boom calling {raw}")
    except RuntimeError:
        exc_info = sys.exc_info()
    rec2 = logging.LogRecord("test", logging.ERROR, "x.py", 1, "failed", (), exc_info)
    assert filt.filter(rec2) is True
    assert rec2.exc_info is None
    assert rec2.exc_text is not None
    assert "SecretTok" not in rec2.exc_text
    assert "[REDACTED]" in rec2.exc_text

    # 3. Telegram sanitize_telegram_description scrubs exact, URL-encoded, and secret-part tokens
    tg_tok = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234"
    desc = sanitize_telegram_description(
        {
            "description": (
                f"err 123456789%3AABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234 "
                f"and ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234 and {tg_tok}"
            )
        },
        tg_tok,
    )
    assert "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234" not in desc
    assert "[REDACTED]" in desc


def test_worker_catches_unexpected_sender_exception_without_leaking_text(
    tmp_path: Path, caplog: Any
) -> None:
    class _CrashingSender:
        name = "slack"
        is_enabled = True
        startup_disabled_reason = None

        def __init__(self) -> None:
            self.calls = 0

        async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> Any:
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("INTERNAL_SECRET_CRASH_PAYLOAD_777")
            return Delivered()

    async def _run() -> None:
        now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
        slack_cfg = SlackAlertConfig(
            name="slack",
            webhook_env="SLACK",
            webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok"),
        )
        sender = _CrashingSender()
        with Store(tmp_path / "crash.db") as store:
            mgr = DeliveryManager(
                store=store,
                destinations=(slack_cfg,),
                senders={"slack": sender},
                clock=lambda: now,
            )
            await mgr.start()
            try:
                mgr.enqueue(Alert(severity=Severity.HIGH, title="Crash test", lines=("x",)))
                await asyncio.sleep(0.15)
                assert sender.calls == 1
                row = store.peek_oldest_outbox("slack")
                assert row is not None
                assert row.attempts == 1
                # Worker is still alive; moving clock forward allows retry to succeed!
                now += dt.timedelta(seconds=10)
                await mgr.wait_until_drained(timeout=2.0)
                assert sender.calls == 2
            finally:
                await mgr.stop()

    with caplog.at_level(logging.DEBUG):
        asyncio.run(_run())
    for rec in caplog.records:
        assert "INTERNAL_SECRET_CRASH_PAYLOAD_777" not in rec.getMessage()


def test_outbox_hot_reload_preserves_concurrent_enqueue_and_revokes_dm_recipients(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        in_send = asyncio.Event()
        release_send = asyncio.Event()
        old_calls = 0
        new_payloads: list[str] = []

        class _BlockingSender:
            name = "slack"
            is_enabled = True
            startup_disabled_reason = None

            async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> Any:
                nonlocal old_calls
                old_calls += 1
                in_send.set()
                await release_send.wait()
                return Delivered()

        class _RecordingSender:
            name = "slack"
            is_enabled = True
            startup_disabled_reason = None

            async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> Any:
                new_payloads.append(payload_json)
                return Delivered()

        cfg_v1 = SlackAlertConfig(
            name="slack",
            webhook_env="SLACK",
            webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/SecretV1"),
            min_severity=Severity.LOW,
        )
        cfg_v2 = SlackAlertConfig(
            name="slack",
            webhook_env="SLACK",
            webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/SecretV1"),
            min_severity=Severity.HIGH,
        )
        with Store(tmp_path / "reload.db") as store:
            mgr = DeliveryManager(
                store=store,
                destinations=(cfg_v1,),
                senders={"slack": _BlockingSender()},
            )
            await mgr.start()
            try:
                mgr.enqueue(Alert(severity=Severity.HIGH, title="First", lines=("1",)))
                await asyncio.wait_for(in_send.wait(), timeout=2.0)

                reload_task = asyncio.create_task(
                    mgr.update_destinations(
                        (cfg_v2,),
                        allowed_status_urls=(),
                        senders={"slack": _RecordingSender()},
                    )
                )
                await asyncio.sleep(0)
                # Enqueue while old worker is still exiting: must NOT be dropped!
                enqueued = mgr.enqueue(
                    Alert(severity=Severity.HIGH, title="DuringReload", lines=("2",))
                )
                assert enqueued == 1
                release_send.set()
                await reload_task
                await mgr.wait_until_drained(timeout=2.0)
                assert old_calls == 1
                assert len(new_payloads) == 1
                assert "DuringReload" in new_payloads[0]
            finally:
                await mgr.stop()

        # Revoked Discord DM recipient in a queued outbox payload must NOT receive the DM.
        delivered_to: list[str] = []

        async def _dm_transport(
            uid: str, content: str, allowed_mentions: dict[str, list[str]]
        ) -> None:
            _ = (content, allowed_mentions)
            delivered_to.append(uid)

        dm_cfg = DiscordDmAlertConfig(name="dm", users=("111111111111111111",))
        sender = DiscordDmSender(dm_cfg, transport=_dm_transport)
        async with aiohttp.ClientSession() as session:
            out = await sender.send(
                '{"content":"hi","users":["111111111111111111","222222222222222222"]}',
                session=session,
            )
            assert isinstance(out, Delivered)
            assert delivered_to == ["111111111111111111"]

    asyncio.run(_run())


def test_outbox_worker_survives_sqlite_error_and_marks_destination_failing(
    tmp_path: Path,
) -> None:
    import sqlite3

    async def _run() -> None:
        delivered: list[str] = []

        class _OkSender:
            name = "slack"
            is_enabled = True
            startup_disabled_reason = None

            async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> Any:
                delivered.append(payload_json)
                return Delivered()

        slack_cfg = SlackAlertConfig(
            name="slack",
            webhook_env="SLACK",
            webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/SecretDbErr"),
        )
        with Store(tmp_path / "dberr.db") as store:
            real_peek = store.peek_oldest_outbox
            fail_once = {"fail": True}

            def _flaky_peek(dest: str) -> Any:
                if fail_once["fail"]:
                    fail_once["fail"] = False
                    raise sqlite3.OperationalError("database is locked")
                return real_peek(dest)

            cast(Any, store).peek_oldest_outbox = _flaky_peek
            mgr = DeliveryManager(
                store=store,
                destinations=(slack_cfg,),
                senders={"slack": _OkSender()},
            )
            await mgr.start()
            try:
                await asyncio.sleep(0.05)
                assert _dest_failing(mgr, "slack") is True
                assert mgr.all_destinations_failing() is True
                # Worker survived the SQLite error; waking it delivers queued alerts & recovers.
                mgr.enqueue(Alert(severity=Severity.HIGH, title="AfterDbErr", lines=("ok",)))
                await mgr.wait_until_drained(timeout=2.0)
                assert len(delivered) == 1
                assert _dest_failing(mgr, "slack") is False
            finally:
                await mgr.stop()

    asyncio.run(_run())


def test_hot_reload_disabled_destination_enqueues_notice_once(tmp_path: Path) -> None:
    async def _run() -> None:
        delivered: list[str] = []

        class _RecordingSender:
            name = "slack"
            is_enabled = True
            startup_disabled_reason = None

            async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> Any:
                delivered.append(payload_json)
                return Delivered()

        class _DisabledSender:
            name = "disabled"
            is_enabled = False
            startup_disabled_reason = "Telegram destination not started: invalid token"

            async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> Any:
                raise AssertionError("disabled sender must never be called")

        slack_cfg = SlackAlertConfig(
            name="slack",
            webhook_env="SLACK",
            webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok"),
        )
        disabled_cfg = SlackAlertConfig(
            name="disabled",
            webhook_env="SLACK2",
            webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok2"),
        )
        with Store(tmp_path / "hotdisabled.db") as store:
            mgr = DeliveryManager(
                store=store,
                destinations=(slack_cfg,),
                senders={"slack": _RecordingSender()},
            )
            await mgr.start()
            try:
                mgr.enqueue(Alert(severity=Severity.HIGH, title="Warmup", lines=("ok",)))
                await mgr.wait_until_drained(timeout=2.0)
                delivered.clear()

                await mgr.update_destinations(
                    (slack_cfg, disabled_cfg),
                    allowed_status_urls=(),
                    senders={"slack": _RecordingSender(), "disabled": _DisabledSender()},
                )
                await mgr.wait_until_drained(timeout=2.0)
                assert _dest_failing(mgr, "disabled") is True
                assert store.peek_oldest_outbox("disabled") is None
                assert len(delivered) == 1
                assert "Telegram destination not started" in delivered[0]
                assert "disabled" in delivered[0]
            finally:
                await mgr.stop()

    asyncio.run(_run())


def test_test_alert_batch_counts_only_destinations_actually_enqueued(tmp_path: Path) -> None:
    from community_watcher import cli

    class _DisabledSender:
        name = "disabled"
        is_enabled = False
        startup_disabled_reason = None

        async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> Any:
            raise AssertionError("disabled sender must never be called")

    slack_cfg = SlackAlertConfig(
        name="slack",
        webhook_env="SLACK",
        webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok"),
    )
    disabled_cfg = SlackAlertConfig(
        name="disabled",
        webhook_env="SLACK2",
        webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok2"),
    )
    with Store(tmp_path / "batchcount.db") as store:
        mgr = DeliveryManager(
            store=store,
            destinations=(slack_cfg, disabled_cfg),
            senders={"slack": SlackSender(slack_cfg), "disabled": _DisabledSender()},
        )
        samples = cli.build_test_alert_samples()
        count, dest_count = cli.enqueue_test_alert_batch(mgr, samples)
        assert count == len(samples)
        assert dest_count == 1
        slack_rows = (
            cast(Any, store)
            ._conn.execute("SELECT COUNT(*) FROM outbox WHERE destination = 'slack'")
            .fetchone()
        )
        assert slack_rows is not None and slack_rows[0] == len(samples)
        assert store.peek_oldest_outbox("disabled") is None


def test_old_worker_outcome_cannot_mark_replacement_destination_failing(tmp_path: Path) -> None:
    async def _run() -> None:
        in_send = asyncio.Event()
        release_send = asyncio.Event()
        old_calls = 0
        other_payloads: list[str] = []

        class _BlockingRefusedSender:
            name = "slack"
            is_enabled = True
            startup_disabled_reason = None

            async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> Any:
                nonlocal old_calls
                old_calls += 1
                in_send.set()
                await release_send.wait()
                return Refused(error_type="HttpRefused", status=403)

        class _NewSender:
            name = "slack"
            is_enabled = True
            startup_disabled_reason = None

            async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> Any:
                return Delivered()

        class _OtherSender:
            name = "other"
            is_enabled = True
            startup_disabled_reason = None

            async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> Any:
                other_payloads.append(payload_json)
                return Delivered()

        cfg_v1 = SlackAlertConfig(
            name="slack",
            webhook_env="SLACK",
            webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok"),
            min_severity=Severity.LOW,
        )
        cfg_v2 = SlackAlertConfig(
            name="slack",
            webhook_env="SLACK",
            webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok"),
            min_severity=Severity.HIGH,
        )
        other_cfg = SlackAlertConfig(
            name="other",
            webhook_env="SLACK2",
            webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/other"),
        )
        with Store(tmp_path / "staleworker.db") as store:
            mgr = DeliveryManager(
                store=store,
                destinations=(cfg_v1, other_cfg),
                senders={"slack": _BlockingRefusedSender(), "other": _OtherSender()},
            )
            await mgr.start()
            try:
                mgr.enqueue(Alert(severity=Severity.HIGH, title="OldFails", lines=("1",)))
                await asyncio.wait_for(in_send.wait(), timeout=2.0)
                reload_task = asyncio.create_task(
                    mgr.update_destinations(
                        (cfg_v2, other_cfg),
                        allowed_status_urls=(),
                        senders={"slack": _NewSender(), "other": _OtherSender()},
                    )
                )
                await asyncio.sleep(0)
                release_send.set()
                await reload_task
                await mgr.wait_until_drained(timeout=2.0)
                assert old_calls == 1
                assert _dest_failing(mgr, "slack") is False
                assert not any("Can't deliver to slack" in p for p in other_payloads)
            finally:
                await mgr.stop()

    asyncio.run(_run())


def test_discord_dm_queued_row_with_all_recipients_revoked_is_refused(tmp_path: Path) -> None:
    async def _run() -> None:
        calls = 0

        async def _transport(
            uid: str, content: str, allowed_mentions: dict[str, list[str]]
        ) -> None:
            nonlocal calls
            calls += 1

        cfg = DiscordDmAlertConfig(name="dm", users=("222222222222222222",))
        sender = DiscordDmSender(cfg, transport=_transport)
        async with aiohttp.ClientSession() as session:
            out = await sender.send(
                '{"content":"hi","users":["111111111111111111"]}',
                session=session,
            )
        assert isinstance(out, Refused)
        assert out.error_type == "NoActiveRecipients"
        assert calls == 0

    asyncio.run(_run())


def test_sanitize_telegram_description_scrubs_control_chars_and_line_separators() -> None:
    tok = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234"
    desc = sanitize_telegram_description(
        {"description": f"bad\x00\x1b[31m\u2028\u2029err {tok}"},
        tok,
    )
    assert "\x00" not in desc
    assert "\x1b" not in desc
    assert "\u2028" not in desc
    assert "\u2029" not in desc
    assert "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234" not in desc
    assert "[REDACTED]" in desc


def test_discord_webhook_and_telegram_senders_refuse_redirects_4xx_timeouts_and_429() -> None:
    async def _run() -> None:
        release = asyncio.Event()
        redirected_hits = 0

        async def handle_redirect(request: web.Request) -> web.Response:
            return web.Response(status=302, headers={"Location": "/redirected"})

        async def handle_redirected(request: web.Request) -> web.Response:
            nonlocal redirected_hits
            redirected_hits += 1
            return web.Response(text="should never be reached")

        async def handle_bad(request: web.Request) -> web.Response:
            return web.Response(status=400, text="bad request")

        async def handle_slow(request: web.Request) -> web.Response:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(release.wait(), timeout=5.0)
            return web.json_response({"ok": True})

        async def handle_wh_429(request: web.Request) -> web.Response:
            return web.json_response({"retry_after": 7.0}, status=429)

        async def handle_tg_429(request: web.Request) -> web.Response:
            return web.json_response({"ok": False, "parameters": {"retry_after": 9}}, status=429)

        app = web.Application()
        app.router.add_post("/wh/redir", handle_redirect)
        app.router.add_post("/wh/bad", handle_bad)
        app.router.add_post("/wh/slow", handle_slow)
        app.router.add_post("/wh/429", handle_wh_429)
        app.router.add_post("/tg/redir/bot{token}/sendMessage", handle_redirect)
        app.router.add_post("/tg/bad/bot{token}/sendMessage", handle_bad)
        app.router.add_post("/tg/slow/bot{token}/sendMessage", handle_slow)
        app.router.add_post("/tg/429/bot{token}/sendMessage", handle_tg_429)
        app.router.add_post("/redirected", handle_redirected)
        app.router.add_get("/redirected", handle_redirected)
        runner, base = await _start_server(app)

        wh_cfg = DiscordWebhookAlertConfig(
            name="wh",
            url_env="WH",
            webhook_url=SecretStr("https://discord.com/api/webhooks/123456789012345678/tok"),
            webhook_id="123456789012345678",
        )
        tg_cfg = TelegramAlertConfig(
            name="tg",
            token_env="TG",
            token=SecretStr("123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234"),
            chat_id="-100123",
        )
        wh_payload = '{"content":"hi","allowed_mentions":{"parse":[],"roles":[],"users":[]}}'
        tg_payload = '{"html":"hi","plain":"hi","disable_notification":false}'
        try:
            async with aiohttp.ClientSession() as session:
                for name, sender, payload in (
                    (
                        "wh",
                        DiscordWebhookSender(wh_cfg, endpoint_override=f"{base}/wh/redir"),
                        wh_payload,
                    ),
                    (
                        "tg",
                        TelegramSender(tg_cfg, api_base=f"{base}/tg/redir"),
                        tg_payload,
                    ),
                ):
                    outcome = await sender.send(payload, session=session)
                    assert isinstance(outcome, Refused), name
                    assert outcome.error_type == "HttpRedirect", name
                assert redirected_hits == 0

                for name, sender, payload in (
                    (
                        "wh",
                        DiscordWebhookSender(wh_cfg, endpoint_override=f"{base}/wh/bad"),
                        wh_payload,
                    ),
                    ("tg", TelegramSender(tg_cfg, api_base=f"{base}/tg/bad"), tg_payload),
                ):
                    outcome = await sender.send(payload, session=session)
                    assert isinstance(outcome, Refused), name
                    assert outcome.error_type == "HttpRefused", name
                    assert outcome.status == 400, name

                for name, sender, payload in (
                    (
                        "wh",
                        DiscordWebhookSender(
                            wh_cfg,
                            endpoint_override=f"{base}/wh/slow",
                            timeout_seconds=0.05,
                        ),
                        wh_payload,
                    ),
                    (
                        "tg",
                        TelegramSender(tg_cfg, api_base=f"{base}/tg/slow", timeout_seconds=0.05),
                        tg_payload,
                    ),
                ):
                    outcome = await sender.send(payload, session=session)
                    assert isinstance(outcome, TransientError), name

                wh_rl = await DiscordWebhookSender(wh_cfg, endpoint_override=f"{base}/wh/429").send(
                    wh_payload, session=session
                )
                assert isinstance(wh_rl, RateLimited)
                assert wh_rl.retry_after == 7.0
                tg_rl = await TelegramSender(tg_cfg, api_base=f"{base}/tg/429").send(
                    tg_payload, session=session
                )
                assert isinstance(tg_rl, RateLimited)
                assert tg_rl.retry_after == 9.0
        finally:
            release.set()
            await runner.cleanup()

    asyncio.run(_run())


class _ScriptedSender:
    """Records every payload and answers with the scripted outcomes, then with Delivered."""

    is_enabled = True
    startup_disabled_reason = None

    def __init__(self, name: str, *outcomes: DeliveryOutcome) -> None:
        self.name = name
        self.outcomes = list(outcomes)
        self.payloads: list[str] = []

    async def send(self, payload_json: str, *, session: aiohttp.ClientSession) -> DeliveryOutcome:
        self.payloads.append(payload_json)
        return self.outcomes.pop(0) if self.outcomes else Delivered()


def _slack(name: str) -> SlackAlertConfig:
    return SlackAlertConfig(
        name=name,
        webhook_env="SLACK",
        webhook_url=SecretStr(f"https://hooks.slack.com/services/T1/B1/{name}"),
    )


def _break_writes(store: Store, broken: dict[str, bool]) -> dict[str, int]:
    """While broken["on"], a sent row can be neither removed nor rescheduled."""
    tries = {"n": 0}

    def _guard(real: Any) -> Any:
        def _call(*args: Any, **kwargs: Any) -> Any:
            if broken["on"]:
                tries["n"] += 1
                raise sqlite3.OperationalError("database or disk is full")
            return real(*args, **kwargs)

        return _call

    raw = cast(Any, store)
    raw.delete_outbox = _guard(store.delete_outbox)
    raw.reschedule_outbox = _guard(store.reschedule_outbox)
    return tries


async def _until(condition: Any) -> None:
    async with asyncio.timeout(5.0):
        while not condition():
            await asyncio.sleep(0.005)


@pytest.mark.parametrize(
    ("outcome", "expected"),
    [
        (Delivered(), ["First"]),
        (Refused(error_type="HttpRefused", status=404), ["First"]),
        # Not delivered yet: still retried, once, and only for those who don't have it.
        (TransientError(error_type="HttpServerError", status=502), ["First", "First"]),
        (RateLimited(retry_after=0.0), ["First", "First"]),
        (PartialRetry('{"rest": 1}', RateLimited(retry_after=0.0)), ["First", '{"rest": 1}']),
    ],
    ids=["delivered", "refused", "server-error", "rate-limited", "partial"],
)
def test_alert_is_delivered_once_while_the_database_cannot_be_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: DeliveryOutcome, expected: list[str]
) -> None:
    monkeypatch.setattr(outbox, "BACKOFF_INITIAL_SECONDS", 0.01)

    async def _run() -> None:
        sender = _ScriptedSender("slack", outcome)
        broken = {"on": True}
        with Store(tmp_path / "w.db") as store:
            tries = _break_writes(store, broken)
            mgr = DeliveryManager(
                store=store, destinations=(_slack("slack"),), senders={"slack": sender}
            )
            await mgr.start()
            try:
                mgr.enqueue(Alert(severity=Severity.HIGH, title="First", lines=("x",)))
                mgr.enqueue(Alert(severity=Severity.HIGH, title="Second", lines=("x",)))
                await _until(lambda: tries["n"] >= 8)
                assert len(sender.payloads) == len(expected)
                assert _dest_failing(mgr, "slack") is True

                broken["on"] = False
                await mgr.wait_until_drained()
                for payload, text in zip(sender.payloads, [*expected, "Second"], strict=True):
                    assert text in payload
                assert _dest_failing(mgr, "slack") is False
            finally:
                await mgr.stop()

    asyncio.run(_run())


def test_undeletable_alert_is_sent_once_per_start_and_never_after_24_hours(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(outbox, "BACKOFF_INITIAL_SECONDS", 0.01)

    async def _run() -> None:
        now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
        sender = _ScriptedSender("slack")
        with Store(tmp_path / "w.db") as store:
            store.enqueue_outbox("slack", '{"text": "x"}', created_at=now)
            tries = _break_writes(store, {"on": True})
            for hours, sent in ((0, 1), (1, 2), (24, 2), (25, 2)):
                start_at = now + dt.timedelta(hours=hours)

                def _clock(at: dt.datetime = start_at) -> dt.datetime:
                    return at

                mgr = DeliveryManager(
                    store=store,
                    destinations=(_slack("slack"),),
                    senders={"slack": sender},
                    clock=_clock,
                )
                tries["n"] = 0
                await mgr.start()
                await _until(lambda: tries["n"] >= 3)
                await mgr.stop()
                assert len(sender.payloads) == sent

    asyncio.run(_run())


def _load_alerts(*entries: str) -> tuple[Any, ...]:
    """Slack destinations as the config file names them, from `<env var>[, name: <name>]`."""
    env = {"DISCORD_TOKEN": "fake-token"}
    lines: list[str] = []
    for entry in entries:
        env[entry.split(",")[0]] = f"https://hooks.slack.com/services/T1/B1/{entry[0]}"
        lines.append(f"  - {{type: slack, webhook_env: {entry}}}")
    text = "servers:\n  - {id: '111111111111111111', bots: [wick]}\nalerts:\n" + "\n".join(lines)
    return load_config_from_text(text, env=env).alerts


@pytest.mark.parametrize(
    ("before", "after", "expected"),
    [
        # Another unnamed Slack, below or above: `slack` becomes `slack-1` or `slack-2`.
        (["A"], ["A", "B"], {"A": ["for A"], "B": []}),
        (["A"], ["B", "A"], {"A": ["for A"], "B": []}),
        (["A", "B"], ["B", "A"], {"A": ["for A"], "B": ["for B"]}),
        (["A", "B"], ["C", "A", "B"], {"A": ["for A"], "B": ["for B"], "C": []}),
        (["A"], ["A, name: staff"], {"A": ["for A"]}),
        # Same name, new webhook: still the same destination.
        (["A, name: staff"], ["B, name: staff"], {"B": ["for A"]}),
        # A is gone and B took over its name: B's readers don't get A's alerts, but are told.
        (["A", "B", "C"], ["B", "C"], {"B": ["for B", "(removed)"], "C": ["for C", "(removed)"]}),
    ],
)
def test_queued_alerts_follow_their_destination_when_its_name_changes(
    tmp_path: Path, before: list[str], after: list[str], expected: dict[str, list[str]]
) -> None:
    async def _run() -> None:
        with Store(tmp_path / "w.db") as store:
            old = _load_alerts(*before)
            DeliveryManager(store=store, destinations=old)
            for dest in old:
                payload = f"for {dest.webhook_env}"
                store.enqueue_outbox(dest.name, payload, created_at=dt.datetime.now(UTC))

            new = _load_alerts(*after)
            senders = {dest.name: _ScriptedSender(dest.name) for dest in new}
            mgr = DeliveryManager(store=store, destinations=new, senders=senders)
            await mgr.start()
            try:
                await mgr.wait_until_drained()
            finally:
                await mgr.stop()
        assert {d.webhook_env for d in new} == expected.keys()
        for dest in new:
            sent = senders[dest.name].payloads
            assert len(sent) == len(expected[dest.webhook_env])
            for payload, text in zip(sent, expected[dest.webhook_env], strict=True):
                assert text in payload

    asyncio.run(_run())


def _queue_for_each(store: Store, *entries: str) -> None:
    for dest in _load_alerts(*entries):
        store.enqueue_outbox(dest.name, f"for {dest.webhook_env}", created_at=dt.datetime.now(UTC))


async def _run_with(store: Store, *entries: str) -> dict[str, list[str]]:
    """Start with these destinations and return what each got, by its env var."""
    dests = _load_alerts(*entries)
    senders = {dest.name: _ScriptedSender(dest.name) for dest in dests}
    mgr = DeliveryManager(store=store, destinations=dests, senders=senders)
    await mgr.start()
    try:
        await mgr.wait_until_drained()
    finally:
        await mgr.stop()
    return {dest.webhook_env: senders[dest.name].payloads for dest in dests}


def test_alerts_of_a_removed_destination_wait_for_it_alone(tmp_path: Path) -> None:
    async def _run() -> None:
        with Store(tmp_path / "w.db") as store:
            await _run_with(store, "A", "B")
            _queue_for_each(store, "A", "B")
            sent = await _run_with(store, "A")
            assert len(sent["A"]) == 2  # its own and the notice
            # C now has B's old name, then A has it.
            for others in (("A", "C"), ("C", "A")):
                sent = await _run_with(store, *others)
                assert not any("for B" in p for payloads in sent.values() for p in payloads)
            sent = await _run_with(store, "A", "C", "B")
            assert sent["B"] == ["for B"]

    asyncio.run(_run())


def test_nothing_is_sent_or_queued_under_new_names_before_they_are_saved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Started with a locked database: A and B swapped names, so each would get the other's."""
    monkeypatch.setattr(outbox, "BACKOFF_INITIAL_SECONDS", 0.01)

    async def _run() -> None:
        with Store(tmp_path / "w.db") as store:
            await _run_with(store, "A", "B", "C")
            _queue_for_each(store, "A", "B", "C")
            cast(Any, store)._conn.execute("PRAGMA busy_timeout=0")
            other = sqlite3.connect(tmp_path / "w.db", isolation_level=None)
            other.execute("BEGIN IMMEDIATE")

            dests = _load_alerts("B", "A")
            senders = {dest.name: _ScriptedSender(dest.name) for dest in dests}
            mgr = DeliveryManager(store=store, destinations=dests, senders=senders)
            await mgr.start()
            try:
                await asyncio.sleep(0.05)
                alert = Alert(severity=Severity.HIGH, title="New", lines=("x",))
                with pytest.raises(sqlite3.OperationalError):
                    mgr.enqueue(alert)
                assert [s.payloads for s in senders.values()] == [[], []]
                other.execute("ROLLBACK")
                other.close()
                mgr.enqueue(alert)
                await mgr.wait_until_drained()
            finally:
                await mgr.stop()
            for dest in dests:
                own, *rest = senders[dest.name].payloads
                assert own == f"for {dest.webhook_env}"
                # C was removed: that is told once, under the name its alerts have now.
                assert sum("slack-3 (removed)" in p for p in rest) == 1
                assert any("New" in p for p in rest)

            # The next start has nothing left to move.
            _queue_for_each(store, "B", "A")
            sent = await _run_with(store, "B", "A")
            assert (sent["A"][0], sent["B"][0]) == ("for A", "for B")

    asyncio.run(_run())


def test_queued_alerts_do_not_wait_when_no_name_changed(tmp_path: Path) -> None:
    """The first start after the update, with a locked database: there is only a record to save."""

    async def _run() -> None:
        with Store(tmp_path / "w.db") as store:
            _queue_for_each(store, "A")
            cast(Any, store)._conn.execute("PRAGMA busy_timeout=0")
            with contextlib.closing(sqlite3.connect(tmp_path / "w.db", isolation_level=None)) as o:
                o.execute("BEGIN IMMEDIATE")
                sender = _ScriptedSender("slack")
                mgr = DeliveryManager(
                    store=store, destinations=_load_alerts("A"), senders={"slack": sender}
                )
                await mgr.start()
                await _until(lambda: sender.payloads)
                await mgr.stop()
            assert sender.payloads == ["for A"]

    asyncio.run(_run())


def test_renamed_destination_that_was_failing_still_reports_its_recovery(tmp_path: Path) -> None:
    async def _run() -> None:
        with Store(tmp_path / "w.db") as store:
            store.set_meta("delivery_failing", '["slack"]')
            DeliveryManager(store=store, destinations=_load_alerts("A"))
            mgr = DeliveryManager(store=store, destinations=_load_alerts("A", "B"))
            assert _dest_failing(mgr, "slack-1") is True
            assert _dest_failing(mgr, "slack-2") is False
            assert store.get_meta("delivery_failing") == '["slack-1"]'

    asyncio.run(_run())


def test_alerts_queued_for_a_destination_that_is_gone_are_reported_once(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    async def _run() -> None:
        now = dt.datetime.now(UTC)
        sender = _ScriptedSender("slack")
        with Store(tmp_path / "w.db") as store:
            for hours in (1, 2, 25):  # the last one has expired
                store.enqueue_outbox("gone", '"x"', created_at=now - dt.timedelta(hours=hours))
            mgr = DeliveryManager(
                store=store, destinations=(_slack("slack"),), senders={"slack": sender}
            )
            await mgr.start()
            try:
                await mgr.update_destinations((_slack("slack"),), allowed_status_urls=())
                await mgr.wait_until_drained()
            finally:
                await mgr.stop()
            assert store.outbox_counts(created_after=now - dt.timedelta(hours=24)) == {"gone": 2}
        (notice,) = sender.payloads
        assert "Queued alerts can't be sent to gone" in notice
        assert "2 alert(s) are queued for gone" in notice

    asyncio.run(_run())
    logged = [r.getMessage() for r in caplog.records if "NoSuchDestination" in r.getMessage()]
    assert logged == ["delivery destination=gone error=NoSuchDestination queued=2"]

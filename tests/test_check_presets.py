"""Tests for scripts/check_presets.py preset drift checker (Task 16)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, cast

from aiohttp import web
from scripts.check_presets import (
    PresetCheckResult,
    check_presets,
    render_drift_markdown,
    run_cli,
)


async def _start_server(app: web.Application) -> tuple[web.AppRunner, str]:
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    sockets = cast(Any, site)._server.sockets
    port = int(sockets[0].getsockname()[1])
    return runner, f"http://127.0.0.1:{port}"


def _write_presets_yaml(
    path: Path, *, sources_block: str, user_id: str = "536991182035746816"
) -> None:
    path.write_text(
        f"""presets:
  - key: wick
    name: Wick
    category: anti-nuke
    user_id: "{user_id}"
    status_page: null
    sources:
{sources_block}
    checked: "2026-12-07"
  - key: dyno
    name: Dyno
    category: moderation
    user_id: "155149108183695360"
    application_id: "161660517914509312"
    status_page: null
    sources:
      - "https://discord.com/api/v10/applications/161660517914509312/rpc"
    checked: "2026-12-07"
""",
        encoding="utf-8",
    )


def test_check_presets_passes_when_rpc_and_invite_sources_match(tmp_path: Path) -> None:
    async def _run() -> None:
        app = web.Application()

        async def handle_rpc(request: web.Request) -> web.Response:
            app_id = request.match_info["app_id"]
            if app_id == "536991182035746816":
                return web.json_response(
                    {
                        "id": "536991182035746816",
                        "name": "Wick",
                        "bot": {"id": "536991182035746816", "username": "Wick", "bot": True},
                    }
                )
            if app_id == "161660517914509312":
                return web.json_response(
                    {
                        "id": "161660517914509312",
                        "name": "Dyno",
                        "bot": {"id": "155149108183695360", "username": "Dyno", "bot": True},
                    }
                )
            return web.Response(status=404, text='{"message":"Unknown Application"}')

        async def handle_invite(_request: web.Request) -> web.Response:
            return web.Response(
                status=302,
                headers={
                    "Location": "https://discord.com/oauth2/authorize?client_id=536991182035746816&scope=bot"
                },
            )

        app.router.add_get("/applications/{app_id}/rpc", handle_rpc)
        app.router.add_get("/invite", handle_invite)
        runner, base = await _start_server(app)
        try:
            presets_file = tmp_path / "presets.yaml"
            _write_presets_yaml(
                presets_file,
                sources_block=(
                    '      - "https://vendor.example/invite"\n'
                    '      - "https://discord.com/api/v10/applications/536991182035746816/rpc"'
                ),
            )
            result = await check_presets(
                presets_path=presets_file,
                rpc_base=base,
                source_url_overrides={"https://vendor.example/invite": f"{base}/invite"},
                check_sources=True,
            )
            assert isinstance(result, PresetCheckResult)
            assert result.checked_count == 2
            assert result.drifts == ()
            assert result.ok is True
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_check_presets_detects_bot_id_mismatch_404_name_drift_and_redirect(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        app = web.Application()

        async def handle_rpc(request: web.Request) -> web.Response:
            app_id = request.match_info["app_id"]
            if app_id == "536991182035746816":
                # Wrong bot.id AND renamed app!
                return web.json_response(
                    {
                        "id": "536991182035746816",
                        "name": "RenamedBot",
                        "bot": {"id": "999999999999999999", "username": "RenamedBot", "bot": True},
                    }
                )
            if app_id == "161660517914509312":
                return web.Response(status=404, text='{"message":"Unknown Application"}')
            return web.Response(status=302, headers={"Location": "https://evil.example/"})

        app.router.add_get("/applications/{app_id}/rpc", handle_rpc)
        runner, base = await _start_server(app)
        try:
            presets_file = tmp_path / "presets.yaml"
            _write_presets_yaml(
                presets_file,
                sources_block='      - "https://discord.com/api/v10/applications/536991182035746816/rpc"',
            )
            result = await check_presets(
                presets_path=presets_file,
                rpc_base=base,
                check_sources=False,
            )
            assert result.ok is False
            reasons = [(d.preset_key, d.reason) for d in result.drifts]
            assert any(k == "wick" and "bot.id" in r for k, r in reasons)
            assert any(k == "wick" and "name" in r for k, r in reasons)
            assert any(k == "dyno" and "HTTP 404" in r for k, r in reasons)

            md = render_drift_markdown(result)
            assert "Preset bot drift detected" in md
            assert "`wick`" in md
            assert "`dyno`" in md

            md_path = tmp_path / "report.md"
            code = await run_cli(
                [
                    "--presets",
                    str(presets_file),
                    "--rpc-base",
                    base,
                    "--no-check-sources",
                    "--delay",
                    "0",
                    "--markdown-out",
                    str(md_path),
                ]
            )
            assert code == 1
            assert md_path.exists()
            assert "`wick`" in md_path.read_text(encoding="utf-8")
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_check_presets_checks_invite_redirect_client_id_and_tolerates_403_warning(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        app = web.Application()

        async def handle_rpc(request: web.Request) -> web.Response:
            app_id = request.match_info["app_id"]
            if app_id == "536991182035746816":
                return web.json_response(
                    {
                        "id": "536991182035746816",
                        "name": "Wick",
                        "bot": {"id": "536991182035746816", "username": "Wick", "bot": True},
                    }
                )
            return web.json_response(
                {
                    "id": "161660517914509312",
                    "name": "Dyno",
                    "bot": {"id": "155149108183695360", "username": "Dyno", "bot": True},
                }
            )

        async def handle_bad_invite(_request: web.Request) -> web.Response:
            return web.Response(
                status=302,
                headers={
                    "Location": "https://discord.com/oauth2/authorize?client_id=888888888888888888&scope=bot"
                },
            )

        async def handle_cf_403(_request: web.Request) -> web.Response:
            return web.Response(status=403, text="Cloudflare challenge")

        app.router.add_get("/applications/{app_id}/rpc", handle_rpc)
        app.router.add_get("/bad-invite", handle_bad_invite)
        app.router.add_get("/cf-403", handle_cf_403)
        runner, base = await _start_server(app)
        try:
            presets_file = tmp_path / "presets.yaml"
            _write_presets_yaml(
                presets_file,
                sources_block=(
                    '      - "https://vendor.example/invite"\n'
                    '      - "https://discord.com/api/v10/applications/536991182035746816/rpc"'
                ),
            )
            # 1. Invite redirect pointing at a different client_id MUST fail as drift!
            bad_res = await check_presets(
                presets_path=presets_file,
                rpc_base=base,
                source_url_overrides={"https://vendor.example/invite": f"{base}/bad-invite"},
                check_sources=True,
            )
            assert bad_res.ok is False
            assert any(
                d.preset_key == "wick" and "client_id=888888888888888888" in d.reason
                for d in bad_res.drifts
            )

            # 2. Vendor site returning 403 produces a warning only (no false drift)!
            ok_res = await check_presets(
                presets_path=presets_file,
                rpc_base=base,
                source_url_overrides={"https://vendor.example/invite": f"{base}/cf-403"},
                check_sources=True,
            )
            assert ok_res.ok is True
            assert any("HTTP 403" in w for w in ok_res.warnings)
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_check_presets_rejects_rpc_redirect_without_following(tmp_path: Path) -> None:
    async def _run() -> None:
        followed = {"hit": False}
        app = web.Application()

        async def handle_rpc(_request: web.Request) -> web.Response:
            return web.Response(status=302, headers={"Location": "/redirected"})

        async def handle_redirected(_request: web.Request) -> web.Response:
            followed["hit"] = True
            return web.json_response({"ok": True})

        app.router.add_get("/applications/{app_id}/rpc", handle_rpc)
        app.router.add_get("/redirected", handle_redirected)
        runner, base = await _start_server(app)
        try:
            presets_file = tmp_path / "presets.yaml"
            _write_presets_yaml(
                presets_file,
                sources_block='      - "https://discord.com/api/v10/applications/536991182035746816/rpc"',
            )
            res = await check_presets(
                presets_path=presets_file,
                rpc_base=base,
                check_sources=False,
            )
            assert res.ok is False
            assert followed["hit"] is False
            assert any("HTTP 302" in d.reason for d in res.drifts)
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_check_presets_normalizes_parenthetical_display_names() -> None:
    from scripts.check_presets import names_match

    assert names_match("DM Disabler (Hashbot)", "DM Disabler", "DM Disabler") is True
    assert names_match("Carl-bot", "carl-bot", "Carl-bot") is True
    assert names_match("Bleed", "bleed", "bleed") is True
    assert names_match("Wick", "TotallyDifferentBot", "OtherUser") is False
    # Handle Any cleanly without unused import warnings.
    sample: Any = names_match("Dyno Premium", "Dyno Premium", "Dyno")
    assert sample is True

#!/usr/bin/env python3
"""Verify bundled preset bot IDs against Discord's application RPC endpoint and vendor sources.

Exits 0 when all presets match, or 1 when drift or RPC verification errors are detected.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import cast
from urllib.parse import parse_qs, urlparse

import aiohttp

from community_watcher.delivery.base import (
    HTTP_TIMEOUT_SECONDS,
    parse_retry_after,
    read_capped,
)
from community_watcher.presets import SNOWFLAKE_RE, BotPreset, load_presets_from_path

DISCORD_RPC_BASE = "https://discord.com/api/v10"
DEFAULT_PRESETS_PATH = (
    Path(__file__).resolve().parents[1] / "src" / "community_watcher" / "presets.yaml"
)
USER_AGENT = "community-watcher-preset-check/0.1 (+https://github.com/ReDzinDev/community-watcher)"
MAX_RATE_LIMIT_RETRIES = 3
_PAREN_SUFFIX_RE = re.compile(r"\s*\([^)]*\)\s*$")


@dataclass(frozen=True, slots=True)
class DriftFinding:
    """One detected preset mismatch or verification failure."""

    preset_key: str
    expected_user_id: str
    expected_application_id: str
    source: str
    reason: str


@dataclass(frozen=True, slots=True)
class PresetCheckResult:
    """Aggregated result of verifying every preset entry."""

    checked_count: int
    drifts: tuple[DriftFinding, ...]
    warnings: tuple[str, ...]
    checked_at: dt.datetime

    @property
    def ok(self) -> bool:
        return not self.drifts


def names_match(expected_name: str, rpc_app_name: str | None, rpc_bot_username: str | None) -> bool:
    """Compare preset display name against Discord RPC app name / bot username."""
    expected_base = _PAREN_SUFFIX_RE.sub("", expected_name).strip().lower()
    expected_full = expected_name.strip().lower()
    candidates = {
        c.strip().lower()
        for c in (rpc_app_name, rpc_bot_username)
        if isinstance(c, str) and c.strip()
    }
    return expected_full in candidates or expected_base in candidates


async def _fetch_once(
    session: aiohttp.ClientSession,
    url: str,
    *,
    timeout_seconds: float = HTTP_TIMEOUT_SECONDS,
) -> tuple[int, Mapping[str, str], bytes]:
    timeout = aiohttp.ClientTimeout(total=timeout_seconds)
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json, text/plain;q=0.9, */*;q=0.1"}
    async with session.get(
        url,
        headers=headers,
        timeout=timeout,
        allow_redirects=False,
    ) as resp:
        raw = await read_capped(resp)
        return resp.status, dict(resp.headers), raw


async def _check_discord_rpc(
    session: aiohttp.ClientSession,
    preset: BotPreset,
    *,
    rpc_base: str,
) -> list[DriftFinding]:
    app_id = preset.effective_application_id
    url = f"{rpc_base.rstrip('/')}/applications/{app_id}/rpc"
    findings: list[DriftFinding] = []

    status = 0
    headers: Mapping[str, str] = {}
    raw = b""
    for attempt in range(MAX_RATE_LIMIT_RETRIES + 1):
        try:
            status, headers, raw = await _fetch_once(session, url)
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            findings.append(
                DriftFinding(
                    preset_key=preset.key,
                    expected_user_id=preset.user_id,
                    expected_application_id=app_id,
                    source=url,
                    reason=f"Discord RPC request failed ({type(exc).__name__})",
                )
            )
            return findings
        if status == 429 and attempt < MAX_RATE_LIMIT_RETRIES:
            wait = min(parse_retry_after(headers.get("Retry-After"), None), 15.0)
            await asyncio.sleep(wait)
            continue
        break

    if status != 200:
        findings.append(
            DriftFinding(
                preset_key=preset.key,
                expected_user_id=preset.user_id,
                expected_application_id=app_id,
                source=url,
                reason=f"Discord RPC returned HTTP {status}",
            )
        )
        return findings

    try:
        parsed: object = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        findings.append(
            DriftFinding(
                preset_key=preset.key,
                expected_user_id=preset.user_id,
                expected_application_id=app_id,
                source=url,
                reason="Discord RPC returned invalid JSON",
            )
        )
        return findings

    if not isinstance(parsed, dict):
        findings.append(
            DriftFinding(
                preset_key=preset.key,
                expected_user_id=preset.user_id,
                expected_application_id=app_id,
                source=url,
                reason="Discord RPC payload is not a JSON object",
            )
        )
        return findings

    data = cast(dict[str, object], parsed)
    rpc_app_id = data.get("id")
    if rpc_app_id != app_id:
        findings.append(
            DriftFinding(
                preset_key=preset.key,
                expected_user_id=preset.user_id,
                expected_application_id=app_id,
                source=url,
                reason=f"Discord RPC id mismatch: expected {app_id!r}, got {rpc_app_id!r}",
            )
        )

    bot_obj = data.get("bot")
    rpc_bot_id: object = None
    rpc_bot_username: str | None = None
    rpc_is_bot: object = None
    if isinstance(bot_obj, dict):
        bot_map = cast(dict[str, object], bot_obj)
        rpc_bot_id = bot_map.get("id")
        raw_user = bot_map.get("username")
        rpc_bot_username = raw_user if isinstance(raw_user, str) else None
        rpc_is_bot = bot_map.get("bot")

    if rpc_bot_id != preset.user_id:
        findings.append(
            DriftFinding(
                preset_key=preset.key,
                expected_user_id=preset.user_id,
                expected_application_id=app_id,
                source=url,
                reason=(
                    f"Discord RPC bot.id mismatch: expected {preset.user_id!r}, got {rpc_bot_id!r}"
                ),
            )
        )
    if rpc_is_bot is not True:
        findings.append(
            DriftFinding(
                preset_key=preset.key,
                expected_user_id=preset.user_id,
                expected_application_id=app_id,
                source=url,
                reason=f"Discord RPC bot.bot is not true (got {rpc_is_bot!r})",
            )
        )

    raw_name = data.get("name")
    rpc_name = raw_name if isinstance(raw_name, str) else None
    if not names_match(preset.name, rpc_name, rpc_bot_username):
        findings.append(
            DriftFinding(
                preset_key=preset.key,
                expected_user_id=preset.user_id,
                expected_application_id=app_id,
                source=url,
                reason=(
                    f"Discord RPC name mismatch: expected {preset.name!r}, "
                    f"got app={rpc_name!r}, bot={rpc_bot_username!r}"
                ),
            )
        )
    return findings


async def _check_vendor_sources(
    session: aiohttp.ClientSession,
    preset: BotPreset,
    *,
    source_url_overrides: Mapping[str, str],
) -> tuple[list[DriftFinding], list[str]]:
    """Best-effort check of invite redirects and llms.txt without following redirects."""
    drifts: list[DriftFinding] = []
    warnings: list[str] = []
    expected_ids = {preset.user_id, preset.effective_application_id}

    for src in preset.sources:
        parsed = urlparse(src)
        path_lower = parsed.path.lower()
        is_invite = path_lower.rstrip("/").endswith("/invite")
        is_llms = path_lower.endswith("/llms.txt")
        if not (is_invite or is_llms):
            continue

        target_url = source_url_overrides.get(src, src)
        try:
            status, headers, raw = await _fetch_once(session, target_url)
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            warnings.append(f"{preset.key}: source {src} unreachable ({type(exc).__name__})")
            continue

        if is_invite:
            if 300 <= status < 400:
                loc = headers.get("Location") or headers.get("location") or ""
                qs = parse_qs(urlparse(loc).query)
                client_ids = [cid for cid in qs.get("client_id", ()) if SNOWFLAKE_RE.fullmatch(cid)]
                if client_ids and not any(cid in expected_ids for cid in client_ids):
                    drifts.append(
                        DriftFinding(
                            preset_key=preset.key,
                            expected_user_id=preset.user_id,
                            expected_application_id=preset.effective_application_id,
                            source=src,
                            reason=(
                                f"Invite redirect points to client_id={client_ids[0]} "
                                f"(expected one of {sorted(expected_ids)})"
                            ),
                        )
                    )
            elif status >= 400:
                warnings.append(f"{preset.key}: source {src} returned HTTP {status}")
        elif is_llms:
            if status == 200:
                text = raw.decode("utf-8", errors="replace")
                if not any(eid in text for eid in expected_ids):
                    drifts.append(
                        DriftFinding(
                            preset_key=preset.key,
                            expected_user_id=preset.user_id,
                            expected_application_id=preset.effective_application_id,
                            source=src,
                            reason=f"Source text no longer mentions ID {preset.user_id}",
                        )
                    )
            else:
                warnings.append(f"{preset.key}: source {src} returned HTTP {status}")

    return drifts, warnings


async def check_presets(
    *,
    presets_path: Path = DEFAULT_PRESETS_PATH,
    rpc_base: str = DISCORD_RPC_BASE,
    check_sources: bool = True,
    source_url_overrides: Mapping[str, str] | None = None,
    delay_seconds: float = 0.0,
) -> PresetCheckResult:
    """Verify every preset in `presets_path` against Discord RPC and optional vendor sources."""
    presets = load_presets_from_path(presets_path)
    overrides = source_url_overrides or {}
    drifts: list[DriftFinding] = []
    warnings: list[str] = []

    async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as session:
        for idx, preset in enumerate(presets.values()):
            if delay_seconds > 0 and idx > 0:
                await asyncio.sleep(delay_seconds)
            drifts.extend(await _check_discord_rpc(session, preset, rpc_base=rpc_base))
            if check_sources:
                src_drifts, src_warnings = await _check_vendor_sources(
                    session, preset, source_url_overrides=overrides
                )
                drifts.extend(src_drifts)
                warnings.extend(src_warnings)

    return PresetCheckResult(
        checked_count=len(presets),
        drifts=tuple(drifts),
        warnings=tuple(warnings),
        checked_at=dt.datetime.now(dt.UTC),
    )


def render_drift_markdown(result: PresetCheckResult) -> str:
    """Render a concise Markdown report suitable for a GitHub issue body."""
    ts = result.checked_at.strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Preset bot drift detected",
        "",
        f"Checked **{result.checked_count}** presets on {ts} and found "
        f"**{len(result.drifts)}** mismatch(es):",
        "",
        "| Preset | Expected user_id | Expected app_id | Reason |",
        "|---|---|---|---|",
    ]
    for d in result.drifts:
        safe_reason = d.reason.replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| `{d.preset_key}` | `{d.expected_user_id}` | "
            f"`{d.expected_application_id}` | {safe_reason} |"
        )
    if result.warnings:
        lines.extend(["", "## Non-fatal source warnings", ""])
        for warn in result.warnings:
            lines.append(f"- {warn}")
    lines.extend(
        [
            "",
            "Review `src/community_watcher/presets.yaml`, verify any upstream changes against "
            "each bot's official site and Discord RPC endpoint, update `checked:` dates, and "
            "close this issue once resolved.",
        ]
    )
    return "\n".join(lines) + "\n"


async def run_cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify bundled preset bot IDs against Discord's application RPC endpoint."
    )
    parser.add_argument(
        "--presets",
        type=Path,
        default=DEFAULT_PRESETS_PATH,
        help="Path to presets.yaml (default: src/community_watcher/presets.yaml)",
    )
    parser.add_argument(
        "--rpc-base",
        default=DISCORD_RPC_BASE,
        help="Discord API base URL (default: https://discord.com/api/v10)",
    )
    parser.add_argument(
        "--no-check-sources",
        action="store_true",
        help="Skip optional vendor invite/llms.txt source checks (check Discord RPC only)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.15,
        help="Polite delay in seconds between preset checks (default: 0.15)",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Optional path to write Markdown drift report when drift is detected",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    result = await check_presets(
        presets_path=args.presets,
        rpc_base=args.rpc_base,
        check_sources=not args.no_check_sources,
        delay_seconds=max(0.0, args.delay),
    )
    for warn in result.warnings:
        print(f"WARNING: {warn}", file=sys.stderr)

    if result.ok:
        print(f"OK: verified {result.checked_count} preset(s) with 0 drifts.")
        return 0

    for d in result.drifts:
        print(f"DRIFT [{d.preset_key}]: {d.reason} ({d.source})", file=sys.stderr)
    if args.markdown_out is not None:
        args.markdown_out.write_text(render_drift_markdown(result), encoding="utf-8")
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    return asyncio.run(run_cli(argv))


if __name__ == "__main__":
    raise SystemExit(main())

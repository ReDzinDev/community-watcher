"""Command line of the live test kit. See docs/live-test.md."""

from __future__ import annotations

import argparse
import asyncio
import codecs
import datetime as dt
import json
import logging
import subprocess
import sys
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path

import discord
from scripts.live_test.helper_bot import DiscordError, HelperBot, RealDiscord, Refused
from scripts.live_test.judge import Status
from scripts.live_test.run import CHECKS, LiveTest, Report, Settings, failed
from scripts.live_test.watcher_process import WatcherProcess, bot_id_from_token

from community_watcher.config import DISCORD_WEBHOOK_URL_RE
from community_watcher.presets import load_presets

ROOT = Path(__file__).resolve().parents[2]


def _parse(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m scripts.live_test", description=__doc__)
    parser.add_argument("--server", required=True, help="ID of the empty test server")
    for name, what in (
        ("watcher-token", "Watcher's bot token"),
        ("helper-token", "the helper bot's token"),
        ("alert-webhook", "the webhook link of the alert channel, in another server"),
    ):
        parser.add_argument(f"--{name}-file", required=True, type=Path, help=f"file with {what}")
    for name, what in (
        ("heartbeat", "the ping link of a heartbeat service"),
        ("slack-webhook", "a Slack webhook link"),
        ("telegram-token", "a Telegram bot token"),
    ):
        parser.add_argument(f"--{name}-file", type=Path, help=f"file with {what} (optional)")
    parser.add_argument("--telegram-chat", help="Telegram chat ID, with --telegram-token-file")
    parser.add_argument(
        "--security-bot", default="beemo", choices=sorted(load_presets()), help="the bot to kick"
    )
    args = parser.parse_args(argv)
    if (args.telegram_token_file is None) != (args.telegram_chat is None):
        parser.error("--telegram-token-file and --telegram-chat go together")
    return args


def _read_secret(args: argparse.Namespace, name: str) -> str:
    path: Path | None = getattr(args, f"{name}_file")
    option = f"--{name.replace('_', '-')}-file"
    if path is None:
        return ""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise Refused(f"Can't read the file given with {option} ({type(exc).__name__}).") from None
    utf_16 = raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))  # `>` in PowerShell 5
    try:
        return raw.decode("utf-16" if utf_16 else "utf-8-sig").strip()
    except UnicodeDecodeError:
        raise Refused(f"The file given with {option} isn't plain text.") from None


async def prepare(bot: HelperBot, sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> str:
    """Get the helper into the alert server. Returns the role that Watcher will ping."""
    await bot.look_around()
    await bot.refuse_other_servers()
    if bot.alert_server not in await bot.servers():
        print(f"Add the helper bot to the alert server: {bot.invite_url(bot.alert_server)}")
        while bot.alert_server not in await bot.servers():
            await sleep(5)
    for _ in range(15):  # the role comes a moment after the bot
        role = await bot.alert_role()
        if role is not None:
            return role
        await sleep(2)
    raise Refused(
        "The helper bot has no role of its own in the alert server. Remove it there, run this "
        "again, and leave every permission ticked when you add it."
    )


async def _run(args: argparse.Namespace) -> int:
    helper_token = _read_secret(args, "helper_token")
    settings = {
        "DISCORD_TOKEN": _read_secret(args, "watcher_token"),
        "DISCORD_ALERT_WEBHOOK": _read_secret(args, "alert_webhook"),
        "HEARTBEAT_URL": _read_secret(args, "heartbeat"),
        "SLACK_WEBHOOK_URL": _read_secret(args, "slack_webhook"),
        "TELEGRAM_BOT_TOKEN": _read_secret(args, "telegram_token"),
    }
    secrets = [helper_token, *settings.values()]
    settings["TELEGRAM_CHAT_ID"] = args.telegram_chat or ""
    if not DISCORD_WEBHOOK_URL_RE.fullmatch(settings["DISCORD_ALERT_WEBHOOK"]):
        raise Refused("The alert webhook must be a https://discord.com/api/webhooks/... link.")
    watcher_id, helper_id = map(bot_id_from_token, (settings["DISCORD_TOKEN"], helper_token))
    if watcher_id == helper_id:
        raise Refused("Watcher and the helper bot need two different applications.")

    started = dt.datetime.now(dt.UTC)
    run_dir = ROOT / "data" / "live-test" / f"{started:%Y-%m-%d-%H%M%S}"
    api = RealDiscord(helper_token)
    try:
        await api.login()
        bot = HelperBot(api, test_server=args.server, webhook_url=settings["DISCORD_ALERT_WEBHOOK"])
        settings["DISCORD_WEBHOOK_MENTION_ROLE"] = await prepare(bot)
        settings["DISCORD_DM_USERS"] = bot.owner_id
        await bot.set_online(True)

        run_dir.mkdir(parents=True)
        preset = load_presets()[args.security_bot]
        test = LiveTest(
            bot,
            WatcherProcess(run_dir, {k: v for k, v in settings.items() if v}),
            Settings(
                watcher_id=watcher_id,
                bot_name=preset.name,
                bot_id=preset.user_id,
                bot_app_id=preset.application_id or preset.user_id,
                has_slack=bool(settings["SLACK_WEBHOOK_URL"]),
                has_telegram=bool(settings["TELEGRAM_BOT_TOKEN"]),
                has_heartbeat=bool(settings["HEARTBEAT_URL"]),
            ),
            secrets=[s for s in secrets if s],
            run_dir=run_dir,
            save=saver(run_dir, started, _version()),
        )
        report = await test.run()
    finally:
        await api.close()
    print(f"\n{(run_dir / 'results.md').read_text(encoding='utf-8')}")
    print(f"Saved in {run_dir}")
    return 1 if failed(report.results) or report.stopped_because else 0


def _version() -> str:
    """The commit under test, so that the result says what it is about."""

    def _git(*args: str) -> str:
        try:
            done = subprocess.run(  # noqa: S603
                ["git", "-C", str(ROOT), *args],  # noqa: S607
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError:  # no Git here: a downloaded copy
            return ""
        return done.stdout.strip()

    changed = " with uncommitted changes" if _git("status", "--porcelain", "--", "src") else ""
    return (_git("rev-parse", "HEAD") or "unknown commit") + changed


def saver(run_dir: Path, started: dt.datetime, version: str) -> Callable[[Report], None]:
    """Writes results.md and results.json. Neither has a name, an ID or a secret in it."""

    def _save(report: Report) -> None:
        counts = {
            status.value: n
            for status in Status
            if (n := sum(r.status is status for r in report.results.values()))
        }
        lines = [
            f"# Live test, {started:%Y-%m-%d %H:%M} UTC",
            "",
            f"- Tested: {version}, Python {sys.version.split()[0]}, "
            f"discord.py {discord.__version__}, {sys.platform}",
            f"- Result: {', '.join(f'{n} {name}' for name, n in counts.items())}",
        ]
        if report.stopped_because:
            lines.append(f"- **Ended early:** {report.stopped_because}")
        if report.left_behind:
            lines.append(
                f"- **Still in the test server:** {len(report.left_behind)} role(s) or channel(s) "
                "named cw-live-..., delete them by hand"
            )
        lines += ["", "| No. | Check | Result | Seconds | Note |", "|---|---|---|---|---|"]
        for key, number, what, _ in CHECKS:
            result = report.results[key]
            seconds = "" if result.seconds is None else f"{result.seconds:.1f}"
            status = result.status.value
            shown = status if result.status is Status.PASSED else f"**{status}**"
            lines.append(f"| {number or ''} | {what} | {shown} | {seconds} | {result.note} |")
        others = [f"{a.severity or 'no severity'}, {_kind(a.title)}" for a in report.others]
        lines += ["", f"Alerts that belong to no check: {'; '.join(others) or 'none'}", ""]
        (run_dir / "results.md").write_text("\n".join(lines), encoding="utf-8")
        data = {
            "started": started.isoformat(),
            "tested": version,
            "ended_early": report.stopped_because,
            "left_behind": len(report.left_behind),
            "checks": {
                key: {"status": r.status.value, "seconds": r.seconds, "note": r.note}
                for key, r in report.results.items()
            },
            "other_alerts": others,
        }
        (run_dir / "results.json").write_text(json.dumps(data, indent=2), encoding="utf-8")

    return _save


def _kind(title: str) -> str:
    """What an alert is about, without the names in its title."""
    for words in (
        "Bot added to", "Unusual sender", "Roles changed", "removed from", "is back online",
        "is back in", "is offline in", "on and off", "kicked from", "banned from", "left",
        "is gone", "can't be watched", "readable again", "no longer watched",
        "Can't check", "check recovered",
        "View Audit Log", "Audit-log", "Fatal error", "Saved settings", "delivery",
        "Webhook created", "Webhook moved", "dangerous permissions",
    ):  # fmt: skip
        if words in title:
            return f'"... {words} ..."'
    return "see the alert channel"


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    logging.getLogger("discord").setLevel(logging.CRITICAL)  # its messages can hold links
    args = _parse(argv)
    try:
        return asyncio.run(_run(args))
    except (Refused, ValueError) as exc:
        print(f"Not started: {exc}", file=sys.stderr)
    except discord.LoginFailure:
        print("Not started: Discord rejected the helper bot's token.", file=sys.stderr)
    except (DiscordError, OSError) as exc:
        reason = str(exc) if isinstance(exc, DiscordError) else type(exc).__name__
        print(f"Not started: {reason}.", file=sys.stderr)
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

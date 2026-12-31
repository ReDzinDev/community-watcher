"""The live test kit, against a simulated Discord with the real Watcher runtime in it."""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from aiohttp import web
from discord.http import Route
from scripts.live_test.__main__ import _version, main, prepare, saver  # pyright: ignore[reportPrivateUsage]
from scripts.live_test.helper_bot import (
    YES,
    ContentHidden,
    DiscordError,
    HelperBot,
    RealDiscord,
    Refused,
)
from scripts.live_test.judge import (
    Expectation,
    Result,
    SeenAlert,
    Status,
    id_after,
    judge,
    judge_all,
    parse_alert,
)
from scripts.live_test.run import CHECKS, LiveTest, Report, Settings, failed
from scripts.live_test.watcher_process import WatcherProcess, bot_id_from_token, secret_parts

from tests.live_test_sim import (
    ALERT_CHANNEL,
    BEEMO,
    HELPER,
    KIT_HOOK_TOKEN,
    NAMES,
    OWNER,
    SECOND,
    TEST_SERVER,
    WATCHER,
    WEBHOOK_URL,
    World,
)

SKILL = Path(__file__).resolve().parents[1] / ".claude" / "skills" / "verify" / "SKILL.md"
SECRET = "FAKE_SECRET_THAT_IS_LONG"
SEEN_BY_PERSON = {"dm", "slack", "heartbeat", "setup-status", "setup-refused"}
NOT_FROM_ALERTS = SEEN_BY_PERSON | {"permissions", "discover-check", "secrets", "kept-running"}


def _run(tmp_path: Path, **world_options: Any) -> tuple[Report, World]:
    world = World(tmp_path, **world_options)
    return _run_in(world), world


def _run_in(world: World, secrets: tuple[str, ...] = (SECRET, WEBHOOK_URL)) -> Report:
    async def _go() -> Report:
        bot = HelperBot(world, test_server=TEST_SERVER, webhook_url=WEBHOOK_URL)
        await bot.look_around()
        await bot.set_online(True)
        test = LiveTest(
            bot,
            world.watcher,
            Settings(WATCHER, "Beemo", BEEMO, BEEMO, has_slack=True, has_heartbeat=True),
            secrets=list(secrets),
            run_dir=world.tmp_path,
            save=lambda _: None,
            clock=world.time.clock(),
            log=lambda _: None,
        )
        return await test.run()

    return asyncio.run(_go())


def _with(report: Report, status: Status) -> set[str]:
    return {key for key, result in report.results.items() if result.status is status}


def _changes_in_test_server(world: World) -> list[tuple[str, str]]:
    return [
        (method, path)
        for method, path in world.requests
        if method != "GET" and ALERT_CHANNEL not in path and not path.startswith("/users/@me")
    ]


# --- A whole run ---


def test_a_good_watcher_passes_every_check(tmp_path: Path) -> None:
    report, world = _run(tmp_path)

    assert failed(report.results) == ["telegram"]  # not set up in this run
    assert report.results["telegram"].status is Status.NOT_RUN
    assert report.stopped_because == ""
    assert report.others == []
    # It cleaned up, left the test server, and the person's part stayed small.
    assert not [r for r in world.roles.values() if r.name.startswith("cw-live-")]
    assert world.channels == {} and report.left_behind == []
    assert TEST_SERVER not in world.helper_servers
    assert "/setup people add" in world.steps[1]  # the first thing typed in Discord
    assert len(world.steps) == 16
    assert world.time.now < 45 * 60
    # The bot stayed offline while Watcher could have reported it a second time.
    said = {m["content"]: int(m["id"]) for m in world.messages}
    start = next(i for text, i in said.items() if "Starting Watcher again" in text)
    end = next(i for text, i in said.items() if "online again. One RESOLVED" in text)
    assert end >= id_after(start, 300)


def test_a_slow_audit_log_is_waited_for(tmp_path: Path) -> None:
    report, _ = _run(tmp_path, audit_log_behind=12.0)
    assert failed(report.results) == ["telegram"]


def test_it_waits_for_its_role_in_the_alert_server(tmp_path: Path) -> None:
    async def _prepare(role_after: float) -> str:
        world = World(tmp_path, helper_has_role_after=role_after)
        bot = HelperBot(world, test_server=TEST_SERVER, webhook_url=WEBHOOK_URL)
        return await prepare(bot, world.time.sleep)

    assert asyncio.run(_prepare(10)) == "9"
    with pytest.raises(Refused, match="no role of its own"):
        asyncio.run(_prepare(1000))


def test_every_live_check_of_the_verify_skill_is_in_the_kit() -> None:
    section = SKILL.read_text(encoding="utf-8").partition("## 2. Live test-server checks")[2]
    listed = {int(n) for n in re.findall(r"^([0-9]+)\. \*\*", section, re.MULTILINE)}
    assert listed == set(range(1, 16))
    assert listed == {number for _, number, _, _ in CHECKS} - {0}


# Words in an alert as Discord gets it, and the checks it belongs to.
PLANTED = {
    "Beemo removed from": {"bot-kicked"},
    "[bot\\]\nAccount": {"post-bot"},
    "Helper is offline in": {"bot-offline"},
    "was removed by a prune": {"person-left"},
    "Helper is back online in": {"bot-online"},
    "can't be watched": {"channel-hidden"},
    "readable again": {"channel-back"},
    "Webhook created in": {"webhook-by-bot", "webhook-created", "webhook-while-down"},
    "Webhook moved to": {"webhook-moved"},
    '"cw\\-live\\-powerful"': {"role-created", "role-given"},
    '"cw\\-live\\-growing"': {"role-gained"},
    '"cw\\-live\\-renamed"': {"role-while-down"},
}
SLOW = (
    *("Helper is offline in", "was removed by a prune", "Helper is back online in"),
    *("can't be watched", "readable again"),
)


@pytest.mark.parametrize(
    ("delays", "status"),
    [([], Status.MISSING), ([500.0], Status.LATE), ([0.4, 100.0], Status.DUPLICATE)],
)
def test_planted_faults_are_caught(tmp_path: Path, delays: list[float], status: Status) -> None:
    late_by = [170.0] if status is Status.LATE else delays
    faults = {words: delays if words in SLOW else late_by for words in PLANTED}
    if status is Status.MISSING:
        # Without an offline alert there is nothing to restart with: tested below.
        del faults["Helper is offline in"]
    report, _ = _run(tmp_path, faults=faults)

    wanted = {key for words in faults for key in PLANTED[words]}
    silent = {"webhook-renamed", "role-harmless"}
    if status is Status.DUPLICATE:
        # The second alert came after the restart, or after the harmless change.
        wanted |= {"restart-quiet"} | silent
    could_not_look = silent if status is Status.MISSING else set[str]()  # nothing to go by
    assert _with(report, status) == wanted
    assert _with(report, Status.COULD_NOT_LOOK) == could_not_look
    assert set(failed(report.results)) == wanted | could_not_look | {"telegram"}


def test_without_an_offline_alert_the_restart_checks_are_not_passed(tmp_path: Path) -> None:
    report, _ = _run(tmp_path, faults={"Helper is offline in": []})

    assert _with(report, Status.MISSING) == {"bot-offline"}
    assert _with(report, Status.NOT_RUN) == {
        "bot-online",
        "restart-notice",
        "restart-quiet",
        "telegram",
    }


def test_silence_after_a_restart_only_counts_if_watcher_worked(tmp_path: Path) -> None:
    report, _ = _run(tmp_path, faults={"Carried over from before restart": []})
    assert report.results["restart-notice"].status is Status.MISSING
    assert report.results["restart-quiet"].status is Status.COULD_NOT_LOOK


# --- When the kit can't look ---


def test_short_reading_gap_is_made_up_for(tmp_path: Path) -> None:
    report, _ = _run(tmp_path, unreadable=(400.0, 440.0))
    assert failed(report.results) == ["telegram"]


@pytest.mark.parametrize(
    "moment", ["Sending 5", "goes offline now", "Kicking Beemo", "also arrive"]
)
def test_nothing_passes_that_could_not_be_read(tmp_path: Path, moment: str) -> None:
    report, world = _run(tmp_path, unreadable_after=moment)

    said = [m["content"] for m in world.messages]
    since = next(i for i, text in enumerate(said) if moment in text)
    # A check may pass if the reading went on until this was said.
    seen_whole = {
        "test-alerts": "Starting Watcher.",
        "setup-test-alerts": "`/setup status`. Does it",
        "bot-added": "Give your second account",
        "person-admin": "As your **second account**",
        "harmless-bot-added": "`/setup bot-detect`",
        "person-role-added": "Powerful role removed",
        "person-role-removed": "Kicking Beemo",
    }
    for key in _with(report, Status.PASSED) - NOT_FROM_ALERTS:
        until = next(i for i, text in enumerate(said) if seen_whole[key] in text)
        assert until <= since, f"{key} passed, but nobody could read the alerts"
    assert not _with(report, Status.PASSED) & {
        "bot-kicked",
        "bot-back",
        "bot-offline",
        "restart-quiet",
        "post-bot",
        "person-left",
    }


def test_the_run_ends_if_the_alerts_cannot_be_read_any_more(tmp_path: Path) -> None:
    report, _ = _run(tmp_path, unreadable_after="Your second account left")
    assert report.stopped_because == ""
    assert _with(report, Status.COULD_NOT_LOOK) == {
        "bot-offline",
        "bot-online",
        "channel-back",
        "channel-hidden",
        "person-left",
        "person-while-down",
        "post-while-down",
        "restart-notice",
        "restart-quiet",
        "role-while-down",
        "webhook-while-down",
    }


def test_hidden_alert_text_stops_the_run(tmp_path: Path) -> None:
    report, world = _run(tmp_path, content_visible=False)
    assert "Message Content Intent" in report.stopped_because
    assert _with(report, Status.PASSED) == {"permissions", "discover-check"} | (
        _with(report, Status.PASSED) & {"secrets"}
    )
    assert _changes_in_test_server(world) == []


def test_watcher_that_stops_by_itself_ends_the_run(tmp_path: Path) -> None:
    report, _ = _run(tmp_path, watcher_dies_at=600.0)
    assert report.results["kept-running"].status is Status.WRONG
    assert "stopped by itself" in report.stopped_because
    assert report.results["person-left"].status is Status.NOT_RUN


def test_a_rejected_watcher_token_ends_the_run_at_once(tmp_path: Path) -> None:
    report, world = _run(tmp_path, watcher_token_rejected=True)
    assert "rejected Watcher's token" in report.stopped_because
    assert report.results["permissions"].status is Status.PASSED
    assert world.time.now < 60


# --- Where it refuses to run ---


@pytest.mark.parametrize(
    ("options", "why"),
    [
        ({"member_count": 9}, "9 members"),
        ({"member_count": None}, "didn't say how many"),
        ({"other_servers": ("400000000000000003",)}, "1 other server"),
        ({"answers_no": ("This test will use",)}, "didn't confirm"),
        ({"ignored_steps": ("This test will use",)}, "didn't confirm"),
    ],
)
def test_it_changes_nothing_in_a_server_it_refuses(
    tmp_path: Path, options: dict[str, Any], why: str
) -> None:
    report, world = _run(tmp_path, **options)
    assert why in report.stopped_because
    assert _changes_in_test_server(world) == []
    assert TEST_SERVER not in world.helper_servers  # it doesn't stay there either


def test_it_refuses_alerts_inside_the_test_server_and_kicking_the_owner(tmp_path: Path) -> None:
    async def _go() -> None:
        bot = HelperBot(World(tmp_path), test_server="400000000000000002", webhook_url=WEBHOOK_URL)
        with pytest.raises(Refused, match="another server"):
            await bot.look_around()
        world = World(tmp_path)
        bot = HelperBot(world, test_server=TEST_SERVER, webhook_url=WEBHOOK_URL)
        await bot.look_around()
        for user_id in (OWNER, HELPER):
            with pytest.raises(Refused):
                await bot.kick(user_id)
        assert _changes_in_test_server(world) == []

    asyncio.run(_go())


def test_a_grown_server_is_noticed_before_a_kick(tmp_path: Path) -> None:
    world = World(tmp_path)

    async def _grow() -> None:
        world.member_count = 100

    world.time.later(290, _grow)
    report = _run_in(world)
    assert report.results["bot-added"].status is not Status.NOT_RUN  # it had begun
    assert "100 members" in report.stopped_because
    assert {BEEMO, SECOND} <= world.members.keys()
    assert world.channels == {}  # it still cleaned up


# --- What the person does or doesn't do ---


def test_without_a_second_account_those_checks_are_not_run(tmp_path: Path) -> None:
    report, world = _run(tmp_path, people_choice=OWNER)
    assert _with(report, Status.NOT_RUN) == {
        "person-admin",
        "person-kicked",
        "person-back",
        "person-left",
        "setup-refused",
        "telegram",
    }
    assert OWNER in world.members and SECOND in world.members


def test_steps_nobody_does_are_not_run_and_the_rest_goes_on(tmp_path: Path) -> None:
    report, _ = _run(tmp_path, ignored_steps=("Add Beemo,", "Join again", "`/setup bot-add`"))
    assert _with(report, Status.NOT_RUN) == {
        "harmless-bot-added",
        "bot-kicked",
        "bot-back",
        "dm",
        "slack",
        "telegram",
        "bot-offline",
        "bot-online",
        "restart-notice",
        "restart-quiet",
        "person-back",
        "person-while-down",
        "person-left",
    }
    assert report.results["person-kicked"].status is Status.PASSED
    assert report.results["post-while-down"].status is Status.PASSED


def test_samples_nobody_asked_for_are_not_missing(tmp_path: Path) -> None:
    report, _ = _run(tmp_path, ignored_steps=("Type `/setup test-alerts`",))
    assert _with(report, Status.NOT_RUN) == {"setup-test-alerts", "telegram"}


def test_the_person_sees_who_will_be_kicked(tmp_path: Path) -> None:
    _, world = _run(tmp_path, answers_no=("This test will use",))
    assert "It will kick **Second**" in next(s for s in world.steps if "This test will use" in s)


def test_a_no_is_not_a_pass(tmp_path: Path) -> None:
    report, _ = _run(tmp_path, answers_no=("also arrive", "Did it?"), helper_low_rank=True)
    assert _with(report, Status.WRONG) == {"dm", "slack", "heartbeat"}
    assert report.results["bot-kicked"].status is Status.PASSED  # after moving its role up


def test_a_secret_in_the_log_is_found(tmp_path: Path) -> None:
    report, _ = _run(tmp_path, secret_in_log=SECRET)
    assert report.results["secrets"].status is Status.WRONG
    assert SECRET not in report.results["secrets"].note


def test_the_kits_own_webhooks_are_searched_for_too(tmp_path: Path) -> None:
    report, _ = _run(tmp_path, secret_in_log=KIT_HOOK_TOKEN)
    assert report.results["secrets"].status is Status.WRONG


def test_a_secret_that_cannot_be_searched_for_is_no_pass(tmp_path: Path) -> None:
    report = _run_in(World(tmp_path), secrets=(SECRET, "https://ping.example.com/a"))
    assert report.results["secrets"].status is Status.COULD_NOT_LOOK


def test_the_saved_result_names_nobody(tmp_path: Path) -> None:
    report, _ = _run(tmp_path, ignored_steps=("Leave the test server",))
    report.others.append(SeenAlert(1, "MEDIUM", False, False, "Second left My_Test.Server"))
    started = dt.datetime(2026, 12, 7, 12, 0, tzinfo=dt.UTC)
    saver(tmp_path, started, "abc123")(report)

    for name in ("results.md", "results.json"):
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert not re.search(r"[0-9]{15,21}", text)
        assert not [n for n in (*NAMES.values(), "My_Test") if re.search(rf"\b{n}\b", text)
                    and n not in {"Watcher", "Second"}]  # fmt: skip
        assert "Second left" not in text and SECRET not in text
        assert "abc123" in text


# --- Judging one alert ---

START_ID = 1_400_000_000_000_000_000
EXPECTED = Expectation(
    START_ID, 10.0, words=("removed from", "42"), severity="HIGH", mention=True,
    needs={"who did it": f"kicked by Z ({OWNER})"},
)  # fmt: skip


def _alert(
    after: float, text: str = f"X removed from Y\nX (42): kicked by Z ({OWNER})", **changes: Any
) -> SeenAlert:
    alert = SeenAlert(id_after(START_ID, after), "HIGH", False, True, text)
    return replace(alert, **changes)


@pytest.mark.parametrize(
    ("alerts", "looked_for", "status"),
    [
        ([_alert(3)], 200, Status.PASSED),
        ([_alert(10)], 200, Status.PASSED),
        ([_alert(10.1)], 200, Status.LATE),
        ([], 200, Status.MISSING),
        ([], 9, Status.COULD_NOT_LOOK),
        ([_alert(3)], 100, Status.COULD_NOT_LOOK),  # too soon to rule out a second one
        ([_alert(3), _alert(60)], 200, Status.DUPLICATE),
        ([_alert(-1)], 200, Status.MISSING),  # from before the action
        ([_alert(3, is_test=True)], 200, Status.MISSING),
        ([_alert(3, severity="MEDIUM")], 200, Status.WRONG),
        ([_alert(3, mention=False)], 200, Status.WRONG),
        ([_alert(3, "X removed from Y\nX (42): not found")], 200, Status.WRONG),
    ],
)
def test_judging(alerts: list[SeenAlert], looked_for: float, status: Status) -> None:
    assert judge(EXPECTED, alerts, id_after(START_ID, looked_for)).status is status


def test_what_an_alert_lacks_is_told_without_ids() -> None:
    result = judge(EXPECTED, [_alert(3, "X removed from Y\nX (42)")], id_after(START_ID, 200))
    assert result.status is Status.WRONG
    assert "who did it" in result.note and OWNER not in result.note


def test_an_alert_that_comes_too_early_is_wrong() -> None:
    exp = replace(EXPECTED, within=1000, not_before=600)
    assert judge(exp, [_alert(500)], id_after(START_ID, 2000)).status is Status.WRONG


def test_silence_is_only_a_pass_when_it_was_watched() -> None:
    proof = replace(EXPECTED, words=("Watching",))
    quiet = Expectation(START_ID, 300, words=("removed from",), silent_if="proof")
    started = _alert(3, "Watching 1 bots\nkicked by")
    for alerts, looked_for, status in (
        ([started], 300, Status.PASSED),
        ([started], 200, Status.COULD_NOT_LOOK),
        ([], 300, Status.COULD_NOT_LOOK),
        ([started, _alert(100)], 300, Status.DUPLICATE),
    ):
        results = judge_all(
            {"proof": proof, "quiet": quiet}, alerts, id_after(START_ID, looked_for)
        )
        assert results["quiet"].status is status


def test_reading_an_alert_undoes_discords_escaping() -> None:
    seen = parse_alert(1, "<@&123> **[HIGH] Bot added to a\\_b​.c**\nBy: x\\-y (1)")
    assert (seen.severity, seen.mention, seen.is_test) == ("HIGH", True, False)
    assert seen.text == "Bot added to a_b.c\nBy: x-y (1)"
    assert parse_alert(1, "**[TEST] [LOW] Hi**").is_test
    assert parse_alert(1, "something else").severity == ""


# --- The real parts under the simulation ---


def test_real_discord_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[str, str, Any]] = []

    async def _answer(request: web.Request) -> web.Response:
        body = await request.json() if request.can_read_body else None
        seen.append((request.method, str(request.rel_url), body))
        assert request.headers["Authorization"] == "Bot FAKE_HELPER_TOKEN"
        answers: dict[str, Any] = {
            "/users/@me": {"id": HELPER, "username": "h", "discriminator": "0", "avatar": None},
            "/applications/@me": {
                "id": HELPER, "name": "h", "description": "", "icon": None, "bot_public": False,
                "bot_require_code_grant": False, "verify_key": "", "flags": 0, "team": None,
                "owner": {"id": OWNER, "username": "o", "discriminator": "0", "avatar": None},
            },
            "/channels/5/messages": [{"id": "7", "webhook_id": "111111111111111111"}],
        }  # fmt: skip
        answer = answers.get(request.path.removeprefix("/oauth2"))
        return web.Response(
            body=json.dumps(answer or {"message": "secret text"}).encode(),
            status=200 if answer else 404,
            headers={"Content-Type": "application/json"},
        )

    async def _go() -> None:
        app = web.Application()
        app.router.add_route("*", "/{path:.*}", _answer)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        server: Any = site._server  # pyright: ignore[reportPrivateUsage]
        port = server.sockets[0].getsockname()[1]
        monkeypatch.setattr(Route, "BASE", f"http://127.0.0.1:{port}")
        api = RealDiscord("FAKE_HELPER_TOKEN")
        try:
            await api.login()
            seen.clear()
            await api.call("GET", "/channels/5/messages", params={"after": 6, "limit": 100})
            await api.call("POST", "/channels/5/messages", json={"content": "hi"})
            with pytest.raises(DiscordError) as error:
                await api.call("PUT", "/webhooks/1/FAKE_SECRET")
            assert error.value.status == 404 and str(error.value) == "Discord answered 404"
            assert error.value.__cause__ is None

            bot = HelperBot(api, test_server=TEST_SERVER, webhook_url=WEBHOOK_URL)
            bot.alert_channel = "5"
            bot._alert_webhook = "111111111111111111"  # pyright: ignore[reportPrivateUsage]
            with pytest.raises(ContentHidden):
                await bot.read_alerts(6)
            with pytest.raises(DiscordError):
                await api.call("PUT", f"/x/{bot._reactions(7, YES).rpartition('/')[2]}")  # pyright: ignore[reportPrivateUsage]
            await runner.cleanup()  # nobody there any more
            with pytest.raises(DiscordError, match="didn't answer"):
                await api.call("GET", "/users/@me")
        finally:
            await api.close()
            await runner.cleanup()

    asyncio.run(_go())
    assert seen[0] == ("GET", "/channels/5/messages?after=6&limit=100", None)
    assert seen[1] == ("POST", "/channels/5/messages", {"content": "hi"})
    assert seen[-1][1] == "/x/%E2%9C%85"


def test_watcher_process_runs_the_checkout_with_only_its_own_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DISCORD_TOKEN", "FAKE_OTHER_TOKEN")
    monkeypatch.setenv("CONFIG_PATH", "elsewhere.yaml")
    watcher = WatcherProcess(tmp_path, {})
    code, out = asyncio.run(watcher.cli("permissions", "--application-id", WATCHER))
    assert code == 0 and "Permissions integer: 66688" in out
    assert b"Permissions integer" in watcher.written()["watcher.log"]  # searched for secrets

    assert not watcher.stopped_by_itself
    watcher.start()  # no token among its settings: it stops before it connects anywhere
    process = watcher._process  # pyright: ignore[reportPrivateUsage]
    assert process is not None and process.wait(30) == 78
    assert watcher.stopped_by_itself
    assert b"DISCORD_TOKEN" in watcher.written()["watcher.log"]
    watcher.stop()
    assert not watcher.stopped_by_itself


def test_secret_parts() -> None:
    bot_part = base64.b64encode(WATCHER.encode()).decode().rstrip("=")
    token = f"{bot_part}.FAKE12.FAKE_dummy-part-that-is-secret"
    heartbeat = "https://hc-ping.example.com/fake-uuid-123"
    # Public IDs are left out: Watcher may write those.
    assert secret_parts("\ufeff" + token) == ["FAKE_dummy-part-that-is-secret"]
    assert secret_parts(WEBHOOK_URL) == ["FAKE_WEBHOOK_SECRET_VALUE"]
    assert secret_parts(heartbeat) == ["fake-uuid-123"]
    assert secret_parts("https://ping.example.com/fake123456") == ["fake123456"]
    assert "fake123" in secret_parts("https://ping.example.com/?t=fake123")
    assert secret_parts("https://ping.example.com/") == []
    assert bot_id_from_token(token) == WATCHER
    with pytest.raises(ValueError, match="isn't a Discord bot token"):
        bot_id_from_token("FAKE")


def test_bad_input_starts_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    part = base64.b64encode(WATCHER.encode()).decode().rstrip("=")
    (tmp_path / "token").write_text(f"{part}.FAKE.FAKE_SECRET", encoding="utf-16")  # PowerShell
    (tmp_path / "webhook").write_text(WEBHOOK_URL, encoding="utf-8")
    args = ["--server", TEST_SERVER, "--watcher-token-file", str(tmp_path / "token")]
    args += ["--helper-token-file", str(tmp_path / "token"), "--alert-webhook-file"]
    assert main([*args, str(tmp_path / "webhook")]) == 2  # the same bot twice
    assert main([*args, str(tmp_path / "token")]) == 2
    assert main([*args, str(tmp_path / "nothing")]) == 2
    err = capsys.readouterr().err
    assert "two different applications" in err and "FAKE" not in err
    assert "given with --alert-webhook-file (FileNotFoundError)" in err


def test_the_version_is_unknown_without_git(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", "")
    assert _version() == "unknown commit"


def test_only_passes_and_what_no_bot_can_test_count_as_fine() -> None:
    results = {status.value: Result(status) for status in Status}
    assert set(failed(results)) == {
        "late", "missing", "duplicate", "wrong", "couldn't look", "not run"
    }  # fmt: skip

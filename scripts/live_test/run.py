"""The live test, step by step: do something, note when, and look for Watcher's alert."""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path

import yaml
from scripts.live_test.helper_bot import (
    AUDIT_BOT_ADD,
    AUDIT_ROLE_UPDATE,
    BAN,
    KICK,
    MANAGE_ROLES,
    ContentHidden,
    DiscordError,
    HelperBot,
    Refused,
    bot_invite,
)
from scripts.live_test.judge import (
    DUPLICATE_WINDOW,
    Expectation,
    Result,
    SeenAlert,
    Status,
    id_after,
    judge_all,
    unexpected,
)
from scripts.live_test.watcher_process import Watcher, secret_parts

from community_watcher.health import EX_CONFIG

# How long an alert may take, from section 13 of the spec. Watcher looks every 2 minutes, and
# MEDIUM and "resolved" alerts wait for a quiet look, at most 4 minutes.
LIVE = 10.0
SWEEP = 150.0
AFTER_A_LOOK = 390.0
OFFLINE_AFTER = 600.0
OFFLINE_LATEST = OFFLINE_AFTER + AFTER_A_LOOK + 120.0
HIDDEN_AFTER = 300.0
HIDDEN_LATEST = HIDDEN_AFTER + AFTER_A_LOOK + 120.0
QUIET = 300.0  # two looks and some
STARTUP = 90.0
LATE_BY = 180.0  # how much longer to wait, to tell a late alert from a missing one
FIRST_LOOK = 150.0  # until a new channel has been read once, so that posts are seen live
HEARTBEAT_WAIT = 720.0

READ_EVERY = 2.0
PERSON_WAIT = 900.0
AUDIT_LOG_WAIT = 30.0

GAP = "The run ended before this check."
SKIPPED = "Nobody did this step in time."
NOT_SET_UP = "Not set up for this run."
SAID_NO = "You answered no."

# Key, number in the verify skill's list, what is checked, and why the kit can't (if it can't).
CHECKS: tuple[tuple[str, int, str, str], ...] = (
    ("permissions", 1, "`permissions` asks for 4 intents and 66688, and its link works", ""),
    ("discover-check", 2, "`check` accepts what `discover` prints, unchanged", ""),
    ("test-alerts", 3, "`test-alerts` sends 5 samples that ping nobody", ""),
    ("dm", 3, "An alert also arrives as a direct message (seen by you)", ""),
    ("slack", 3, "An alert also arrives in Slack (seen by you)", ""),
    ("telegram", 3, "An alert also arrives in Telegram (seen by you)", ""),
    ("bot-kicked", 4, "Security bot kicked: HIGH, says who did it", ""),
    ("bot-back", 4, "Security bot back: one RESOLVED", ""),
    ("bot-offline", 5, "Watched bot offline for 10 minutes: one MEDIUM", ""),
    ("bot-online", 5, "Watched bot online again for 10 minutes: one RESOLVED", ""),
    ("restart-notice", 6, "Restart: the startup notice lists the open problem", ""),
    ("restart-quiet", 6, "Restart: the open problem isn't reported again", ""),
    ("post-bot", 7, "New bot posts in a read-only channel: HIGH, once", ""),
    ("post-webhook", 7, "New webhook posts in a read-only channel: HIGH", ""),
    ("post-while-down", 7, "Post made while Watcher was stopped: HIGH after it starts", ""),
    (
        "announcement",
        7,
        "New sender in an announcement channel",
        "Only servers with Community turned on have one. Watcher treats it like a read-only one.",
    ),
    ("bot-added", 8, "Bot added with Ban, Kick and Manage Roles: HIGH, says who did it", ""),
    ("harmless-bot-added", 8, "Bot added without such permissions: LOW", ""),
    ("heartbeat", 9, "Watcher stopped: your heartbeat service warns you (seen by you)", ""),
    (
        "container",
        9,
        "`docker stop` on the container image",
        "The kit runs Watcher from the checkout. CI builds the image and runs `check` in it.",
    ),
    ("secrets", 10, "No token or webhook in Watcher's log, database or alerts", ""),
    (
        "setup-replies",
        10,
        "No token or webhook in `/setup` replies",
        "Only the person who typed the command sees them. The unit tests cover it.",
    ),
    ("setup-refused", 11, "`/setup` refuses an administrator who isn't the owner", ""),
    ("setup-status", 11, "`/setup status` shows what you set up (seen by you)", ""),
    ("setup-test-alerts", 11, "`/setup test-alerts` sends 5 samples that ping nobody", ""),
    ("person-admin", 12, "Watched person gets Administrator: HIGH, says who did it", ""),
    ("person-role-added", 12, "Watched person gets a powerful role: HIGH", ""),
    ("person-role-removed", 12, "Watched person loses it: HIGH", ""),
    ("person-kicked", 12, "Watched person kicked: HIGH, says who did it", ""),
    ("person-back", 12, "Watched person back: one RESOLVED", ""),
    (
        "person-while-down",
        12,
        "Role change while Watcher was stopped: found after it starts (so `/setup` choices "
        "survive a restart)",
        "",
    ),
    ("person-left", 12, "Watched person leaves: MEDIUM", ""),
    ("webhook-created", 13, "Webhook made in a read-only channel: HIGH, says who did it", ""),
    ("webhook-by-bot", 13, "Webhook made by a bot in an ordinary channel: LOW", ""),
    ("webhook-moved", 13, "Webhook moved into a read-only channel: HIGH", ""),
    ("webhook-renamed", 13, "Webhook renamed: no alert", ""),
    ("webhook-while-down", 13, "Webhook made while Watcher was stopped: found after it starts", ""),
    ("role-created", 14, "New role with dangerous permissions: HIGH, says who did it", ""),
    (
        "role-given",
        14,
        "Someone who isn't a watched person gets that role: HIGH, says who gave it",
        "",
    ),
    ("role-gained", 14, "Role gains one such permission: MEDIUM, says which", ""),
    ("role-harmless", 14, "Role renamed, and the permission taken away: no alert", ""),
    ("role-while-down", 14, "Role gains one while Watcher was stopped: found after it starts", ""),
    ("channel-hidden", 15, "Watched channel hidden from Watcher: one MEDIUM, says why", ""),
    ("channel-back", 15, "Watcher can view it again: one RESOLVED", ""),
    ("kept-running", 0, "Watcher never stopped by itself", ""),
)
DOWN_CHECKS = ("post-while-down", "webhook-while-down", "role-while-down", "person-while-down")
PERSON_CHECKS = tuple(key for key, *_ in CHECKS if key.startswith("person-"))


@dataclass(frozen=True, slots=True)
class Settings:
    watcher_id: str
    bot_name: str  # the security bot that gets kicked
    bot_id: str
    bot_app_id: str
    has_slack: bool = False
    has_telegram: bool = False
    has_heartbeat: bool = False


@dataclass
class Clock:
    now: Callable[[], float] = time.monotonic
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep


@dataclass
class Report:
    results: dict[str, Result] = field(default_factory=dict[str, Result])
    others: list[SeenAlert] = field(default_factory=list[SeenAlert])
    left_behind: list[str] = field(default_factory=list[str])
    stopped_because: str = ""


class _Stop(Exception):
    """The rest of the run would tell us nothing."""


class LiveTest:
    def __init__(
        self,
        bot: HelperBot,
        watcher: Watcher,
        settings: Settings,
        *,
        secrets: list[str],
        run_dir: Path,
        save: Callable[[Report], None],
        clock: Clock | None = None,
        log: Callable[[str], None] = print,
    ) -> None:
        self._bot = bot
        self._watcher = watcher
        self._set = settings
        self._secrets = {secret: secret_parts(secret) for secret in secrets}
        self._dir = run_dir
        self._save = save
        self._clock = clock or Clock()
        self._log = log
        self._expected: dict[str, Expectation] = {}
        self._decided: dict[str, Result] = {}
        self._alerts: list[SeenAlert] = []
        self._read_to = 0
        # Every alert up to this Discord ID has been read. It follows from the ID of the
        # kit's newest message and the time since then, so it is never too far ahead.
        self._looked_until = 0
        self._newest: tuple[int, float] = (0, 0.0)
        self._steps = 0
        self._should_run = False  # Watcher
        self._confirmed = False  # the test server
        self._person = ""
        self._second_account = False
        self._powerful = self._growing = ""  # roles
        self._no_check: list[Expectation] = []  # alerts the steps bring that nothing is checked on
        self._bot_watched = False
        self._helper_watched = False
        self._restarted_at = 0.0
        self._channel = ""
        self._to_hide = ""  # another read-only channel, where nobody posts
        self._to_hide_made_at = 0.0

    # --- Reading and waiting ---

    async def _mark(self, text: str, *, ping: bool = False) -> int:
        """Say it in the alert channel: the message's ID is when the check started."""
        message_id = await self._bot.say(text, ping=ping)
        self._newest = (message_id, self._clock.now())
        self._read_to = self._read_to or message_id
        self._log(text)
        return message_id

    async def _read(self) -> None:
        known, since = self._newest
        reached = id_after(known, self._clock.now() - since)
        try:
            alerts, self._read_to = await self._bot.read_alerts(self._read_to)
        except DiscordError:
            return  # `_looked_until` stays where it was
        except ContentHidden:
            raise _Stop(
                "The helper bot can't read the text of the alerts. Turn on Message Content "
                "Intent for it in the Developer Portal (Bot page), then start again."
            ) from None
        self._alerts.extend(alerts)
        self._looked_until = max(self._looked_until, reached)

    def _arrived(self, key: str) -> bool:
        exp = self._expected.get(key)
        return exp is not None and sum(map(exp.matches, self._alerts)) >= exp.count

    def _check_watcher(self) -> None:
        if self._should_run and self._watcher.stopped_by_itself:
            self._decided["kept-running"] = Result(Status.WRONG, "It exited. See watcher.log.")
            raise _Stop("Watcher stopped by itself. See watcher.log.")

    async def _wait_for(self, *keys: str) -> None:
        """Until each alert is here, or is so late that it won't come."""
        waiting = [key for key in keys if key in self._expected]
        give_up = self._clock.now() + LATE_BY
        give_up += max((self._expected[key].within + LATE_BY for key in waiting), default=0)
        while self._clock.now() < give_up:
            self._check_watcher()
            await self._read()
            waiting = [
                key
                for key in waiting
                if not self._arrived(key)
                and self._looked_until
                < id_after(self._expected[key].start_id, self._expected[key].within + LATE_BY)
            ]
            if not waiting:
                return
            await self._clock.sleep(READ_EVERY)

    async def _pause(self, seconds: float) -> None:
        end = self._clock.now() + seconds
        while (left := end - self._clock.now()) > 0:
            self._check_watcher()
            await self._clock.sleep(min(left, READ_EVERY))
        await self._read()

    async def _until(
        self,
        done: Callable[[], Awaitable[bool]],
        limit: float = PERSON_WAIT,
        every: float = READ_EVERY,
    ) -> bool:
        end = self._clock.now() + limit
        while self._clock.now() < end:
            self._check_watcher()
            try:
                if await done():
                    return True
            except DiscordError as exc:
                if exc.status == 401:
                    raise
            await self._clock.sleep(every)
        return False

    # --- The person ---

    async def _step(self, text: str) -> int:
        self._steps += 1
        return await self._mark(f"**Step {self._steps}.** {text}", ping=True)

    async def _ask(self, text: str, limit: float = PERSON_WAIT) -> bool | None:
        """A question answered with a click on one of two reactions."""
        message_id = await self._step(text)
        await self._bot.add_answers(message_id)
        answer: bool | None = None

        async def _answered() -> bool:
            nonlocal answer
            answer = await self._bot.answer(message_id)
            return answer is not None

        await self._until(_answered, limit)
        return answer

    async def _ask_check(self, text: str, *keys: str, limit: float = PERSON_WAIT) -> None:
        result = {
            True: Result(Status.PASSED, "Seen by you, not timed."),
            False: Result(Status.WRONG, SAID_NO),
            None: Result(Status.NOT_RUN, "Nobody answered."),
        }[await self._ask(text, limit)]
        self._decided.update(dict.fromkeys(keys, result))

    async def _setup_change(self, after: int, *words: str) -> str:
        """Watcher reports each `/setup` change. The text of the one with `words`, or ""."""
        found: list[str] = []

        async def _seen() -> bool:
            await self._read()
            found.extend(
                a.text
                for a in self._alerts
                if a.message_id > after
                and a.title.startswith("Watcher setup updated in")
                and all(word in a.text for word in words)
            )
            return bool(found)

        await self._until(_seen)
        return found[0] if found else ""

    # --- Bookkeeping ---

    def _skip(self, reason: str, *keys: str) -> None:
        self._decided.update(dict.fromkeys(keys, Result(Status.NOT_RUN, reason)))

    async def _try(self, part: Callable[[], Awaitable[None]], *keys: str) -> None:
        """Run one part. If Discord refuses something in it, the checks it still had to do
        weren't run, and the rest goes on."""
        try:
            await part()
        except DiscordError as exc:
            missed = [k for k in keys if k not in self._expected and k not in self._decided]
            self._skip(f"{exc}.", *missed)
            self._log(f"{exc}. Not run: {', '.join(missed) or 'nothing'}.")

    # --- The run ---

    async def run(self) -> Report:
        report = Report()
        parts = (
            self._try_the_commands,
            self._start_watcher,
            self._set_up,
            self._live_checks,
            self._restart,
            self._back_online,
            self._heartbeat,
        )
        try:
            await self._mark(
                "**Watcher live test.** Keep this channel open: each step is written here, and "
                "Watcher's alerts arrive below it."
            )
            for part in parts:
                await part()
                self._fill_in(report)
                self._save(report)
            self._decided["kept-running"] = Result(Status.PASSED)
        except (_Stop, Refused) as exc:
            report.stopped_because = str(exc)
        except DiscordError as exc:
            report.stopped_because = f"{exc}."
        except BaseException as exc:
            report.stopped_because = f"The kit stopped: {type(exc).__name__}."
            raise
        finally:
            self._should_run = False
            self._watcher.stop()
            self._scan_for_secrets()
            self._fill_in(report)
            self._save(report)
            try:
                if self._confirmed:
                    report.left_behind = ["unknown"]
                    report.left_behind = await self._bot.clean_up()
                if not report.left_behind:
                    await self._bot.leave_test_server()
            except DiscordError as exc:
                self._log(f"Cleaning up: {exc}.")
            self._save(report)
        return report

    async def _try_the_commands(self) -> None:
        code, out = await self._watcher.cli("permissions", "--application-id", self._set.watcher_id)
        intents = re.findall(r"^  - (Guild.*?)\r?$", out, re.MULTILINE)
        wanted = ["Guilds", "Guild Moderation", "Guild Presences (privileged)", "Guild Messages"]
        link = re.search(r"^Invite URL: (https://discord\.com/\S+)", out, re.MULTILINE)
        if code or link is None:
            self._decided["permissions"] = Result(Status.WRONG, f"It ended with code {code}.")
            raise _Stop("`community-watcher permissions` failed. See watcher.log.")

        self._decided["permissions"] = (
            Result(Status.PASSED)
            if sorted(intents) == sorted(wanted) and "Permissions integer: 66688" in out
            else Result(Status.WRONG, "It asks for something else.")
        )

        await self._step(f"Add Watcher to the test server: <{link[1]}>")
        config = ""

        async def _joined() -> bool:
            nonlocal config
            code, config = await self._watcher.cli("discover")
            if code == EX_CONFIG:  # waiting won't help, as it does while it is in no server
                raise _Stop(
                    "`community-watcher discover` failed. Discord probably rejected Watcher's "
                    "token. See watcher.log."
                )
            return code == 0

        if not await self._until(_joined, every=10):
            raise _Stop("Watcher wasn't added to the test server.")
        if [str(s["id"]) for s in yaml.safe_load(config)["servers"]] != [self._bot.test_server]:
            raise Refused("Watcher must be in the test server and in no other server.")

        path = self._dir / "discovered.yaml"
        path.write_text(config, encoding="utf-8")
        code, _ = await self._watcher.cli("check", "--config", str(path))
        self._decided["discover-check"] = (
            Result(Status.PASSED) if code == 0 else Result(Status.WRONG, f"It ended with {code}.")
        )
        if code:
            raise _Stop("`community-watcher check` failed. See watcher.log.")
        start = await self._mark("Sending 5 samples with `test-alerts`.")
        self._expected["test-alerts"] = _samples(start, 60)
        await self._watcher.cli("test-alerts", "--config", str(path))
        await self._wait_for("test-alerts")

    async def _start_watcher(self) -> None:
        start = await self._mark("Starting Watcher.")
        self._watcher.start()
        self._should_run = True

        async def _notice() -> bool:
            await self._read()
            return any(a.message_id > start and "Watching " in a.title for a in self._alerts)

        if not await self._until(_notice, STARTUP + LATE_BY):
            raise _Stop("Watcher's startup notice didn't arrive. See watcher.log.")

    async def _set_up(self) -> None:
        step = await self._step(
            "In the test server, as the owner, type `/setup people add` and pick your second "
            "account. (No second account? Pick yourself. Some checks are skipped then.)"
        )
        # The last ID in it is the person's: "Watching person: name (ID)."
        ids = re.findall(r"[0-9]{15,21}", await self._setup_change(step, "atch", "person", "\n"))
        if len(ids) > 1:
            self._person = ids[-1]
            self._second_account = self._person != self._bot.owner_id
        else:
            self._skip(SKIPPED, *PERSON_CHECKS, "setup-refused")
        await self._add_helper()

        step = await self._step(
            "Type `/setup bot-add`, choose `bot` and pick the helper bot. It goes offline for "
            "one of the checks."
        )
        if await self._setup_change(step, "watched bot", self._bot.user_id):
            self._helper_watched = True
            await self._try(self._go_offline, "bot-offline")
        else:
            self._skip(SKIPPED, "bot-offline", "bot-online", "restart-notice", "restart-quiet")

        # Giving someone a new role with Administrator makes that role, too: no check of its own.
        self._no_check = [
            Expectation(step, 0, words=("dangerous permissions in", f"({self._bot.owner_id})"))
        ]
        if self._second_account:
            await self._try(self._make_admin, "person-admin", "setup-refused")
        elif self._person:
            self._skip(
                "This needs a second account.",
                *("person-admin", "person-kicked", "person-back", "person-left", "setup-refused"),
            )
        await self._try(self._add_security_bot, "harmless-bot-added")

        step = await self._step("Type `/setup test-alerts`.")
        self._expected["test-alerts"] = replace(self._expected["test-alerts"], until_id=step)
        self._expected["setup-test-alerts"] = _samples(step, PERSON_WAIT)
        await self._wait_for("setup-test-alerts")
        if not any(map(self._expected["setup-test-alerts"].matches, self._alerts)):
            del self._expected["setup-test-alerts"]
            self._skip("Nobody typed it, or nothing came.", "setup-test-alerts")
        await self._ask_check(
            "Type `/setup status`. Does it list the person and the bots you just added, and no "
            "token or webhook link?",
            "setup-status",
        )

    async def _add_helper(self) -> None:
        """The helper joins only now, because its arrival is a check too."""
        test_server = self._bot.test_server
        step = await self._step(
            "Add the helper bot to the test server and leave every permission ticked: "
            f"<{self._bot.invite_url(test_server)}>"
        )

        async def _joined() -> bool:
            return test_server in await self._bot.servers()

        if not await self._until(_joined):
            raise _Stop("The helper bot wasn't added to the test server.")
        name, members = await self._bot.check_test_server()
        who = self._set.bot_name
        if self._second_account:
            who = f"**{await self._bot.name_of(self._person)}** (your second account?) and {who}"
        if not await self._ask(
            f"This test will use the server **{name}** ({members} members). It will kick {who}, "
            "and create and delete roles and channels. Is that right?"
        ):
            raise Refused("You didn't confirm the test server.")
        self._confirmed = True
        await self._bot.clean_up()  # what an interrupted run left behind

        async def _check() -> None:
            await self._bot_added("bot-added", self._bot.user_id, step)

        await self._try(_check, "bot-added")
        await self._try(self._make_channel_to_hide, "channel-hidden", "channel-back")

    async def _bot_added(self, key: str, bot_id: str, step: int) -> None:
        found = await self._audit_entry(AUDIT_BOT_ADD, bot_id, step, AUDIT_LOG_WAIT)
        if found is None:
            self._skip("The audit log doesn't show that the bot was added in this run.", key)
            return
        start, actor = found
        powerful = key == "bot-added"
        permissions = ("Kick Members", "Ban Members", "Manage Roles") if powerful else ()
        self._expected[key] = Expectation(
            start - 1,
            LIVE,
            words=("Bot added to", f"ID: {bot_id}"),
            needs={"who added it": f"({actor})", **{p: p for p in permissions}},
            severity="HIGH" if powerful else "LOW",
            mention=powerful,
        )
        await self._wait_for(key)

    async def _audit_entry(
        self, action: int, target: str, after: int, limit: float
    ) -> tuple[int, str] | None:
        """ID and actor of what just happened. The log can be a little behind."""
        found: list[tuple[int, str]] = []

        async def _logged() -> bool:
            entry = await self._bot.audit_entry(action, target)
            if entry is not None and entry[0] > after:
                found.append(entry)
            return bool(found)

        await self._until(_logged, limit)
        return found[0] if found else None

    async def _make_admin(self) -> None:
        step = await self._step(
            "Give your second account a new role with **Administrator** (Server Settings, Roles)."
        )
        found = await self._audit_entry(AUDIT_ROLE_UPDATE, self._person, step, PERSON_WAIT)
        if found is None:
            self._skip(SKIPPED, "person-admin", "setup-refused")
            return
        start, actor = found
        self._expected["person-admin"] = Expectation(
            start - 1,
            LIVE,
            words=("Roles changed for", self._person, "Permissions: Administrator"),
            needs={"who did it": f"({actor})"},
            severity="HIGH",
            mention=True,
        )
        await self._wait_for("person-admin")
        await self._ask_check(
            "As your **second account**, type `/setup status` in the test server. Does it answer "
            "that only the server owner can run `/setup`?",
            "setup-refused",
        )

    async def _add_security_bot(self) -> None:
        name, bot_id = self._set.bot_name, self._set.bot_id
        step = await self._step(
            f"Add {name}, the security bot that will be kicked: <{self._security_bot_link()}>"
        )

        async def _joined() -> bool:
            return await self._bot.is_member(bot_id)

        if await self._until(_joined):
            await self._bot_added("harmless-bot-added", bot_id, step)
            # Only now: a bot that Watcher already watches isn't reported as added.
            step = await self._step("Type `/setup bot-detect`.")
            self._bot_watched = bool(await self._setup_change(step, "detected bot", name))
        else:
            self._skip(SKIPPED, "harmless-bot-added")
        if not self._bot_watched:
            self._skip(SKIPPED, "bot-kicked", "bot-back", "dm", "slack", "telegram")

    def _security_bot_link(self) -> str:
        return bot_invite(self._set.bot_app_id, 0, self._bot.test_server)

    # --- Checks while Watcher runs ---

    async def _live_checks(self) -> None:
        if self._to_hide:
            await self._pause(self._to_hide_made_at + FIRST_LOOK - self._clock.now())
            await self._try(self._hide_channel, "channel-hidden", "channel-back")
        await self._try(self._make_channel, "post-bot", "post-webhook", "post-while-down")
        made_at = self._clock.now()
        await self._try(self._change_webhooks, "webhook-by-bot", "webhook-moved", "webhook-renamed")
        role_checks = (
            "role-created",
            "role-given",
            "role-gained",
            "role-harmless",
            "role-while-down",
        )
        await self._try(self._change_permissions, *role_checks)
        if self._person:
            await self._try(self._change_roles, "person-role-added", "person-role-removed")
        if self._bot_watched:
            await self._try(self._kick_bot, "bot-kicked", "bot-back", "dm", "slack", "telegram")
        if self._second_account:
            await self._try(self._kick_person, "person-kicked", "person-back")
        if self._channel:
            await self._pause(made_at + FIRST_LOOK - self._clock.now())
            await self._try(self._post, "post-bot", "post-webhook", "webhook-created")
        await self._wait_for("bot-back", "person-back", "bot-offline", "channel-hidden")

    async def _go_offline(self) -> None:
        start = await self._mark(
            "The helper bot goes offline now. One alert should come after 10 to 17 minutes. "
            "The other checks go on meanwhile."
        )
        await self._bot.set_online(False)
        self._expected["bot-offline"] = Expectation(
            start,
            OFFLINE_LATEST,
            words=(f"({self._bot.user_id}) in ", ": offline"),
            severity="MEDIUM",
            not_before=OFFLINE_AFTER,
        )

    async def _make_channel(self) -> None:
        self._channel = await self._bot.create_channel("read-only", read_only=True)

    async def _make_channel_to_hide(self) -> None:
        self._to_hide = await self._bot.create_channel("to-hide", read_only=True)
        self._to_hide_made_at = self._clock.now()

    async def _hide_channel(self) -> None:
        start = await self._mark(
            "Hiding a read-only channel from Watcher. One alert should come after 5 to 14 minutes."
        )
        await self._bot.hide_channel(self._to_hide, self._set.watcher_id, hidden=True)
        self._expected["channel-hidden"] = Expectation(
            start,
            HIDDEN_LATEST,
            words=("can't be watched", f"({self._to_hide})"),
            needs={"why": "hidden from the watcher"},
            severity="MEDIUM",
            not_before=HIDDEN_AFTER,
        )

    async def _show_channel(self) -> None:
        start = await self._mark(
            "Watcher may view the channel again. One RESOLVED should come after 5 to 14 minutes."
        )
        await self._bot.hide_channel(self._to_hide, self._set.watcher_id, hidden=False)
        self._expected["channel-back"] = Expectation(
            start,
            HIDDEN_LATEST,
            words=(f"({self._to_hide})", "readable again"),
            severity="RESOLVED",
            not_before=HIDDEN_AFTER,
        )

    async def _new_webhook(self, channel: str) -> tuple[str, str]:
        hook, token = await self._bot.create_webhook(channel)
        self._secrets[token] = secret_parts(token)  # Watcher may have been sent it
        return hook, token

    def _webhook_alert(
        self, start: int, title: str, hook: str, severity: str, within: float = LIVE
    ) -> Expectation:
        return Expectation(
            start,
            within,
            words=(f"Webhook {title}", f"(ID: {hook})"),
            needs={"who did it": f"({self._bot.user_id}) [bot]"},
            severity=severity,
            mention=severity == "HIGH",
        )

    async def _change_webhooks(self) -> None:
        chat = await self._bot.create_channel("chat", read_only=False)
        start = await self._mark("Making a webhook, moving it and renaming it.")
        hook, _ = await self._new_webhook(chat)
        self._expected["webhook-by-bot"] = self._webhook_alert(start, "created in", hook, "LOW")
        await self._wait_for("webhook-by-bot")
        if not self._channel:
            self._skip("There was no read-only channel.", "webhook-moved", "webhook-renamed")
            return
        start = await self._mark("Moving it into the read-only channel.")
        await self._bot.edit_webhook(hook, channel_id=self._channel)
        self._expected["webhook-moved"] = self._webhook_alert(start, "moved to", hook, "HIGH")
        await self._wait_for("webhook-moved")
        start = await self._mark("Renaming it. No alert should come.")
        await self._bot.edit_webhook(hook, name="cw-live-renamed")
        self._expected["webhook-renamed"] = Expectation(
            start, SWEEP, words=("Webhook ", f"(ID: {hook})"), silent_if="webhook-moved"
        )

    def _role_gained(self, start: int, role: str, within: float) -> Expectation:
        return Expectation(
            start,
            within,
            words=("Role gained dangerous permissions in", f"(ID: {role})"),
            needs={
                "who did it": f"({self._bot.user_id})",
                "which permission": "Permissions gained: Kick Members\n",
            },
            severity="MEDIUM",
        )

    async def _change_permissions(self) -> None:
        start = await self._mark("Making a role with dangerous permissions.")
        self._powerful = await self._bot.create_role("powerful", KICK | BAN | MANAGE_ROLES)
        self._expected["role-created"] = Expectation(
            start,
            LIVE,
            words=("New role with dangerous permissions in", f"(ID: {self._powerful})"),
            needs={
                "who did it": f"({self._bot.user_id})",
                "the permissions": "gained: Kick Members, Ban Members, Manage Roles",
            },
            severity="HIGH",
            mention=True,
        )
        start = await self._mark("Giving that role to somebody who isn't a watched person.")
        await self._bot.set_role(self._set.watcher_id, self._powerful, on=True)
        self._expected["role-given"] = Expectation(
            start,
            LIVE,
            words=("Role with dangerous permissions given in", f"(ID: {self._set.watcher_id})"),
            needs={
                "who did it": f"({self._bot.user_id})",
                "the role": f"(ID: {self._powerful})",
            },
            severity="HIGH",
            mention=True,
        )
        self._growing = await self._bot.create_role("growing", 0)
        start = await self._mark("Giving a harmless role one dangerous permission.")
        await self._bot.edit_role(self._growing, permissions=str(KICK))
        self._expected["role-gained"] = self._role_gained(start, self._growing, LIVE)
        await self._wait_for("role-created", "role-given", "role-gained")
        await self._bot.set_role(self._set.watcher_id, self._powerful, on=False)
        start = await self._mark("Taking it away and renaming the role. No alert should come.")
        await self._bot.edit_role(self._growing, permissions="0")
        await self._bot.edit_role(self._growing, name="cw-live-renamed")
        self._expected["role-harmless"] = Expectation(
            start,
            SWEEP,
            words=("dangerous permissions in", f"(ID: {self._growing})"),
            silent_if="role-gained",
        )

    async def _change_roles(self) -> None:
        role = self._powerful
        if not role:
            self._skip("The role wasn't made.", "person-role-added", "person-role-removed")
            return
        for word in ("added", "removed"):
            key = f"person-role-{word}"
            start = await self._mark(f"Powerful role {word} for the watched person.")
            await self._bot.set_role(self._person, role, on=word == "added")
            self._expected[key] = Expectation(
                start,
                LIVE,
                words=("Roles changed for", self._person, f"Roles {word}: cw-live-powerful"),
                needs={
                    "who did it": f"({self._bot.user_id})",
                    "Kick Members": "Kick Members",
                    "Manage Roles": "Manage Roles",
                },
                severity="HIGH",
                mention=True,
            )
            await self._wait_for(key)

    async def _kick(self, key: str, user_id: str, who: str, words: tuple[str, ...]) -> bool:
        async def _ranks_higher() -> bool:
            return await self._bot.outranks(user_id)

        if not await _ranks_higher():
            await self._step(
                f"The helper bot ranks below {who}, so it can't kick. In Server Settings, Roles, "
                "drag the helper bot's role to the top."
            )
            if not await self._until(_ranks_higher):
                self._skip(SKIPPED, key)
                return False
        await self._bot.check_test_server()
        start = await self._mark(f"Kicking {who}.")
        await self._bot.kick(user_id)
        self._expected[key] = Expectation(
            start,
            LIVE,
            words=words,
            needs={"that it was a kick": "kicked by", "who did it": f"({self._bot.user_id})"},
            severity="HIGH",
            mention=True,
        )
        await self._wait_for(key)
        return True

    async def _back(self, key: str, user_id: str) -> None:
        async def _here() -> bool:
            return await self._bot.is_member(user_id)

        if not await self._until(_here):
            self._skip(SKIPPED, key)
            return
        self._expected[key] = Expectation(
            _just_before(await self._mark("Back in the server.")),
            AFTER_A_LOOK,
            words=(" is back in ", user_id),
            severity="RESOLVED",
        )

    async def _kick_bot(self) -> None:
        name, bot_id = self._set.bot_name, self._set.bot_id
        if not await self._kick("bot-kicked", bot_id, name, (" removed from ", bot_id)):
            self._skip(f"{name} wasn't kicked.", "bot-back", "dm", "slack", "telegram")
            return
        places = {"dm": "your direct messages with Watcher"}
        for key, wanted, place in (
            ("slack", self._set.has_slack, "Slack"),
            ("telegram", self._set.has_telegram, "Telegram"),
        ):
            if wanted:
                places[key] = place
            else:
                self._skip(NOT_SET_UP, key)
        await self._ask_check(
            f"Did the alert about {name} also arrive, once, in {' and in '.join(places.values())}?",
            *places,
        )
        await self._step(f"Add {name} again: <{self._security_bot_link()}>")
        await self._back("bot-back", bot_id)

    async def _kick_person(self) -> None:
        invite = await self._bot.create_invite(self._channel)
        words = (" kicked from ", self._person)
        if not await self._kick("person-kicked", self._person, "your second account", words):
            self._skip("The second account wasn't kicked.", "person-back")
            return
        await self._step(f"Join again with your second account: <{invite}>")
        await self._back("person-back", self._person)

    async def _post(self) -> None:
        await self._mark("Posting in the read-only channel, as a bot and as a webhook.")
        post = await self._bot.post(self._channel, "Live test: first post of a new bot.")
        self._expected["post-bot"] = self._unusual(post, self._bot.user_id, post - 1, LIVE)
        # The second post of the same sender must not bring a second alert.
        await self._bot.post(self._channel, "Live test: second post of the same bot.")
        hook, token = await self._new_webhook(self._channel)
        self._expected["webhook-created"] = self._webhook_alert(post, "created in", hook, "HIGH")
        post = await self._bot.post_as_webhook(hook, token, "Live test: new webhook.")
        self._expected["post-webhook"] = self._unusual(post, hook, post - 1, LIVE)
        await self._wait_for("post-bot", "webhook-created", "post-webhook")

    def _unusual(self, post: int, sender: str, start: int, within: float) -> Expectation:
        link = f"https://discord.com/channels/{self._bot.test_server}/{self._channel}/{post}"
        return Expectation(
            start,
            within,
            words=("Unusual sender in #cw-live-read-only", f"ID: {sender}"),
            needs={"the link to the message": link, "the advice": "Usual senders are"},
            severity="HIGH",
            mention=True,
        )

    # --- A restart with a problem open ---

    async def _restart(self) -> None:
        await self._mark("Stopping Watcher for a moment.")
        self._should_run = False
        self._watcher.stop()
        await self._try(self._act_while_down, *DOWN_CHECKS)
        start = await self._mark("Starting Watcher again.")
        self._watcher.start()
        self._restarted_at = self._clock.now()
        self._should_run = True
        for key in DOWN_CHECKS:
            if key in self._expected:
                self._expected[key] = replace(self._expected[key], start_id=start)
        if self._arrived("bot-offline"):
            self._expected["restart-notice"] = Expectation(
                start,
                STARTUP,
                words=("Watching ", "Carried over from before restart"),
                needs={
                    "that a bot is offline": "bot_offline",
                    "which bot": f"target={self._bot.user_id}",
                },
                severity="LOW",
            )
            self._expected["restart-quiet"] = Expectation(
                start,
                QUIET,
                words=self._expected["bot-offline"].words,
                silent_if="restart-notice",
            )
        elif self._helper_watched:
            why = "There was no open problem to restart with."
            self._skip(why, "restart-notice", "restart-quiet")
        await self._wait_for("restart-notice", *DOWN_CHECKS)

    async def _act_while_down(self) -> None:
        now = self._newest[0]
        if self._channel:
            hook, token = await self._new_webhook(self._channel)
            self._expected["webhook-while-down"] = _found_later(
                self._webhook_alert(now, "created in", hook, "HIGH", SWEEP)
            )
            post = await self._bot.post_as_webhook(
                hook, token, "Live test: posted while Watcher was stopped."
            )
            self._expected["post-while-down"] = self._unusual(post, hook, now, SWEEP)
        if self._growing:
            await self._bot.edit_role(self._growing, permissions=str(KICK))
            self._expected["role-while-down"] = _found_later(
                self._role_gained(now, self._growing, SWEEP)
            )
            for key in ("role-gained", "role-harmless"):  # what comes now isn't about these
                if key in self._expected:
                    self._expected[key] = replace(self._expected[key], until_id=now + 1)
        if not self._person:
            return
        if not await self._bot.is_member(self._person):
            self._skip("The watched person wasn't in the server.", "person-while-down")
            return
        role = await self._bot.create_role("plain", 0)
        await self._bot.set_role(self._person, role, on=True)
        self._expected["person-while-down"] = Expectation(
            now,
            SWEEP,
            words=("Roles changed for", self._person, "Roles added: cw-live-plain"),
            needs={"who did it": f"({self._bot.user_id})"},
            severity="LOW",
        )
        self._expected["person-while-down"] = _found_later(self._expected["person-while-down"])

    async def _back_online(self) -> None:
        if self._second_account:
            await self._try(self._person_leaves, "person-left")
        if self._arrived("bot-offline"):
            # The bot must still be offline while Watcher has the chance to report it again.
            await self._pause(self._restarted_at + QUIET - self._clock.now())
            await self._try(self._go_online, "bot-online")
        elif self._helper_watched:
            self._skip("It was never reported offline.", "bot-online")
        if "channel-hidden" in self._expected:
            await self._try(self._show_channel, "channel-back")
        await self._wait_for("person-left", "bot-online", "channel-back")
        await self._mark("Waiting a moment for alerts that shouldn't come.")
        await self._pause(DUPLICATE_WINDOW + 10)

    async def _go_online(self) -> None:
        start = await self._mark(
            "The helper bot is online again. One RESOLVED should come after 10 to 17 minutes."
        )
        await self._bot.set_online(True)
        self._expected["bot-online"] = Expectation(
            start,
            OFFLINE_LATEST,
            words=(" is back online in ", self._bot.user_id),
            severity="RESOLVED",
            not_before=OFFLINE_AFTER,
        )

    async def _person_leaves(self) -> None:
        if not await self._bot.is_member(self._person):
            self._skip("The second account wasn't in the server.", "person-left")
            return
        await self._step("Leave the test server with your second account.")

        async def _gone() -> bool:
            return not await self._bot.is_member(self._person)

        if not await self._until(_gone):
            self._skip(SKIPPED, "person-left")
            return
        self._expected["person-left"] = Expectation(
            _just_before(await self._mark("Your second account left.")),
            AFTER_A_LOOK,
            words=("left, or was removed by a prune", self._person),
            severity="MEDIUM",
        )

    async def _heartbeat(self) -> None:
        if not self._set.has_heartbeat:
            self._skip(NOT_SET_UP, "heartbeat")
            return
        self._should_run = False
        self._watcher.stop()
        await self._ask_check(
            "Watcher is stopped now. Your heartbeat service should warn you within about 5 "
            "minutes. Did it? (Answer no only after 10 minutes.)",
            "heartbeat",
            limit=HEARTBEAT_WAIT,
        )

    # --- Afterwards ---

    def _scan_for_secrets(self) -> None:
        written = self._watcher.written()
        parts = [part for pieces in self._secrets.values() for part in pieces]
        found = {
            name
            for name, content in written.items()
            if any(part.encode() in content for part in parts)
        }
        if any(part in alert.text for part in parts for alert in self._alerts):
            found.add("alerts")
        if found:
            result = Result(Status.WRONG, f"Found in: {', '.join(sorted(found))}. Make new ones.")
        elif not (
            written.get("watcher.log", b"").strip() and written.get("watcher.db") and self._alerts
        ):
            result = Result(Status.COULD_NOT_LOOK, "The log, the database or the alerts are empty.")
        elif not self._secrets or not all(self._secrets.values()):
            result = Result(Status.COULD_NOT_LOOK, "A token or link is too short to search for.")
        else:
            result = Result(Status.PASSED)
        self._decided["secrets"] = result

    def _fill_in(self, report: Report) -> None:
        judged = judge_all(self._expected, self._alerts, self._looked_until)
        for key, _, _, why_not in CHECKS:
            report.results[key] = (
                Result(Status.NOT_TESTABLE, why_not)
                if why_not
                else judged.get(key) or self._decided.get(key) or Result(Status.NOT_RUN, GAP)
            )
        report.others = unexpected([*self._expected.values(), *self._no_check], self._alerts)


def _samples(start: int, within: float) -> Expectation:
    return Expectation(start, within, is_test=True, count=5)


def _found_later(exp: Expectation) -> Expectation:
    return replace(exp, needs={**exp.needs, "that it was found afterwards": "Found on catch-up"})


def _just_before(message_id: int) -> int:
    """People come and go a moment before the kit sees it, and Watcher may look right then."""
    return id_after(message_id, -10)


def failed(results: Mapping[str, Result]) -> list[str]:
    """Every check that didn't pass, without those the kit can't do."""
    fine = (Status.PASSED, Status.NOT_TESTABLE)
    return [key for key, result in results.items() if result.status not in fine]

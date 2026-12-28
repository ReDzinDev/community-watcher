"""Reads Watcher's alerts and decides what each check's result is. No I/O in here.

All times come from Discord's message and audit-log IDs, so this PC's clock doesn't matter.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum

DISCORD_EPOCH_MS = 1_420_070_400_000
# Watcher looks at everything again every 2 minutes, so a second copy would show up by then.
DUPLICATE_WINDOW = 150.0

_HEADER_RE = re.compile(
    r"(?P<mention>(?:<@[&!]?[0-9]+> )*)\*\*(?P<test>\[TEST\] )?"
    r"\[(?P<severity>HIGH|MEDIUM|LOW|RESOLVED)\] ?(?P<title>.*)\*\*"
)


class Status(Enum):
    PASSED = "passed"
    LATE = "late"
    MISSING = "missing"
    DUPLICATE = "duplicate"
    WRONG = "wrong"
    COULD_NOT_LOOK = "couldn't look"
    NOT_RUN = "not run"
    NOT_TESTABLE = "not testable by a bot"


@dataclass(frozen=True, slots=True)
class Result:
    status: Status
    note: str = ""
    seconds: float | None = None


@dataclass(frozen=True, slots=True)
class SeenAlert:
    """One alert as it arrived in the alert channel."""

    message_id: int
    severity: str  # HIGH, MEDIUM, LOW, RESOLVED, or "" for a message in another format
    is_test: bool
    mention: bool
    text: str  # title and lines, without Discord's escaping

    @property
    def title(self) -> str:
        return self.text.partition("\n")[0]


@dataclass(frozen=True, slots=True)
class Expectation:
    """An alert that must follow something the kit or a person did."""

    start_id: int  # Discord ID of the action, or of the message sent just before it
    within: float
    words: tuple[str, ...] = ()  # all of these identify the alert
    # It is wrong without these. The key says what it is, for the result: the text can be an ID.
    needs: Mapping[str, str] = field(default_factory=dict[str, str])
    severity: str | None = None
    mention: bool = False
    is_test: bool = False
    count: int = 1
    not_before: float = 0.0
    until_id: int | None = None
    # The other way round: no such alert may come for `within` seconds. That only means
    # something if Watcher was working meanwhile, so the check named here must have an alert.
    silent_if: str | None = None

    def matches(self, alert: SeenAlert) -> bool:
        return (
            alert.message_id > self.start_id
            and (self.until_id is None or alert.message_id < self.until_id)
            and alert.is_test == self.is_test
            and all(word in alert.text for word in self.words)
        )


def seconds_between(start_id: int, end_id: int) -> float:
    return ((end_id >> 22) - (start_id >> 22)) / 1000


def id_after(start_id: int, seconds: float) -> int:
    """The first ID Discord can give out `seconds` after `start_id`."""
    return ((start_id >> 22) + int(seconds * 1000)) << 22


def parse_alert(message_id: int, content: str) -> SeenAlert:
    first, _, rest = content.partition("\n")
    header = _HEADER_RE.fullmatch(first)
    title = first if header is None else header["title"]
    text = re.sub(r"\\(.)", r"\1", f"{title}\n{rest}").replace("\u200b", "")
    if header is None:
        return SeenAlert(message_id, "", False, "<@" in first, text)
    return SeenAlert(
        message_id, header["severity"], header["test"] is not None, bool(header["mention"]), text
    )


def judge(exp: Expectation, alerts: Sequence[SeenAlert], looked_until: int) -> Result:
    """`looked_until`: every alert up to this ID has been read."""
    if exp.silent_if is not None:
        raise ValueError("judge_all decides this one")
    found = sorted((a for a in alerts if exp.matches(a)), key=lambda a: a.message_id)
    if len(found) < exp.count:
        if looked_until < id_after(exp.start_id, exp.within):
            return Result(Status.COULD_NOT_LOOK, "The alert channel wasn't read for long enough.")
        some = f"{len(found)} of {exp.count} arrived. " if found else ""
        return Result(Status.MISSING, f"{some}Nothing within {exp.within:.0f} s.")

    seconds = seconds_between(exp.start_id, found[exp.count - 1].message_id)
    if len(found) > exp.count:
        times = ", ".join(f"{seconds_between(exp.start_id, a.message_id):.1f} s" for a in found)
        return Result(Status.DUPLICATE, f"{len(found)} instead of {exp.count}: {times}.", seconds)
    faults = [fault for a in found for fault in _faults(exp, a)]
    if seconds < exp.not_before:
        faults.append(f"it came before {exp.not_before:.0f} s had passed")
    if faults:
        return Result(Status.WRONG, "; ".join(dict.fromkeys(faults)) + ".", seconds)
    if seconds > exp.within:
        return Result(Status.LATE, f"Allowed: {exp.within:.0f} s.", seconds)
    last = found[-1].message_id
    enough = id_after(last, DUPLICATE_WINDOW)
    if exp.until_id is not None:
        enough = min(enough, exp.until_id)
    if looked_until < enough:
        return Result(
            Status.COULD_NOT_LOOK, "It arrived, but a second copy can't be ruled out.", seconds
        )
    return Result(Status.PASSED, seconds=seconds)


def _faults(exp: Expectation, alert: SeenAlert) -> list[str]:
    faults: list[str] = []
    if exp.severity is not None and alert.severity != exp.severity:
        faults.append(f"it is {alert.severity or 'unmarked'}, not {exp.severity}")
    if alert.mention != exp.mention:
        faults.append("it pings nobody" if exp.mention else "it pings somebody")
    faults.extend(
        f"it doesn't show {what}" for what, text in exp.needs.items() if text not in alert.text
    )
    return faults


def judge_all(
    expectations: Mapping[str, Expectation], alerts: Sequence[SeenAlert], looked_until: int
) -> dict[str, Result]:
    results = {
        key: judge(exp, alerts, looked_until)
        for key, exp in expectations.items()
        if exp.silent_if is None
    }
    for key, exp in expectations.items():
        if exp.silent_if is None:
            continue
        found = [a for a in alerts if exp.matches(a)]
        proof = expectations.get(exp.silent_if)
        if found:
            after = seconds_between(exp.start_id, min(a.message_id for a in found))
            results[key] = Result(Status.DUPLICATE, f"Sent again after {after:.1f} s.", after)
        elif looked_until < id_after(exp.start_id, exp.within):
            results[key] = Result(
                Status.COULD_NOT_LOOK, "The alert channel wasn't read for long enough."
            )
        elif proof is None or not any(proof.matches(a) for a in alerts):
            results[key] = Result(
                Status.COULD_NOT_LOOK, "Nothing shows that Watcher was working meanwhile."
            )
        else:
            results[key] = Result(Status.PASSED)
    return results


def unexpected(expectations: Iterable[Expectation], alerts: Sequence[SeenAlert]) -> list[SeenAlert]:
    """Alerts no check asked for, without the notices every change and start brings."""
    expectations = tuple(expectations)
    routine = ("Watcher setup updated in", "Watching ")
    return [
        a
        for a in alerts
        if not any(exp.matches(a) for exp in expectations)
        and not (a.severity == "LOW" and a.title.startswith(routine))
    ]

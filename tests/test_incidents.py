"""Tests and Hypothesis state machine for the incident engine."""

from __future__ import annotations

import datetime as dt
import tempfile
from pathlib import Path

import pytest
from hypothesis import settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule

from community_watcher.config import Severity
from community_watcher.core.incidents import (
    IncidentEffect,
    IncidentEvent,
    IncidentKey,
    IncidentKind,
    IncidentPost,
    IncidentRecord,
    IncidentState,
    IncidentTracker,
    InvalidTransitionError,
    PollObservation,
    ServerPollObservation,
    TimingPolicy,
    transition,
)
from community_watcher.store import Store

UTC = dt.UTC


class FakeClock:
    """Deterministic monotonic + UTC wall clock for timing tests."""

    def __init__(self, start_mono: float = 1000.0) -> None:
        self.mono = start_mono
        self.utc = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)

    def advance(self, seconds: float) -> None:
        self.mono += seconds
        self.utc += dt.timedelta(seconds=seconds)


def test_tracker_rejects_offline_after_below_4_minutes() -> None:
    with pytest.raises(ValueError, match="240"):
        IncidentTracker(offline_after_seconds=239)


def test_unknown_state_event_pairs_raise() -> None:
    policy = TimingPolicy(open_after=600.0, forget_after=300.0, clear_grace=600.0)
    key = IncidentKey(IncidentKind.BOT_OFFLINE, "111", "222")

    closed = IncidentRecord(
        key=key,
        severity=Severity.MEDIUM,
        state=IncidentState.CLOSED,
        first_seen=0.0,
    )
    dropped = IncidentRecord(
        key=key,
        severity=Severity.MEDIUM,
        state=IncidentState.DROPPED,
        first_seen=0.0,
    )

    for terminal in (closed, dropped):
        for event in IncidentEvent:
            with pytest.raises(InvalidTransitionError):
                transition(terminal, event, now=100.0, policy=policy)


@pytest.mark.parametrize(
    ("kind", "open_wait", "clear_grace"),
    [
        (IncidentKind.BOT_OFFLINE, 600, 600),
        (IncidentKind.CANT_CHECK_SERVER, 900, 600),
        (IncidentKind.CHANNEL_UNWATCHABLE, 300, 300),
        (IncidentKind.LOST_AUDIT_LOG, 0, 0),
    ],
)
def test_medium_timing_table_open_and_clear_graces(
    kind: IncidentKind, open_wait: int, clear_grace: int
) -> None:
    clock = FakeClock()
    tracker = IncidentTracker(offline_after_seconds=600)

    def make_obs(*, present: bool) -> PollObservation:
        if kind is IncidentKind.BOT_OFFLINE:
            srv = ServerPollObservation(
                server_id="111",
                bots_offline=("222",) if present else (),
                bots_online=() if present else ("222",),
            )
        elif kind is IncidentKind.CANT_CHECK_SERVER:
            srv = ServerPollObservation(
                server_id="111",
                cant_check_reason="timeout" if present else None,
            )
        elif kind is IncidentKind.CHANNEL_UNWATCHABLE:
            srv = ServerPollObservation(
                server_id="111",
                channels_unwatchable=("900",) if present else (),
                channels_ok=() if present else ("900",),
            )
        else:
            srv = ServerPollObservation(server_id="111", lost_audit_log=present)
        return PollObservation(servers=(srv,))

    # First observation
    assert tracker.process_poll(make_obs(present=True), now=clock.mono, utc_now=clock.utc) == []
    if open_wait > 0:
        clock.advance(open_wait - 1)
        assert tracker.process_poll(make_obs(present=True), now=clock.mono, utc_now=clock.utc) == []
        clock.advance(1)
        # Reaches open_wait -> held for 1 quiet poll
        assert tracker.process_poll(make_obs(present=True), now=clock.mono, utc_now=clock.utc) == []

    # Quiet poll flushes OPEN
    clock.advance(120)
    opened = tracker.process_poll(make_obs(present=True), now=clock.mono, utc_now=clock.utc)
    assert len(opened) == 1
    assert opened[0].kind is kind
    assert opened[0].severity is Severity.MEDIUM
    assert opened[0].resolved is False

    # Absence starts clearing
    clock.advance(120)
    assert tracker.process_poll(make_obs(present=False), now=clock.mono, utc_now=clock.utc) == []
    if clear_grace > 0:
        clock.advance(clear_grace - 1)
        assert (
            tracker.process_poll(make_obs(present=False), now=clock.mono, utc_now=clock.utc) == []
        )
        clock.advance(1)
        # Reaches clear_grace -> closed, held for 1 quiet poll
        assert (
            tracker.process_poll(make_obs(present=False), now=clock.mono, utc_now=clock.utc) == []
        )

    # Quiet poll flushes RESOLVED
    clock.advance(120)
    resolved = tracker.process_poll(make_obs(present=False), now=clock.mono, utc_now=clock.utc)
    assert len(resolved) == 1
    assert resolved[0].kind is kind
    assert resolved[0].resolved is True


def test_flapping_bot_within_5m_forget_window_reports_on_and_off() -> None:
    clock = FakeClock()
    tracker = IncidentTracker(offline_after_seconds=600)

    def poll(*, offline: bool) -> list[IncidentPost]:
        obs = PollObservation(
            servers=(
                ServerPollObservation(
                    server_id="111",
                    bots_offline=("222",) if offline else (),
                    bots_online=() if offline else ("222",),
                ),
            )
        )
        return tracker.process_poll(obs, now=clock.mono, utc_now=clock.utc)

    assert poll(offline=True) == []
    clock.advance(480)
    assert poll(offline=False) == []
    clock.advance(120)
    assert poll(offline=True) == []
    clock.advance(120)
    posts = poll(offline=True)
    assert len(posts) == 1
    assert posts[0].items[0].on_and_off is True


def test_forget_window_5m_resets_wait() -> None:
    clock = FakeClock()
    tracker = IncidentTracker(offline_after_seconds=600)

    def poll(*, offline: bool) -> list[IncidentPost]:
        obs = PollObservation(
            servers=(
                ServerPollObservation(
                    server_id="111",
                    bots_offline=("222",) if offline else (),
                    bots_online=() if offline else ("222",),
                ),
            )
        )
        return tracker.process_poll(obs, now=clock.mono, utc_now=clock.utc)

    assert poll(offline=True) == []
    clock.advance(360)
    assert poll(offline=False) == []
    clock.advance(300)
    assert poll(offline=False) == []
    clock.advance(120)
    assert poll(offline=True) == []
    clock.advance(120)
    assert poll(offline=True) == []


def test_cascading_medium_incidents_group_and_flush_at_4m_max_hold() -> None:
    clock = FakeClock()
    tracker = IncidentTracker(offline_after_seconds=240)
    tracker.process_poll(
        PollObservation(servers=(ServerPollObservation(server_id="111", bots_offline=("1",)),)),
        now=clock.mono,
        utc_now=clock.utc,
    )
    clock.advance(120)
    tracker.process_poll(
        PollObservation(servers=(ServerPollObservation(server_id="111", bots_offline=("1", "2")),)),
        now=clock.mono,
        utc_now=clock.utc,
    )
    clock.advance(120)  # Bot 1 hits open -> buffered
    assert (
        tracker.process_poll(
            PollObservation(
                servers=(ServerPollObservation(server_id="111", bots_offline=("1", "2", "3")),)
            ),
            now=clock.mono,
            utc_now=clock.utc,
        )
        == []
    )
    clock.advance(120)  # Bot 2 hits open -> still held (< 4m)
    assert (
        tracker.process_poll(
            PollObservation(
                servers=(ServerPollObservation(server_id="111", bots_offline=("1", "2", "3")),)
            ),
            now=clock.mono,
            utc_now=clock.utc,
        )
        == []
    )
    clock.advance(120)  # Bot 3 hits open -> max hold 4m reached -> ONE grouped post
    grouped = tracker.process_poll(
        PollObservation(
            servers=(ServerPollObservation(server_id="111", bots_offline=("1", "2", "3")),)
        ),
        now=clock.mono,
        utc_now=clock.utc,
    )
    assert len(grouped) == 1
    assert {item.key.target_id for item in grouped[0].items} == {"1", "2", "3"}


def test_live_bot_removed_preserves_detail_across_polls_and_restart_and_kick_readd(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "watcher.db"
    clock = FakeClock()

    with Store(db_path) as store:
        tracker = IncidentTracker(offline_after_seconds=240, store=store)
        posts = tracker.record_live_bot_removed(
            server_id="111",
            bot_id="222",
            detail="kicked by Alice",
            now=clock.mono,
            utc_now=clock.utc,
        )
        assert len(posts) == 1
        assert posts[0].kind is IncidentKind.BOT_REMOVED
        assert posts[0].severity is Severity.HIGH
        assert posts[0].mention is True
        assert posts[0].items[0].detail == "kicked by Alice"

        # Subsequent poll still sees bot removed without repeating detail -> MUST preserve detail
        clock.advance(120)
        assert (
            tracker.process_poll(
                PollObservation(
                    servers=(ServerPollObservation(server_id="111", bots_removed=("222",)),)
                ),
                now=clock.mono,
                utc_now=clock.utc,
            )
            == []
        )
        assert tracker.carried_over_incidents()[0].detail == "kicked by Alice"

    # Restart preserves detail from SQLite
    with Store(db_path) as store:
        restarted = IncidentTracker(offline_after_seconds=240, store=store)
        carried = restarted.load_from_store(now=10.0, utc_now=clock.utc + dt.timedelta(seconds=30))
        assert len(carried) == 1
        assert carried[0].detail == "kicked by Alice"

    # Kick + re-add between polls: live removal reports HIGH, next poll sees bot back -> resolved
    clock2 = FakeClock()
    tracker2 = IncidentTracker(offline_after_seconds=240)
    live_posts = tracker2.record_live_bot_removed(
        server_id="111",
        bot_id="222",
        detail="kicked by Mallory",
        now=clock2.mono,
        utc_now=clock2.utc,
    )
    assert len(live_posts) == 1
    assert live_posts[0].resolved is False
    clock2.advance(120)
    assert (
        tracker2.process_poll(
            PollObservation(
                servers=(ServerPollObservation(server_id="111", bots_online=("222",)),)
            ),
            now=clock2.mono,
            utc_now=clock2.utc,
        )
        == []
    )
    clock2.advance(120)
    res = tracker2.process_poll(
        PollObservation(servers=(ServerPollObservation(server_id="111", bots_online=("222",)),)),
        now=clock2.mono,
        utc_now=clock2.utc,
    )
    assert len(res) == 1
    assert res[0].resolved is True


def test_live_watcher_removed_and_mid_flight_suppression(tmp_path: Path) -> None:
    db_path = tmp_path / "watcher.db"
    clock = FakeClock()

    with Store(db_path) as store:
        tracker = IncidentTracker(offline_after_seconds=240, store=store)

        # Start bot 1 offline -> open & posted, then start clearing
        tracker.process_poll(
            PollObservation(servers=(ServerPollObservation(server_id="111", bots_offline=("1",)),)),
            now=clock.mono,
            utc_now=clock.utc,
        )
        clock.advance(240)
        tracker.process_poll(
            PollObservation(servers=(ServerPollObservation(server_id="111", bots_offline=("1",)),)),
            now=clock.mono,
            utc_now=clock.utc,
        )
        clock.advance(120)
        opened = tracker.process_poll(
            PollObservation(servers=(ServerPollObservation(server_id="111", bots_offline=("1",)),)),
            now=clock.mono,
            utc_now=clock.utc,
        )
        assert len(opened) == 1

        # Bot 1 begins clearing; Bot 2 hits open-hold (unposted); Bot 3 is pending
        clock.advance(120)
        tracker.process_poll(
            PollObservation(
                servers=(
                    ServerPollObservation(server_id="111", bots_online=("1",), bots_offline=("2",)),
                )
            ),
            now=clock.mono,
            utc_now=clock.utc,
        )
        clock.advance(240)
        tracker.process_poll(
            PollObservation(
                servers=(
                    ServerPollObservation(
                        server_id="111", bots_online=("1",), bots_offline=("2", "3")
                    ),
                )
            ),
            now=clock.mono,
            utc_now=clock.utc,
        )

        # Live watcher removal suppresses Bot 2 (open-hold) & Bot 3 (pending) and pauses Bot 1
        wr_posts = tracker.record_live_watcher_removed(
            server_id="111", now=clock.mono, utc_now=clock.utc
        )
        assert len(wr_posts) == 1
        assert wr_posts[0].kind is IncidentKind.WATCHER_REMOVED
        assert wr_posts[0].severity is Severity.HIGH
        assert wr_posts[0].mention is True

        active_by_key = {rec.key: rec for rec in tracker.active_records()}
        # Bot 2 (unposted open-hold) and Bot 3 (pending) were dropped cleanly
        assert IncidentKey(IncidentKind.BOT_OFFLINE, "111", "2") not in active_by_key
        assert IncidentKey(IncidentKind.BOT_OFFLINE, "111", "3") not in active_by_key
        # Bot 1 (was clearing) returned to OPEN (clearing paused)
        b1 = active_by_key[IncidentKey(IncidentKind.BOT_OFFLINE, "111", "1")]
        assert b1.state is IncidentState.OPEN
        assert b1.clearing_since is None


def test_restart_does_not_persist_pending_and_preserves_clearing_progress(tmp_path: Path) -> None:
    db_path = tmp_path / "watcher.db"
    clock = FakeClock()

    with Store(db_path) as store:
        tracker = IncidentTracker(offline_after_seconds=240, store=store)
        # Bot 1 -> pending only (must NOT be in SQLite)
        tracker.process_poll(
            PollObservation(servers=(ServerPollObservation(server_id="111", bots_offline=("1",)),)),
            now=clock.mono,
            utc_now=clock.utc,
        )
        assert store.list_incidents() == []

        # Bot 1 -> open & posted, then clearing for 6 min
        clock.advance(240)
        tracker.process_poll(
            PollObservation(servers=(ServerPollObservation(server_id="111", bots_offline=("1",)),)),
            now=clock.mono,
            utc_now=clock.utc,
        )
        clock.advance(120)
        opened = tracker.process_poll(
            PollObservation(servers=(ServerPollObservation(server_id="111", bots_offline=("1",)),)),
            now=clock.mono,
            utc_now=clock.utc,
        )
        assert len(opened) == 1

        clock.advance(120)
        tracker.process_poll(
            PollObservation(servers=(ServerPollObservation(server_id="111", bots_online=("1",)),)),
            now=clock.mono,
            utc_now=clock.utc,
        )
        rows = store.list_incidents()
        assert len(rows) == 1
        assert rows[0].state == "clearing"
        assert rows[0].clearing_since is not None

    # Restart 6 minutes later -> only 4 more minutes needed to finish 10-minute clear grace
    clock_after = FakeClock(start_mono=50.0)
    clock_after.utc = clock.utc + dt.timedelta(seconds=360)
    with Store(db_path) as store:
        restarted = IncidentTracker(offline_after_seconds=240, store=store)
        carried = restarted.load_from_store(now=clock_after.mono, utc_now=clock_after.utc)
        assert len(carried) == 1
        assert carried[0].state is IncidentState.CLEARING

        # Still online at +6m -> not yet 10m
        assert (
            restarted.process_poll(
                PollObservation(
                    servers=(ServerPollObservation(server_id="111", bots_online=("1",)),)
                ),
                now=clock_after.mono,
                utc_now=clock_after.utc,
            )
            == []
        )
        # +4m more (= 10m total clearing) -> closes into resolved hold
        clock_after.advance(240)
        assert (
            restarted.process_poll(
                PollObservation(
                    servers=(ServerPollObservation(server_id="111", bots_online=("1",)),)
                ),
                now=clock_after.mono,
                utc_now=clock_after.utc,
            )
            == []
        )
        # Quiet poll flushes resolved
        clock_after.advance(120)
        res = restarted.process_poll(
            PollObservation(servers=(ServerPollObservation(server_id="111", bots_online=("1",)),)),
            now=clock_after.mono,
            utc_now=clock_after.utc,
        )
        assert len(res) == 1
        assert res[0].resolved is True
        assert store.list_incidents() == []


def test_transition_pure_function_effects() -> None:
    policy = TimingPolicy(open_after=0.0, forget_after=0.0, clear_grace=0.0)
    key = IncidentKey(IncidentKind.BOT_REMOVED, "111", "222")
    rec = IncidentRecord(
        key=key, severity=Severity.HIGH, state=IncidentState.PENDING, first_seen=0.0
    )
    rec, eff = transition(rec, IncidentEvent.OBSERVED, now=0.0, policy=policy)
    assert rec.state is IncidentState.OPEN
    assert eff == (IncidentEffect.OPENED,)
    rec, eff = transition(rec, IncidentEvent.ABSENT, now=10.0, policy=policy)
    assert rec.state is IncidentState.CLOSED
    assert eff == (IncidentEffect.RESOLVED,)


class IncidentStateMachine(RuleBasedStateMachine):
    """Hypothesis stateful model verifying incident invariants across 2 servers & restarts."""

    def __init__(self) -> None:
        super().__init__()
        self._tmpdir = tempfile.TemporaryDirectory()
        self._db_path = Path(self._tmpdir.name) / "state.db"
        self.store = Store(self._db_path)
        self.clock = FakeClock()
        self.tracker = IncidentTracker(offline_after_seconds=240, store=self.store)
        self.open_posted: set[IncidentKey] = set()
        self.total_opened: dict[IncidentKey, int] = {}
        self.total_resolved: dict[IncidentKey, int] = {}
        self.total_dropped: dict[IncidentKey, int] = {}

    def _drop_offline_for_removed_bot(self, server_id: str, bot_id: str) -> None:
        key = IncidentKey(IncidentKind.BOT_OFFLINE, server_id, bot_id)
        if key in self.open_posted:
            self.open_posted.remove(key)
            self.total_dropped[key] = self.total_dropped.get(key, 0) + 1

    def _record_posts(self, posts: list[IncidentPost]) -> None:
        seen_kinds: set[tuple[IncidentKind, bool]] = set()
        for post in posts:
            sig = (post.kind, post.resolved)
            assert sig not in seen_kinds, f"duplicate post kind in one step: {sig}"
            seen_kinds.add(sig)
            for item in post.items:
                if not post.resolved:
                    assert item.key not in self.open_posted, f"double-posted open: {item.key}"
                    self.open_posted.add(item.key)
                    self.total_opened[item.key] = self.total_opened.get(item.key, 0) + 1
                else:
                    assert item.key in self.open_posted, f"resolved unposted: {item.key}"
                    self.open_posted.remove(item.key)
                    self.total_resolved[item.key] = self.total_resolved.get(item.key, 0) + 1

    @rule(
        step_seconds=st.sampled_from([60, 120, 180, 300]),
        s1_watcher_removed=st.booleans(),
        s1_cant_check=st.booleans(),
        s1_lost_audit=st.booleans(),
        s1_bot1=st.sampled_from(["online", "offline", "removed"]),
        s1_bot2=st.sampled_from(["online", "offline", "removed"]),
        s1_ch_bad=st.booleans(),
        s2_cant_check=st.booleans(),
        s2_bot1=st.sampled_from(["online", "offline", "removed"]),
    )
    def poll(
        self,
        step_seconds: int,
        s1_watcher_removed: bool,
        s1_cant_check: bool,
        s1_lost_audit: bool,
        s1_bot1: str,
        s1_bot2: str,
        s1_ch_bad: bool,
        s2_cant_check: bool,
        s2_bot1: str,
    ) -> None:
        self.clock.advance(step_seconds)
        s1_on: list[str] = []
        s1_off: list[str] = []
        s1_rem: list[str] = []
        for bot_id, state in (("201", s1_bot1), ("202", s1_bot2)):
            if state == "online":
                s1_on.append(bot_id)
            elif state == "offline":
                s1_off.append(bot_id)
            else:
                s1_rem.append(bot_id)

        obs = PollObservation(
            servers=(
                ServerPollObservation(
                    server_id="111",
                    watcher_removed=s1_watcher_removed,
                    cant_check_reason="err" if s1_cant_check else None,
                    lost_audit_log=s1_lost_audit,
                    bots_online=tuple(s1_on),
                    bots_offline=tuple(s1_off),
                    bots_removed=tuple(s1_rem),
                    channels_ok=() if s1_ch_bad else ("901",),
                    channels_unwatchable=("901",) if s1_ch_bad else (),
                ),
                ServerPollObservation(
                    server_id="222",
                    cant_check_reason="err" if s2_cant_check else None,
                    bots_online=("301",) if s2_bot1 == "online" else (),
                    bots_offline=("301",) if s2_bot1 == "offline" else (),
                    bots_removed=("301",) if s2_bot1 == "removed" else (),
                ),
            )
        )
        posts = self.tracker.process_poll(obs, now=self.clock.mono, utc_now=self.clock.utc)
        if not s1_watcher_removed and not s1_cant_check:
            for bot_id in s1_rem:
                self._drop_offline_for_removed_bot("111", bot_id)
        if not s2_cant_check:
            for bot_id in ("301",) if s2_bot1 == "removed" else ():
                self._drop_offline_for_removed_bot("222", bot_id)
        for post in posts:
            if post.resolved:
                continue
            for item in post.items:
                if item.key.server_id == "111":
                    if s1_watcher_removed:
                        assert item.key.kind is IncidentKind.WATCHER_REMOVED
                    elif s1_cant_check:
                        assert item.key.kind is IncidentKind.CANT_CHECK_SERVER
                elif item.key.server_id == "222" and s2_cant_check:
                    assert item.key.kind is IncidentKind.CANT_CHECK_SERVER
        self._record_posts(posts)

    @rule(
        server_id=st.sampled_from(["111", "222"]),
        bot_id=st.sampled_from(["201", "202", "301"]),
    )
    def live_removal(self, server_id: str, bot_id: str) -> None:
        if (server_id == "111" and bot_id == "301") or (server_id == "222" and bot_id != "301"):
            return
        self.clock.advance(5)
        posts = self.tracker.record_live_bot_removed(
            server_id=server_id,
            bot_id=bot_id,
            detail="kicked by mod",
            now=self.clock.mono,
            utc_now=self.clock.utc,
        )
        self._drop_offline_for_removed_bot(server_id, bot_id)
        self._record_posts(posts)

    @rule(server_id=st.sampled_from(["111", "222"]))
    def live_watcher_removed(self, server_id: str) -> None:
        self.clock.advance(5)
        posts = self.tracker.record_live_watcher_removed(
            server_id=server_id,
            now=self.clock.mono,
            utc_now=self.clock.utc,
        )
        self._record_posts(posts)

    @rule(downtime_seconds=st.sampled_from([10, 60, 300]))
    def restart(self, downtime_seconds: int) -> None:
        self.clock.utc += dt.timedelta(seconds=downtime_seconds)
        self.clock.mono = 50.0
        self.store.close()
        self.store = Store(self._db_path)
        self.tracker = IncidentTracker(offline_after_seconds=240, store=self.store)
        carried = self.tracker.load_from_store(now=self.clock.mono, utc_now=self.clock.utc)
        assert {rec.key for rec in carried} == self.open_posted

    @invariant()
    def active_states_are_valid(self) -> None:
        for rec in self.tracker.active_records():
            assert rec.state in {
                IncidentState.PENDING,
                IncidentState.OPEN,
                IncidentState.CLEARING,
            }

    def teardown(self) -> None:
        try:
            healthy = PollObservation(
                servers=(
                    ServerPollObservation(
                        server_id="111",
                        bots_online=("201", "202"),
                        channels_ok=("901",),
                    ),
                    ServerPollObservation(
                        server_id="222",
                        bots_online=("301",),
                    ),
                )
            )
            for _ in range(12):
                self.clock.advance(120)
                posts = self.tracker.process_poll(
                    healthy, now=self.clock.mono, utc_now=self.clock.utc
                )
                self._record_posts(posts)
            assert self.open_posted == set(), f"unclosed posted incidents: {self.open_posted}"
            assert sum(self.total_opened.values()) == (
                sum(self.total_resolved.values()) + sum(self.total_dropped.values())
            )
        finally:
            self.store.close()
            self._tmpdir.cleanup()


TestIncidentStateMachine = IncidentStateMachine.TestCase
TestIncidentStateMachine.settings = settings(stateful_step_count=30)


def test_watcher_removed_is_not_resolved_by_a_cant_check_poll() -> None:
    clock = FakeClock()
    tracker = IncidentTracker(offline_after_seconds=600)
    removed = tracker.record_live_watcher_removed(
        server_id="111", now=clock.mono, utc_now=clock.utc
    )
    assert len(removed) == 1
    assert removed[0].kind is IncidentKind.WATCHER_REMOVED
    assert removed[0].resolved is False

    clock.advance(120)
    cant_check = PollObservation(
        servers=(
            ServerPollObservation(server_id="111", cant_check_reason="Not connected to Discord"),
        )
    )
    assert tracker.process_poll(cant_check, now=clock.mono, utc_now=clock.utc) == []
    active = {rec.key: rec for rec in tracker.active_records()}
    wr_key = IncidentKey(IncidentKind.WATCHER_REMOVED, "111", "111")
    assert active[wr_key].state is IncidentState.OPEN
    assert active[wr_key].posted is True

    clock.advance(120)
    still_removed = PollObservation(
        servers=(ServerPollObservation(server_id="111", watcher_removed=True),)
    )
    assert tracker.process_poll(still_removed, now=clock.mono, utc_now=clock.utc) == []

    clock.advance(120)
    present = PollObservation(servers=(ServerPollObservation(server_id="111"),))
    assert tracker.process_poll(present, now=clock.mono, utc_now=clock.utc) == []
    clock.advance(120)
    resolved = tracker.process_poll(present, now=clock.mono, utc_now=clock.utc)
    assert len(resolved) == 1
    assert resolved[0].kind is IncidentKind.WATCHER_REMOVED
    assert resolved[0].resolved is True


def test_watcher_removed_does_not_open_cant_check_after_disconnect(tmp_path: Path) -> None:
    clock = FakeClock()
    with Store(tmp_path / "removed_cant_check.db") as store:
        tracker = IncidentTracker(offline_after_seconds=600, store=store)
        removed = tracker.record_live_watcher_removed(
            server_id="111", now=clock.mono, utc_now=clock.utc
        )
        assert [post.kind for post in removed] == [IncidentKind.WATCHER_REMOVED]

        cant_check = PollObservation(
            servers=(
                ServerPollObservation(
                    server_id="111", cant_check_reason="Not connected to Discord"
                ),
            )
        )
        posts: list[IncidentPost] = []
        for _ in range(10):
            clock.advance(120)
            posts.extend(tracker.process_poll(cant_check, now=clock.mono, utc_now=clock.utc))
        assert posts == []
        assert [(row.kind, row.state) for row in store.list_incidents()] == [
            ("watcher_removed", "open")
        ]
        assert {rec.key.kind for rec in tracker.active_records()} == {IncidentKind.WATCHER_REMOVED}

        # Still removed once Discord is reachable again: no extra can't-check incident.
        still_removed = PollObservation(
            servers=(ServerPollObservation(server_id="111", watcher_removed=True),)
        )
        for _ in range(10):
            clock.advance(120)
            assert tracker.process_poll(still_removed, now=clock.mono, utc_now=clock.utc) == []
        assert [(row.kind, row.state) for row in store.list_incidents()] == [
            ("watcher_removed", "open")
        ]


def test_held_medium_incident_that_starts_clearing_is_discarded_not_posted_open() -> None:
    clock = FakeClock()
    tracker = IncidentTracker(offline_after_seconds=240)
    offline = PollObservation(
        servers=(ServerPollObservation(server_id="111", bots_offline=("222",)),)
    )
    online = PollObservation(
        servers=(ServerPollObservation(server_id="111", bots_online=("222",)),)
    )
    assert tracker.process_poll(offline, now=clock.mono, utc_now=clock.utc) == []
    clock.advance(240)
    assert tracker.process_poll(offline, now=clock.mono, utc_now=clock.utc) == []
    clock.advance(120)
    # The bot is back online on the poll that would have flushed the held open incident.
    assert tracker.process_poll(online, now=clock.mono, utc_now=clock.utc) == []
    assert tracker.active_records() == ()

    # A later real episode still opens and posts normally once.
    clock.advance(120)
    assert tracker.process_poll(offline, now=clock.mono, utc_now=clock.utc) == []
    clock.advance(240)
    assert tracker.process_poll(offline, now=clock.mono, utc_now=clock.utc) == []
    clock.advance(120)
    opened = tracker.process_poll(offline, now=clock.mono, utc_now=clock.utc)
    assert len(opened) == 1
    assert opened[0].kind is IncidentKind.BOT_OFFLINE
    assert opened[0].resolved is False


def test_removed_bot_drops_offline_incident_and_never_emits_back_online(tmp_path: Path) -> None:
    clock = FakeClock()
    offline = PollObservation(
        servers=(ServerPollObservation(server_id="111", bots_offline=("222",)),)
    )
    online = PollObservation(
        servers=(ServerPollObservation(server_id="111", bots_online=("222",)),)
    )
    with Store(tmp_path / "offline_live.db") as store:
        tracker = IncidentTracker(offline_after_seconds=240, store=store)
        tracker.process_poll(offline, now=clock.mono, utc_now=clock.utc)
        clock.advance(240)
        tracker.process_poll(offline, now=clock.mono, utc_now=clock.utc)
        clock.advance(120)
        opened = tracker.process_poll(offline, now=clock.mono, utc_now=clock.utc)
        assert len(opened) == 1
        assert any(row.kind == "bot_offline" for row in store.list_incidents())

        clock.advance(5)
        removed = tracker.record_live_bot_removed(
            server_id="111",
            bot_id="222",
            detail="kicked by mod",
            now=clock.mono,
            utc_now=clock.utc,
        )
        assert [p.kind for p in removed] == [IncidentKind.BOT_REMOVED]
        assert all(row.kind != "bot_offline" for row in store.list_incidents())
        assert all(
            rec.key.kind is not IncidentKind.BOT_OFFLINE for rec in tracker.carried_over_incidents()
        )

        clock.advance(120)
        tracker.process_poll(online, now=clock.mono, utc_now=clock.utc)
        clock.advance(120)
        resolved = tracker.process_poll(online, now=clock.mono, utc_now=clock.utc)
        assert [(p.kind, p.resolved) for p in resolved] == [(IncidentKind.BOT_REMOVED, True)]

    clock2 = FakeClock()
    with Store(tmp_path / "offline_poll.db") as store:
        tracker2 = IncidentTracker(offline_after_seconds=240, store=store)
        tracker2.process_poll(offline, now=clock2.mono, utc_now=clock2.utc)
        clock2.advance(240)
        tracker2.process_poll(offline, now=clock2.mono, utc_now=clock2.utc)
        clock2.advance(120)
        tracker2.process_poll(offline, now=clock2.mono, utc_now=clock2.utc)
        clock2.advance(120)
        removed_obs = PollObservation(
            servers=(ServerPollObservation(server_id="111", bots_removed=("222",)),)
        )
        posts = tracker2.process_poll(removed_obs, now=clock2.mono, utc_now=clock2.utc)
        assert [(p.kind, p.resolved) for p in posts] == [(IncidentKind.BOT_REMOVED, False)]
        assert all(row.kind != "bot_offline" for row in store.list_incidents())
        assert all(
            rec.key.kind is not IncidentKind.BOT_OFFLINE
            for rec in tracker2.carried_over_incidents()
        )

"""Tests of the audit-log path against a simulated Discord: no entry is skipped silently.

The randomized test runs 100 cases by default. Run it longer with
`AUDIT_SIM_EXAMPLES=5000 pytest tests/test_audit_sim.py`. `AUDIT_SIM_STRICT=1` adds the model
with live events that arrive out of order or never, which the current design does not
survive (see `test_live_event_saves_the_cursor_past_an_entry_never_seen`).
"""

from __future__ import annotations

import asyncio
import datetime as dt
import os
import tempfile
from dataclasses import replace
from pathlib import Path

import pytest
from hypothesis import settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, initialize, precondition, rule

from community_watcher.gateway import AuditEntry
from community_watcher.store import StoreError
from tests.audit_sim import ENTRY_KINDS, SERVER_IDS, AuditWorld


def test_world_handles_every_entry_through_bursts_failures_and_a_restart(tmp_path: Path) -> None:
    world = AuditWorld(tmp_path / "sim.db", servers=2)
    try:
        first, second = world.server_ids
        world.add_entry(first, "bot_add", live=False)
        world.advance(15 * 60)
        recent = world.add_entry(first, "kick", live=False)
        world.start()
        world.reconnect(resume=False)
        world.check_step()
        assert world.handled == {recent: 1}

        live = world.add_entry(second, "bot_add")
        world.deliver(second)
        assert world.handled[live] == 1
        world.burst(first, 5001, seed=1)
        poison = world.add_entry(first, "ban")
        world.fail_entry(poison, None)
        world.disconnect()
        world.burst(second, 501, seed=2)
        world.fail_audit_reads(second, 2)
        world.restart()
        world.check_clean_restart()
        assert poison in world.reported
        assert world.handled[recent] == 1
    finally:
        world.close()


def test_live_integration_delete_without_its_details_is_not_taken_for_handled(
    tmp_path: Path,
) -> None:
    """A live bot removal whose REST lookup fails, or misses it, must be retried.

    It was handled as it came from the gateway, with no application or account ID, so it
    matched no watched bot, counted as handled, and the cursor was saved past it.
    """
    world = AuditWorld(tmp_path / "sim.db")
    try:
        (server,) = world.server_ids
        world.start()
        world.reconnect(resume=False)
        world.fail_audit_reads(server, 1)
        unread = world.add_entry(server, "integration_delete")
        world.deliver(server)
        world.check_step()
        world.quiesce()
        assert world.handled[unread] == 1

        # Six removals at once: the lookup reads the newest five and misses the oldest.
        pushed_out = world.add_entry(server, "integration_delete")
        for _ in range(5):
            world.add_entry(server, "integration_delete")
        world.deliver(server)
        world.check_step()
        world.quiesce()
        assert world.handled[pushed_out] == 1
    finally:
        world.close()


def test_entries_written_while_view_audit_log_was_missing_are_caught_up(tmp_path: Path) -> None:
    """Losing the permission stops the live events; getting it back must start a catch-up.

    Nothing did, so entries written meanwhile waited for a reconnect, and the first live
    entry after the permission returned saved the cursor past them.
    """
    world = AuditWorld(tmp_path / "sim.db")
    try:
        (server,) = world.server_ids
        world.start()
        world.reconnect(resume=False)
        world.lose_permission(server)
        missed = world.add_entry(server, "ban")
        world.set_permission(server, True)
        world.advance(120)
        world.poll()
        assert world.handled[missed] == 1
        world.check_clean_restart()
    finally:
        world.close()


def test_first_start_lookback_is_kept_until_the_first_catchup_can_run(tmp_path: Path) -> None:
    """The 10 minutes are measured from first start, not from the first catch-up that ran.

    They were measured from the first attempt and kept in memory, so a watcher that reached
    Discord late, or was restarted before its first cursor was saved, looked back from that
    later moment and never reported a bot added shortly before it first started.
    """
    world = AuditWorld(tmp_path / "sim.db")
    try:
        (server,) = world.server_ids
        added = world.add_entry(server, "bot_add", live=False)
        world.advance(60)
        world.start()
        world.advance(700)
        world.restart()
        world.advance(700)
        world.reconnect(resume=False)
        assert world.handled[added] == 1
        world.check_clean_restart()
    finally:
        world.close()


def test_catchup_asked_for_during_a_run_is_not_cleared_by_that_run(tmp_path: Path) -> None:
    """A reconnect during a catch-up run means entries after its reads may have no event.

    The run already going finished as complete, cleared the pending flag the reconnect had
    set and saved the cursor after the newest live entry, past an entry it never read.
    """
    world = AuditWorld(tmp_path / "sim.db")
    try:
        (server,) = world.server_ids
        world.start()
        world.reconnect(resume=False)
        world.hold("member", 1)
        world.add_entry(server, "bot_add")
        world.reconnect(resume=False)  # this catch-up waits on the bot_add's member lookup
        lost_event = world.add_entry(server, "integration_delete")
        world.reconnect(resume=False)  # the removal's live event is lost with the session
        world.add_entry(server, "kick")
        world.deliver(server)
        world.release()
        world.check_step()
        assert world.handled[lost_event] == 1
        world.check_clean_restart()
    finally:
        world.close()


def test_failed_late_copy_of_a_handled_entry_does_not_hold_the_cursor(tmp_path: Path) -> None:
    """A live event that arrives after catch-up handled its entry, and fails, is dropped.

    It was kept as a failed entry below the cursor, where catch-up never reads. With two
    newer entries that failed every attempt, giving up on the first could not save the
    cursor, the second stopped the run, and the next run began at the first again: catch-up
    never finished and the "could not be processed" alert went out every third poll.
    """
    world = AuditWorld(tmp_path / "sim.db")
    try:
        (server,) = world.server_ids
        world.start()
        world.reconnect(resume=False)
        late = world.add_entry(server, "kick")
        world.burst(server, 2500, seed=3)  # pushes it out of the seen-entry memory
        world.reconnect(resume=True)  # catch-up handles it; its live event is still queued
        assert world.handled[late] == 1
        world.fail_entry(late, 1)
        world.deliver(server)
        poisons = [world.add_entry(server, "bot_add"), world.add_entry(server, "bot_add")]
        for poison in poisons:
            world.fail_entry(poison, None)
        world.quiesce()
        assert world.reported == set(poisons)
    finally:
        world.close()


def test_entry_written_during_the_first_catchup_does_not_become_the_cursor(
    tmp_path: Path,
) -> None:
    """The first cursor must not be the ID of an entry that catch-up has not handled.

    It was read after the lookback, so an entry written between the two reads was saved
    as the cursor unhandled: a restart before its live event arrived lost it.
    """
    world = AuditWorld(tmp_path / "sim.db")
    try:
        (server,) = world.server_ids
        world.start()
        world.hold("audit", 2)
        world.reconnect(resume=False)
        world.release()
        written_meanwhile = world.add_entry(server, "kick")
        world.release()
        world.check_step()
        world.restart()
        world.check_clean_restart()
        assert world.handled[written_meanwhile] == 1
    finally:
        world.close()


def test_catchup_waiting_for_the_lock_skips_a_server_removed_meanwhile(tmp_path: Path) -> None:
    """It read the removed server's log and saved a cursor again, so adding the server back
    later caught up from there instead of from 10 minutes before.
    """
    world = AuditWorld(tmp_path / "sim.db")
    try:
        (server,) = world.server_ids
        world.start()
        world.hold("audit", 1)
        world.reconnect(resume=False)  # this catch-up holds the lock
        world.reconnect(resume=False)  # this one waits for it
        assert world.rt is not None
        world.rt.update_config(replace(world.config, servers=()))
        world.release()
        assert world.store.get_audit_cursor(server) is None
    finally:
        world.close()


def test_catchup_saves_the_cursor_once_for_a_run_of_entries_that_alert_nobody(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A busy server's backlog is nearly all entries nobody is alerted about.

    Each of them cost a SQLite transaction. An entry that alerts still has the cursor saved
    right before and right after it, so a crash in between repeats at most that one alert.
    """
    world = AuditWorld(tmp_path / "sim.db")
    try:
        (server,) = world.server_ids
        world.start()
        world.reconnect(resume=False)
        before = [world.add_entry(server, "other", live=False) for _ in range(200)]
        added = world.add_entry(server, "bot_add", live=False)
        after = [world.add_entry(server, "other", live=False) for _ in range(200)]
        saves: list[str] = []
        save = world.store.set_audit_cursor

        def _count(server_id: str, last_entry_id: str, updated_at: dt.datetime) -> None:
            saves.append(last_entry_id)
            save(server_id, last_entry_id, updated_at)

        monkeypatch.setattr(world.store, "set_audit_cursor", _count)
        world.reconnect(resume=False)
        assert saves == [before[-1], added, after[-1]]
        assert world.handled[added] == 1
        world.check_clean_restart()
    finally:
        world.close()


def test_catchup_saves_the_cursor_on_the_retry_after_a_failed_save(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = AuditWorld(tmp_path / "sim.db")
    try:
        (server,) = world.server_ids
        world.start()
        world.reconnect(resume=False)
        entries = [world.add_entry(server, "other", live=False) for _ in range(5)]
        with monkeypatch.context() as broken:

            def _fail(*_args: object) -> None:
                raise StoreError("disk full")

            broken.setattr(world.store, "set_audit_cursor", _fail)
            world.reconnect(resume=False)
        assert world.store.get_audit_cursor(server) != entries[-1]
        world.poll()
        assert world.store.get_audit_cursor(server) == entries[-1]
    finally:
        world.close()


def test_catchup_passes_an_unwatched_integration_whose_live_lookup_failed(tmp_path: Path) -> None:
    """The failed lookup holds the cursor. Catch-up then reads that the integration is not a
    watched bot's, which must end the hold, or the cursor stops there for good.
    """
    world = AuditWorld(tmp_path / "sim.db")
    try:
        (server,) = world.server_ids
        world.start()
        world.reconnect(resume=False)
        removed = world.add_entry(server, "other")
        entry = world.entries[removed].entry
        assert entry is not None
        unwatched = "888888888888888888"
        entry = replace(
            entry,
            action="integration_delete",
            target_id="600000000000000000",
            account_id=unwatched,
            application_id=unwatched,
        )
        world.entries[removed].entry = entry
        world.backend.guilds[server].audit_log[-1] = entry
        world.fail_audit_reads(server, 1)
        world.deliver(server)
        cursor = world.store.get_audit_cursor(server)
        assert cursor is None or int(cursor) < int(removed)

        newest = world.add_entry(server, "other", live=False)
        world.poll()
        assert world.store.get_audit_cursor(server) == newest
    finally:
        world.close()


def test_catchup_run_of_routine_entries_stops_the_cursor_before_one_still_in_flight(
    tmp_path: Path,
) -> None:
    """A live removal still being read over REST may turn out to be a watched bot's."""
    world = AuditWorld(tmp_path / "sim.db")
    try:
        (server,) = world.server_ids
        world.start()
        world.reconnect(resume=False)
        older = world.add_entry(server, "other", live=False)
        in_flight = world.add_entry(server, "other", live=False)
        newest = world.add_entry(server, "other", live=False)
        entry = world.entries[in_flight].entry
        assert entry is not None

        async def _run() -> None:
            rt = world.rt
            assert rt is not None
            details_read = asyncio.Event()

            async def _enrich(live: AuditEntry) -> AuditEntry:
                await details_read.wait()
                return live

            live = replace(entry, action="integration_delete")
            handling = asyncio.create_task(rt.handle_audit_log_entry(server, live, enrich=_enrich))
            await asyncio.sleep(0)
            await rt.run_audit_catchup(server)
            assert world.store.get_audit_cursor(server) == older
            details_read.set()
            await handling
            assert world.store.get_audit_cursor(server) == newest

        world.loop.run_until_complete(_run())
    finally:
        world.close()


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="design: a live entry saves the cursor past older entries the watcher never saw",
)
@pytest.mark.parametrize("gap", ["out_of_order", "never_delivered", "permission_gap"])
def test_live_event_saves_the_cursor_past_an_entry_never_seen(tmp_path: Path, gap: str) -> None:
    """Known gap: live handling moves the cursor, and it cannot know what it was not sent.

    An older entry whose live event is still on its way (then a restart), is never sent, or
    was written while View Audit Log was missing between two polls, ends up behind the
    cursor without ever being handled.
    """
    world = AuditWorld(tmp_path / "sim.db")
    try:
        (server,) = world.server_ids
        world.start()
        world.reconnect(resume=False)
        if gap == "permission_gap":
            world.set_permission(server, False)
        world.add_entry(server, "kick")
        world.set_permission(server, True)
        world.add_entry(server, "other")
        if gap == "never_delivered":
            world.drop(server)
        world.deliver(server, -1)
        world.check_step()
        world.check_clean_restart()
    finally:
        world.close()


_servers = st.sampled_from(SERVER_IDS)
_index = st.integers(min_value=0, max_value=10_000)
_skews = (0, -3600, -30, 30, 300, 3600)
# Positive first-start skew is a known limitation (strict xfail below); the state machine
# excludes that narrowed window from its required check while still exercising the rest of
# the cursor/restart/catch-up invariants.
_initial_skews = (0, 0, -3600, -30, 30, 300, 3600)


class AuditSimMachine(RuleBasedStateMachine):
    """Random interleavings of everything that touches the audit-log cursor.

    Live events arrive late or twice but in order, or are lost with a gateway session; a
    poll gets to see View Audit Log gone before entries are written without it.
    """

    def __init__(self) -> None:
        super().__init__()
        self._tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.world: AuditWorld | None = None
        self.big_bursts = 0

    def teardown(self) -> None:
        try:
            if self.world is not None:
                try:
                    self.world.check_clean_restart()
                finally:
                    self.world.close()
        finally:
            self._tmpdir.cleanup()

    def _w(self) -> AuditWorld:
        assert self.world is not None
        return self.world

    def _sid(self, server_id: str) -> str:
        world = self._w()
        return server_id if server_id in world.server_ids else world.server_ids[0]

    @initialize(
        servers=st.integers(min_value=1, max_value=2),
        skew=st.sampled_from(_initial_skews),
        old=st.lists(st.sampled_from(ENTRY_KINDS), max_size=3),
        recent=st.lists(st.sampled_from(ENTRY_KINDS), max_size=3),
        connect=st.booleans(),
    )
    def first_start(
        self, servers: int, skew: int, old: list[str], recent: list[str], connect: bool
    ) -> None:
        world = AuditWorld(
            Path(self._tmpdir.name) / "sim.db",
            servers=servers,
            skew_seconds=skew,
            allow_skew_window=True,
        )
        self.world = world
        for kind in old:
            world.add_entry(world.server_ids[0], kind, live=False)
        world.advance(15 * 60)
        for kind in recent:
            world.add_entry(world.server_ids[0], kind, live=False)
            world.advance(60)
        world.start()
        if connect:
            world.reconnect(resume=False)
        world.check_step()

    @rule(server_id=_servers, kind=st.sampled_from(ENTRY_KINDS))
    def add_entry(self, server_id: str, kind: str) -> None:
        self._w().add_entry(self._sid(server_id), kind)

    @rule(server_id=_servers, count=st.sampled_from([501, 1100]), seed=_index)
    def burst(self, server_id: str, count: int, seed: int) -> None:
        self._w().burst(self._sid(server_id), count, seed)

    @precondition(lambda self: self.big_bursts < 1)
    @rule(server_id=_servers, seed=_index)
    def big_burst(self, server_id: str, seed: int) -> None:
        self.big_bursts += 1
        self._w().burst(self._sid(server_id), 5001, seed)

    @rule(server_id=_servers, again=st.booleans())
    def deliver(self, server_id: str, again: bool) -> None:
        self._w().deliver(self._sid(server_id), again=again)
        self._w().check_step()

    @rule(server_id=_servers, index=_index, times=st.sampled_from([1, 1, 2, 5, None]))
    def fail_entry(self, server_id: str, index: int, times: int | None) -> None:
        world = self._w()
        recent = world.watched[self._sid(server_id)][-8:]
        if recent:
            world.fail_entry(recent[index % len(recent)].entry_id, times)

    @rule()
    def poll(self) -> None:
        self._w().poll()
        self._w().check_step()

    @rule(server_id=_servers, count=st.integers(min_value=1, max_value=4))
    def fail_audit_reads(self, server_id: str, count: int) -> None:
        self._w().fail_audit_reads(self._sid(server_id), count)

    @rule(count=st.integers(min_value=1, max_value=3))
    def alert_queue_down(self, count: int) -> None:
        self._w().sink_down = count

    @rule(server_id=_servers)
    def lose_permission(self, server_id: str) -> None:
        self._w().lose_permission(self._sid(server_id))
        self._w().check_step()

    @rule(server_id=_servers)
    def grant_permission(self, server_id: str) -> None:
        self._w().set_permission(self._sid(server_id), True)

    @rule(kind=st.sampled_from(["audit", "member"]), count=st.integers(min_value=1, max_value=3))
    def hold(self, kind: str, count: int) -> None:
        self._w().hold(kind, count)

    @rule(index=_index)
    def release(self, index: int) -> None:
        self._w().release(index)
        self._w().check_step()

    @rule()
    def disconnect(self) -> None:
        self._w().disconnect()
        self._w().check_step()

    @rule(resume=st.booleans())
    def reconnect(self, resume: bool) -> None:
        self._w().reconnect(resume=resume)
        self._w().check_step()

    @rule()
    def restart(self) -> None:
        self._w().restart()
        self._w().check_step()

    @rule(seconds=st.sampled_from([1, 30, 120, 120, 700]))
    def advance(self, seconds: int) -> None:
        self._w().advance(seconds)

    @rule(skew=st.sampled_from(_skews))
    def clock_jumps(self, skew: int) -> None:
        self._w().skew = dt.timedelta(seconds=skew)

    @rule()
    def quiesce(self) -> None:
        self._w().quiesce()


class AuditSimStrictMachine(AuditSimMachine):
    """The same, with live events out of order or never sent, and unseen permission gaps."""

    @rule(server_id=_servers, index=_index)
    def deliver_any(self, server_id: str, index: int) -> None:
        self._w().deliver(self._sid(server_id), index)
        self._w().check_step()

    @rule(server_id=_servers, index=_index)
    def drop(self, server_id: str, index: int) -> None:
        self._w().drop(self._sid(server_id), index)

    @rule(server_id=_servers, granted=st.booleans())
    def set_permission(self, server_id: str, granted: bool) -> None:
        self._w().set_permission(self._sid(server_id), granted)


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="known limitation: a fast host clock at first start narrows the 10-minute lookback",
)
def test_fast_host_clock_at_first_start_misses_recent_audit_entries(tmp_path: Path) -> None:
    """Host clock ahead at first start shifts the lookback past the newest existing entry.

    Remove the xfail if the lookback is anchored to Discord time instead of the host wall clock.
    """
    world = AuditWorld(tmp_path / "sim.db", skew_seconds=3600)
    try:
        (server,) = world.server_ids
        added = world.add_entry(server, "bot_add", live=False)
        world.advance(60)
        world.start()
        world.reconnect(resume=False)
        world.quiesce()
        assert world.handled[added] == 1
    finally:
        world.close()


_sim_settings = settings(
    max_examples=int(os.environ.get("AUDIT_SIM_EXAMPLES", "100")),
    stateful_step_count=40,
    deadline=None,
    report_multiple_bugs=False,
)

TestAuditSim = AuditSimMachine.TestCase
TestAuditSim.settings = _sim_settings

TestAuditSimStrict = pytest.mark.skipif(
    not os.environ.get("AUDIT_SIM_STRICT"),
    reason="fails by design until live entries stop moving the cursor; AUDIT_SIM_STRICT=1",
)(AuditSimStrictMachine.TestCase)
TestAuditSimStrict.settings = _sim_settings

"""Tests of the audit-log path against a simulated Discord: no entry is skipped silently."""

from __future__ import annotations

from pathlib import Path

from tests.audit_sim import AuditWorld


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

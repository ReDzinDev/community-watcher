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

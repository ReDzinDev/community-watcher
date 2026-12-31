"""Tests for SQLite persistence, migrations, transactions, and retention purges."""

from __future__ import annotations

import datetime as dt
import sqlite3
from pathlib import Path

import pytest

from community_watcher.store import (
    IncidentRow,
    Store,
    StoreError,
)

UTC = dt.UTC


def test_fresh_database_created_at_v1_in_wal_mode(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "watcher.db"
    with Store(db_path) as store:
        assert store.schema_version() == 1
        tables = store.list_tables()
        assert {
            "incidents",
            "channels",
            "usual_senders",
            "audit_cursor",
            "outbox",
            "meta",
        }.issubset(tables)

    conn = sqlite3.connect(db_path)
    try:
        row = conn.execute("PRAGMA journal_mode").fetchone()
    finally:
        conn.close()
    assert row is not None and str(row[0]).lower() == "wal"

    # Fresh database creation does not produce a backup file.
    assert not (tmp_path / "data" / "watcher.db.bak-1").exists()


def test_fake_v2_migration_creates_bak_1_copy_and_upgrades(tmp_path: Path) -> None:
    db_path = tmp_path / "watcher.db"
    now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)

    with Store(db_path) as store:
        store.set_audit_cursor("111111111111111111", "999999999999999999", now)
        assert store.schema_version() == 1

    def migrate_to_v2(conn: sqlite3.Connection) -> None:
        conn.execute("ALTER TABLE audit_cursor ADD COLUMN note TEXT NOT NULL DEFAULT ''")

    with Store(db_path, migrations=[(2, migrate_to_v2)]) as store:
        assert store.schema_version() == 2
        assert store.get_audit_cursor("111111111111111111") == "999999999999999999"

    bak_path = tmp_path / "watcher.db.bak-1"
    assert bak_path.exists()

    bak_conn = sqlite3.connect(bak_path)
    try:
        version_row = bak_conn.execute(
            "SELECT value FROM meta WHERE key = 'schema_version'"
        ).fetchone()
        assert version_row == ("1",)
        cursor_row = bak_conn.execute(
            "SELECT last_entry_id FROM audit_cursor WHERE server_id = '111111111111111111'"
        ).fetchone()
        assert cursor_row == ("999999999999999999",)
        cols = {row[1] for row in bak_conn.execute("PRAGMA table_info(audit_cursor)").fetchall()}
        assert "note" not in cols
    finally:
        bak_conn.close()


def test_failed_migration_rolls_back_and_keeps_bak_1(tmp_path: Path) -> None:
    db_path = tmp_path / "watcher.db"
    with Store(db_path) as store:
        assert store.schema_version() == 1

    def broken_v2(conn: sqlite3.Connection) -> None:
        conn.execute("CREATE TABLE temp_migration_marker (id INTEGER)")
        raise RuntimeError("boom during migration")

    with pytest.raises(StoreError, match="migration"):
        Store(db_path, migrations=[(2, broken_v2)])

    assert (tmp_path / "watcher.db.bak-1").exists()
    with Store(db_path) as store:
        assert store.schema_version() == 1
        assert "temp_migration_marker" not in store.list_tables()


def test_multi_step_migration_and_partial_failure_and_invalid_sequence(tmp_path: Path) -> None:
    db_path = tmp_path / "watcher.db"
    with Store(db_path) as store:
        assert store.schema_version() == 1

    def migrate_v2(conn: sqlite3.Connection) -> None:
        conn.execute("CREATE TABLE v2_table (id INTEGER PRIMARY KEY)")

    def failing_v3(conn: sqlite3.Connection) -> None:
        conn.execute("CREATE TABLE v3_table (id INTEGER PRIMARY KEY)")
        raise RuntimeError("v3 failed")

    with pytest.raises(StoreError, match="contiguous"):
        Store(db_path, migrations=[(3, migrate_v2)])

    with pytest.raises(StoreError, match="contiguous"):
        Store(db_path, migrations=[(1, migrate_v2)])

    with pytest.raises(StoreError, match="version 3"):
        Store(db_path, migrations=[(2, migrate_v2), (3, failing_v3)])

    assert (tmp_path / "watcher.db.bak-1").exists()
    with Store(db_path, migrations=[(2, migrate_v2)]) as store:
        assert store.schema_version() == 2
        assert "v2_table" in store.list_tables()
        assert "v3_table" not in store.list_tables()


def test_refuses_downgrade_and_corrupt_schema_databases(tmp_path: Path) -> None:
    db_path = tmp_path / "watcher.db"

    def migrate_to_v2(conn: sqlite3.Connection) -> None:
        conn.execute("ALTER TABLE audit_cursor ADD COLUMN note TEXT NOT NULL DEFAULT ''")

    with Store(db_path, migrations=[(2, migrate_to_v2)]) as store:
        assert store.schema_version() == 2

    with pytest.raises(StoreError, match="newer"):
        Store(db_path)

    # Corrupt schema_version < 1
    bad_low = tmp_path / "low.db"
    with Store(bad_low) as store:
        store.set_meta("schema_version", "0")
    with pytest.raises(StoreError, match="below minimum"):
        Store(bad_low)

    # Non-integer schema_version
    bad_nan = tmp_path / "nan.db"
    with Store(bad_nan) as store:
        store.set_meta("schema_version", "not-a-number")
    with pytest.raises(StoreError, match="valid integer"):
        Store(bad_nan)

    # Non-empty existing database missing meta table
    foreign_db = tmp_path / "foreign.db"
    conn = sqlite3.connect(foreign_db)
    try:
        conn.execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(StoreError, match="missing the meta table"):
        Store(foreign_db)


def test_retention_purges_remove_exact_expired_rows(tmp_path: Path) -> None:
    db_path = tmp_path / "watcher.db"
    now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)

    with Store(db_path) as store:
        # Channels: active, unwatched <30d (kept), unwatched 30d ago (purged)
        store.upsert_channel("100", "111", "500", first_watched_at=now - dt.timedelta(days=200))
        store.upsert_channel(
            "200",
            "111",
            "600",
            first_watched_at=now - dt.timedelta(days=100),
            unwatched_since=now - dt.timedelta(days=30) + dt.timedelta(seconds=1),
        )
        store.upsert_channel(
            "300",
            "111",
            "700",
            first_watched_at=now - dt.timedelta(days=100),
            unwatched_since=now - dt.timedelta(days=30),
        )

        # Usual senders on active channel 100: one expired (183d), one kept (183d - 1s)
        store.upsert_usual_sender("100", "user:old", now - dt.timedelta(days=183))
        store.upsert_usual_sender(
            "100", "user:fresh", now - dt.timedelta(days=183) + dt.timedelta(seconds=1)
        )
        # Verify is_usual_sender respects the exact 183-day boundary even pre-purge
        assert store.is_usual_sender("100", "user:old", now=now) is False
        assert store.is_usual_sender("100", "user:fresh", now=now) is True

        # Sender on channel 300 should cascade-delete when channel 300 is purged
        store.upsert_usual_sender("300", "user:on-purged-ch", now - dt.timedelta(days=1))

        # Outbox: one expired (24h), one kept (24h - 1s)
        old_id = store.enqueue_outbox(
            "slack", '{"text":"old"}', created_at=now - dt.timedelta(hours=24)
        )
        fresh_id = store.enqueue_outbox(
            "slack",
            '{"text":"fresh"}',
            created_at=now - dt.timedelta(hours=24) + dt.timedelta(seconds=1),
        )

        purged = store.purge_expired(now)
        assert purged.usual_senders == 1
        assert purged.channels == 1
        assert purged.outbox == 1

        assert store.get_channel("100") is not None
        assert store.get_channel("200") is not None
        assert store.get_channel("300") is None

        assert store.is_usual_sender("100", "user:fresh", now=now) is True
        assert store.is_usual_sender("300", "user:on-purged-ch", now=now) is False

        remaining = store.peek_oldest_outbox("slack")
        assert remaining is not None
        assert remaining.id == fresh_id
        assert old_id != fresh_id


def test_channel_unwatched_idempotency_rewatch_and_monotonic_sender_timestamp(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "watcher.db"
    t0 = dt.datetime(2026, 6, 1, 0, 0, 0, tzinfo=UTC)

    with Store(db_path) as store:
        store.upsert_channel("100", "111", "9001", first_watched_at=t0)
        store.mark_channel_unwatched("100", t0 + dt.timedelta(days=1))
        # Second unwatched call with later timestamp must NOT reset the 30-day clock
        store.mark_channel_unwatched("100", t0 + dt.timedelta(days=20))
        ch = store.get_channel("100")
        assert ch is not None
        assert ch.unwatched_since == t0 + dt.timedelta(days=1)

        # Re-watching within 30 days clears unwatched_since and keeps watermark across purge
        store.mark_channel_watched("100")
        store.purge_expired(t0 + dt.timedelta(days=40))
        ch2 = store.get_channel("100")
        assert ch2 is not None
        assert ch2.watermark == "9001"
        assert ch2.unwatched_since is None

        # Monotonic last_post_at: older reverse-chronological post must not overwrite newer
        newer = t0 + dt.timedelta(days=50)
        older = t0 + dt.timedelta(days=1)
        store.upsert_usual_sender("100", "user:alice", newer)
        store.upsert_usual_sender("100", "user:alice", older)
        # 183 days after older, still within 183 days of newer -> still usual
        assert (
            store.is_usual_sender("100", "user:alice", now=older + dt.timedelta(days=190)) is True
        )


def test_watermark_and_sender_update_roll_back_together_on_failure(tmp_path: Path) -> None:
    db_path = tmp_path / "watcher.db"
    now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)

    with Store(db_path) as store:
        store.upsert_channel("100", "111", "1000", first_watched_at=now - dt.timedelta(days=1))
        store.upsert_usual_sender("100", "user:existing", now - dt.timedelta(hours=2))

        with pytest.raises(RuntimeError, match="simulated crash"), store.transaction():
            store.upsert_channel("100", "111", "2000", first_watched_at=now - dt.timedelta(days=1))
            store.upsert_usual_sender("100", "user:new", now)
            raise RuntimeError("simulated crash")

        ch = store.get_channel("100")
        assert ch is not None
        assert ch.watermark == "1000"
        assert store.is_usual_sender("100", "user:existing", now=now) is True
        assert store.is_usual_sender("100", "user:new", now=now) is False


def test_incidents_state_guard_outbox_lifecycle_and_meta_roundtrip(tmp_path: Path) -> None:
    db_path = tmp_path / "watcher.db"
    now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)

    with Store(db_path) as store:
        for bad_state in ("pending", "closed", "dropped"):
            bad = IncidentRow(
                incident_key="bot_offline:111:222",
                kind="bot_offline",
                server_id="111",
                target_id="222",
                severity="medium",
                state=bad_state,
                opened_at=now,
                clearing_since=None,
                payload_json="{}",
            )
            with pytest.raises(StoreError, match="open or clearing"):
                store.upsert_incident(bad)

        inc = IncidentRow(
            incident_key="bot_offline:111:222",
            kind="bot_offline",
            server_id="111",
            target_id="222",
            severity="medium",
            state="open",
            opened_at=now,
            clearing_since=None,
            payload_json='{"on_and_off": false}',
        )
        store.upsert_incident(inc)
        assert store.list_incidents() == [inc]
        store.delete_incident(inc.incident_key)
        assert store.list_incidents() == []

        # Outbox FIFO peek, reschedule (with and without payload), and delete
        id1 = store.enqueue_outbox("slack", '{"n":1}', created_at=now)
        id2 = store.enqueue_outbox("slack", '{"n":2}', created_at=now + dt.timedelta(seconds=1))
        oldest = store.peek_oldest_outbox("slack")
        assert oldest is not None
        assert oldest.id == id1
        assert oldest.attempts == 0

        retry_at = now + dt.timedelta(seconds=5)
        store.reschedule_outbox(id1, next_attempt_at=retry_at, attempts=1)
        oldest2 = store.peek_oldest_outbox("slack")
        assert oldest2 is not None
        assert oldest2.attempts == 1
        assert oldest2.next_attempt_at == retry_at
        assert oldest2.payload_json == '{"n":1}'

        store.reschedule_outbox(
            id1, next_attempt_at=retry_at, attempts=2, payload_json='{"n":1,"rem":["u2"]}'
        )
        oldest3 = store.peek_oldest_outbox("slack")
        assert oldest3 is not None
        assert oldest3.payload_json == '{"n":1,"rem":["u2"]}'

        store.delete_outbox(id1)
        next_row = store.peek_oldest_outbox("slack")
        assert next_row is not None
        assert next_row.id == id2
        store.delete_outbox(id2)
        assert store.peek_oldest_outbox("slack") is None

        store.set_audit_cursor("111", "555", now)
        store.set_audit_cursor("222", "666", now)
        assert store.purge_removed_servers({"111"}) == 1
        assert store.get_audit_cursor("111") == "555"
        assert store.get_audit_cursor("222") is None

        assert store.get_meta("fatal:token_rejected") is None
        store.set_meta("fatal:token_rejected", "2026-12-07T12:00:00.000000Z")
        assert store.get_meta("fatal:token_rejected") == "2026-12-07T12:00:00.000000Z"

    with pytest.raises(StoreError, match="closed"):
        store.get_meta("schema_version")


def test_purge_removed_servers_deletes_orphaned_first_start_meta_rows(tmp_path: Path) -> None:
    now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
    with Store(tmp_path / "meta_purge.db") as store:
        store.set_audit_cursor("111", "555", now)
        store.set_audit_cursor("222", "666", now)
        store.set_meta("audit_first_start:111", "2026-12-01T00:00:00.000000Z")
        store.set_meta("audit_first_start:222", "2026-12-01T00:00:00.000000Z")
        store.set_meta("audit_first_start:333", "2026-12-01T00:00:00.000000Z")
        store.set_meta("setup:global", "{}")

        assert store.purge_removed_servers({"111"}) == 1
        assert store.get_audit_cursor("111") == "555"
        assert store.get_audit_cursor("222") is None
        assert store.get_meta("audit_first_start:111") == "2026-12-01T00:00:00.000000Z"
        assert store.get_meta("audit_first_start:222") is None
        assert store.get_meta("audit_first_start:333") is None
        assert store.get_meta("setup:global") == "{}"

        assert store.purge_removed_servers(set()) == 1
        assert store.get_meta("audit_first_start:111") is None
        assert store.get_meta("setup:global") == "{}"


def test_deleted_rows_are_overwritten(tmp_path: Path) -> None:
    path = tmp_path / "erased.db"
    with Store(path) as store:
        store.set_audit_cursor("222", "FAKE_ERASED_VALUE", dt.datetime(2026, 12, 7, tzinfo=UTC))
        store.purge_removed_servers(set())
    assert b"FAKE_ERASED_VALUE" not in path.read_bytes()

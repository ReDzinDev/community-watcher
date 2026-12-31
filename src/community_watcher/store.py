"""SQLite state store (WAL mode, single writer, forward migrations with backups)."""

from __future__ import annotations

import datetime as dt
import os
import sqlite3
import threading
from collections.abc import Callable, Generator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

SCHEMA_VERSION = 1

USUAL_SENDER_RETENTION = dt.timedelta(days=183)
UNWATCHED_CHANNEL_RETENTION = dt.timedelta(days=30)
OUTBOX_RETENTION = dt.timedelta(hours=24)
_CHANNEL_NEEDS_SWEEP_PREFIX = "channel_needs_sweep:"

MigrationFn = Callable[[sqlite3.Connection], None]

_V1_SCHEMA_SQL = """
CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE incidents (
    incident_key TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    server_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('open', 'clearing')),
    opened_at TEXT NOT NULL,
    clearing_since TEXT,
    payload_json TEXT NOT NULL
);

CREATE TABLE channels (
    channel_id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL,
    watermark TEXT NOT NULL,
    first_watched_at TEXT NOT NULL,
    unwatched_since TEXT
);

CREATE TABLE usual_senders (
    channel_id TEXT NOT NULL,
    sender_key TEXT NOT NULL,
    last_post_at TEXT NOT NULL,
    PRIMARY KEY (channel_id, sender_key),
    FOREIGN KEY (channel_id) REFERENCES channels (channel_id) ON DELETE CASCADE
);

CREATE INDEX idx_usual_senders_last_post ON usual_senders (last_post_at);

CREATE TABLE audit_cursor (
    server_id TEXT PRIMARY KEY,
    last_entry_id TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    destination TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    next_attempt_at TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_outbox_dest_id ON outbox (destination, id);
CREATE INDEX idx_outbox_created ON outbox (created_at);
"""


class StoreError(RuntimeError):
    """Raised on SQLite store, migration, or timestamp errors."""


def format_utc(value: dt.datetime) -> str:
    """Format a timezone-aware datetime as a fixed-width sortable UTC ISO-8601 string."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise StoreError("timestamp must be timezone-aware")
    return value.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_utc(value: str) -> dt.datetime:
    """Parse a stored UTC ISO-8601 string back to a timezone-aware datetime."""
    parsed = dt.datetime.fromisoformat(value)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise StoreError(f"stored timestamp lacks timezone: {value!r}")
    return parsed.astimezone(dt.UTC)


@dataclass(frozen=True, slots=True)
class IncidentRow:
    """Persisted open or clearing incident."""

    incident_key: str
    kind: str
    server_id: str
    target_id: str
    severity: str
    state: str
    opened_at: dt.datetime
    clearing_since: dt.datetime | None
    payload_json: str


@dataclass(frozen=True, slots=True)
class ChannelRow:
    """Persisted channel watch watermark and status."""

    channel_id: str
    server_id: str
    watermark: str
    first_watched_at: dt.datetime
    unwatched_since: dt.datetime | None


@dataclass(frozen=True, slots=True)
class OutboxRow:
    """Persisted undelivered alert for a single destination."""

    id: int
    destination: str
    payload_json: str
    created_at: dt.datetime
    next_attempt_at: dt.datetime
    attempts: int


@dataclass(frozen=True, slots=True)
class PurgeResult:
    """Row counts deleted by a retention purge."""

    usual_senders: int
    channels: int
    outbox: int


class Store:
    """Single-writer SQLite persistence layer for community-watcher."""

    def __init__(
        self,
        path: Path,
        *,
        migrations: Sequence[tuple[int, MigrationFn]] = (),
    ) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._tx_depth = 0
        self._closed = False

        validated_migrations = self._validate_migrations(migrations)
        self._conn = sqlite3.connect(
            str(self._path),
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        try:
            self._configure_pragmas()
            self._init_or_migrate(validated_migrations)
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _validate_migrations(
        migrations: Sequence[tuple[int, MigrationFn]],
    ) -> tuple[tuple[int, MigrationFn], ...]:
        expected = SCHEMA_VERSION + 1
        validated: list[tuple[int, MigrationFn]] = []
        for version, fn in migrations:
            if version != expected:
                raise StoreError(
                    f"migrations must be contiguous starting at {SCHEMA_VERSION + 1}; "
                    f"expected {expected}, got {version}"
                )
            validated.append((version, fn))
            expected += 1
        return tuple(validated)

    def _ensure_open(self) -> None:
        if self._closed:
            raise StoreError("store is closed")

    def _configure_pragmas(self) -> None:
        self._conn.execute("PRAGMA busy_timeout=5000")
        row = self._conn.execute("PRAGMA journal_mode=WAL").fetchone()
        mode = str(row[0]).lower() if row is not None else ""
        if mode != "wal":
            raise StoreError(f"failed to enable SQLite WAL mode (got {mode!r})")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA secure_delete=ON")  # overwrite what is deleted

    def _has_meta_table(self) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'"
        ).fetchone()
        return row is not None

    def _backup_before_migration(self, from_version: int) -> Path:
        self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        bak_path = self._path.with_name(f"{self._path.name}.bak-{from_version}")
        tmp_path = self._path.with_name(f"{self._path.name}.bak-{from_version}.tmp")
        if tmp_path.exists():
            tmp_path.unlink()
        bak_conn = sqlite3.connect(str(tmp_path))
        try:
            self._conn.backup(bak_conn)
        except BaseException:
            bak_conn.close()
            if tmp_path.exists():
                tmp_path.unlink()
            raise
        bak_conn.close()
        try:
            os.replace(tmp_path, bak_path)
        except BaseException:
            if tmp_path.exists():
                tmp_path.unlink()
            raise
        return bak_path

    def _init_or_migrate(self, migrations: tuple[tuple[int, MigrationFn], ...]) -> None:
        target_version = migrations[-1][0] if migrations else SCHEMA_VERSION
        fresh = not self._has_meta_table()
        if fresh:
            if self.list_tables():
                raise StoreError("existing database is missing the meta table")
            with self.transaction():
                for stmt in _V1_SCHEMA_SQL.strip().split(";"):
                    sql = stmt.strip()
                    if sql:
                        self._conn.execute(sql)
                self._conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('schema_version', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (str(SCHEMA_VERSION),),
                )

        current = self.schema_version()
        if current < SCHEMA_VERSION:
            raise StoreError(
                f"database schema version {current} is below minimum supported version "
                f"{SCHEMA_VERSION}"
            )
        if current > target_version:
            raise StoreError(
                f"database schema version {current} is newer than supported version "
                f"{target_version}; downgrades are not supported"
            )
        if current == target_version:
            return

        if not fresh:
            self._backup_before_migration(current)

        for version, migrate_fn in migrations:
            if version <= current:
                continue
            try:
                with self.transaction():
                    migrate_fn(self._conn)
                    if not self._conn.in_transaction:
                        raise StoreError(
                            f"migration to schema version {version} closed its transaction"
                        )
                    self._conn.execute(
                        "INSERT INTO meta (key, value) VALUES ('schema_version', ?) "
                        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        (str(version),),
                    )
            except StoreError:
                raise
            except Exception as exc:
                raise StoreError(
                    f"migration to schema version {version} failed: {type(exc).__name__}"
                ) from exc
            current = version

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Generator[sqlite3.Connection, None, None]:
        """Execute a block atomically; nested calls use SQLite savepoints."""
        with self._lock:
            self._ensure_open()
            if self._tx_depth == 0:
                self._conn.execute("BEGIN IMMEDIATE")
                self._tx_depth = 1
                try:
                    yield self._conn
                    self._conn.execute("COMMIT")
                except BaseException:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK")
                    raise
                finally:
                    self._tx_depth = 0
            else:
                sp_name = f"sp_{self._tx_depth}"
                self._conn.execute(f"SAVEPOINT {sp_name}")
                self._tx_depth += 1
                try:
                    yield self._conn
                    self._conn.execute(f"RELEASE SAVEPOINT {sp_name}")
                except BaseException:
                    if self._conn.in_transaction:
                        self._conn.execute(f"ROLLBACK TO SAVEPOINT {sp_name}")
                        self._conn.execute(f"RELEASE SAVEPOINT {sp_name}")
                    raise
                finally:
                    self._tx_depth -= 1

    # --- Introspection & meta ---

    def schema_version(self) -> int:
        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                "SELECT value FROM meta WHERE key = 'schema_version'"
            ).fetchone()
            if row is None:
                raise StoreError("meta.schema_version is missing")
            try:
                return int(row["value"])
            except ValueError as exc:
                raise StoreError("meta.schema_version is not a valid integer") from exc

    def list_tables(self) -> set[str]:
        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
            return {str(row["name"]) for row in rows}

    def get_meta(self, key: str) -> str | None:
        with self._lock:
            self._ensure_open()
            row = self._conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
            return None if row is None else str(row["value"])

    def set_meta(self, key: str, value: str) -> None:
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def delete_meta(self, key: str) -> None:
        with self.transaction() as conn:
            conn.execute("DELETE FROM meta WHERE key = ?", (key,))

    # --- Setup state (non-secret /setup configuration persisted in meta) ---

    def get_setup_global(self) -> str | None:
        return self.get_meta("setup:global")

    def set_setup_global(self, payload_json: str) -> None:
        self.set_meta("setup:global", payload_json)

    def get_guild_setup(self, server_id: str) -> str | None:
        return self.get_meta(f"setup:guild:{server_id}")

    def set_guild_setup(self, server_id: str, payload_json: str) -> None:
        self.set_meta(f"setup:guild:{server_id}", payload_json)

    def list_guild_setups(self) -> dict[str, str]:
        prefix = "setup:guild:"
        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(
                "SELECT key, value FROM meta WHERE key LIKE 'setup:guild:%' ORDER BY key ASC"
            ).fetchall()
            return {
                str(r["key"])[len(prefix) :]: str(r["value"])
                for r in rows
                if str(r["key"]).startswith(prefix)
            }

    def restore_setup_state(self, global_raw: str | None, guild_setups: Mapping[str, str]) -> None:
        """Restore raw `/setup` meta rows (used when a hot reload fails after saving)."""
        prefix = "setup:guild:"
        with self.transaction() as conn:
            conn.execute(
                "DELETE FROM meta WHERE key = 'setup:global' OR substr(key, 1, ?) = ?",
                (len(prefix), prefix),
            )
            if global_raw is not None:
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('setup:global', ?)",
                    (global_raw,),
                )
            for server_id, raw in guild_setups.items():
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES (?, ?)",
                    (f"{prefix}{server_id}", raw),
                )

    # --- Incidents ---

    def list_incidents(self) -> list[IncidentRow]:
        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(
                "SELECT incident_key, kind, server_id, target_id, severity, state, "
                "opened_at, clearing_since, payload_json FROM incidents ORDER BY opened_at ASC"
            ).fetchall()
            return [
                IncidentRow(
                    incident_key=str(r["incident_key"]),
                    kind=str(r["kind"]),
                    server_id=str(r["server_id"]),
                    target_id=str(r["target_id"]),
                    severity=str(r["severity"]),
                    state=str(r["state"]),
                    opened_at=parse_utc(str(r["opened_at"])),
                    clearing_since=(
                        None if r["clearing_since"] is None else parse_utc(str(r["clearing_since"]))
                    ),
                    payload_json=str(r["payload_json"]),
                )
                for r in rows
            ]

    def upsert_incident(self, row: IncidentRow) -> None:
        if row.state not in {"open", "clearing"}:
            raise StoreError(f"only open or clearing incidents may be stored, got {row.state!r}")
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO incidents ("
                "incident_key, kind, server_id, target_id, severity, state, "
                "opened_at, clearing_since, payload_json"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(incident_key) DO UPDATE SET "
                "kind = excluded.kind, "
                "server_id = excluded.server_id, "
                "target_id = excluded.target_id, "
                "severity = excluded.severity, "
                "state = excluded.state, "
                "opened_at = excluded.opened_at, "
                "clearing_since = excluded.clearing_since, "
                "payload_json = excluded.payload_json",
                (
                    row.incident_key,
                    row.kind,
                    row.server_id,
                    row.target_id,
                    row.severity,
                    row.state,
                    format_utc(row.opened_at),
                    None if row.clearing_since is None else format_utc(row.clearing_since),
                    row.payload_json,
                ),
            )

    def delete_incident(self, incident_key: str) -> None:
        with self.transaction() as conn:
            conn.execute("DELETE FROM incidents WHERE incident_key = ?", (incident_key,))

    # --- Channels & Usual Senders ---

    def get_channel(self, channel_id: str) -> ChannelRow | None:
        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                "SELECT channel_id, server_id, watermark, first_watched_at, unwatched_since "
                "FROM channels WHERE channel_id = ?",
                (channel_id,),
            ).fetchone()
            if row is None:
                return None
            return ChannelRow(
                channel_id=str(row["channel_id"]),
                server_id=str(row["server_id"]),
                watermark=str(row["watermark"]),
                first_watched_at=parse_utc(str(row["first_watched_at"])),
                unwatched_since=(
                    None
                    if row["unwatched_since"] is None
                    else parse_utc(str(row["unwatched_since"]))
                ),
            )

    def list_channels(self, server_id: str | None = None) -> list[ChannelRow]:
        with self._lock:
            self._ensure_open()
            if server_id is None:
                rows = self._conn.execute(
                    "SELECT channel_id, server_id, watermark, first_watched_at, unwatched_since "
                    "FROM channels"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT channel_id, server_id, watermark, first_watched_at, unwatched_since "
                    "FROM channels WHERE server_id = ?",
                    (server_id,),
                ).fetchall()
            return [
                ChannelRow(
                    channel_id=str(r["channel_id"]),
                    server_id=str(r["server_id"]),
                    watermark=str(r["watermark"]),
                    first_watched_at=parse_utc(str(r["first_watched_at"])),
                    unwatched_since=(
                        None
                        if r["unwatched_since"] is None
                        else parse_utc(str(r["unwatched_since"]))
                    ),
                )
                for r in rows
            ]

    def upsert_channel(
        self,
        channel_id: str,
        server_id: str,
        watermark: str,
        *,
        first_watched_at: dt.datetime,
        unwatched_since: dt.datetime | None = None,
    ) -> None:
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO channels ("
                "channel_id, server_id, watermark, first_watched_at, unwatched_since"
                ") VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(channel_id) DO UPDATE SET "
                "server_id = excluded.server_id, "
                "watermark = excluded.watermark, "
                "unwatched_since = excluded.unwatched_since",
                (
                    channel_id,
                    server_id,
                    watermark,
                    format_utc(first_watched_at),
                    None if unwatched_since is None else format_utc(unwatched_since),
                ),
            )

    def mark_channel_unwatched(self, channel_id: str, unwatched_since: dt.datetime) -> None:
        with self.transaction() as conn:
            conn.execute(
                "UPDATE channels SET unwatched_since = ? "
                "WHERE channel_id = ? AND unwatched_since IS NULL",
                (format_utc(unwatched_since), channel_id),
            )

    def mark_channel_watched(self, channel_id: str) -> None:
        with self.transaction() as conn:
            conn.execute(
                "UPDATE channels SET unwatched_since = NULL WHERE channel_id = ?",
                (channel_id,),
            )

    def set_channel_needs_sweep(self, channel_id: str, needed: bool) -> None:
        key = f"{_CHANNEL_NEEDS_SWEEP_PREFIX}{channel_id}"
        with self.transaction() as conn:
            if needed:
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES (?, '1') "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key,),
                )
            else:
                conn.execute("DELETE FROM meta WHERE key = ?", (key,))

    def list_channels_needing_sweep(self) -> set[str]:
        prefix = _CHANNEL_NEEDS_SWEEP_PREFIX
        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(
                "SELECT key FROM meta WHERE substr(key, 1, ?) = ?",
                (len(prefix), prefix),
            ).fetchall()
            return {str(row["key"])[len(prefix) :] for row in rows}

    def upsert_usual_sender(
        self, channel_id: str, sender_key: str, last_post_at: dt.datetime
    ) -> None:
        ts = format_utc(last_post_at)
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO usual_senders (channel_id, sender_key, last_post_at) "
                "VALUES (?, ?, ?) "
                "ON CONFLICT(channel_id, sender_key) DO UPDATE SET "
                "last_post_at = CASE WHEN excluded.last_post_at > usual_senders.last_post_at "
                "THEN excluded.last_post_at ELSE usual_senders.last_post_at END",
                (channel_id, sender_key, ts),
            )

    def is_usual_sender(self, channel_id: str, sender_key: str, *, now: dt.datetime) -> bool:
        cutoff = format_utc(now - USUAL_SENDER_RETENTION)
        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                "SELECT 1 FROM usual_senders "
                "WHERE channel_id = ? AND sender_key = ? AND last_post_at > ?",
                (channel_id, sender_key, cutoff),
            ).fetchone()
            return row is not None

    # --- Audit cursor ---

    def get_audit_cursor(self, server_id: str) -> str | None:
        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                "SELECT last_entry_id FROM audit_cursor WHERE server_id = ?",
                (server_id,),
            ).fetchone()
            return None if row is None else str(row["last_entry_id"])

    def set_audit_cursor(self, server_id: str, last_entry_id: str, updated_at: dt.datetime) -> None:
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO audit_cursor (server_id, last_entry_id, updated_at) "
                "VALUES (?, ?, ?) "
                "ON CONFLICT(server_id) DO UPDATE SET "
                "last_entry_id = excluded.last_entry_id, "
                "updated_at = excluded.updated_at",
                (server_id, last_entry_id, format_utc(updated_at)),
            )

    def purge_removed_servers(self, active_server_ids: set[str]) -> int:
        prefix = "audit_first_start:"
        with self.transaction() as conn:
            if not active_server_ids:
                cur = conn.execute("DELETE FROM audit_cursor")
                conn.execute("DELETE FROM meta WHERE key LIKE ?", (prefix + "%",))
                return cur.rowcount
            placeholders = ",".join("?" for _ in active_server_ids)
            cur = conn.execute(
                f"DELETE FROM audit_cursor WHERE server_id NOT IN ({placeholders})",  # noqa: S608
                tuple(sorted(active_server_ids)),
            )
            kept_meta_keys = sorted(prefix + sid for sid in active_server_ids)
            meta_placeholders = ",".join("?" for _ in kept_meta_keys)
            conn.execute(
                f"DELETE FROM meta WHERE key LIKE ? AND key NOT IN ({meta_placeholders})",  # noqa: S608
                (prefix + "%", *kept_meta_keys),
            )
            return cur.rowcount

    # --- Outbox ---

    def enqueue_outbox(
        self,
        destination: str,
        payload_json: str,
        *,
        created_at: dt.datetime,
        next_attempt_at: dt.datetime | None = None,
    ) -> int:
        next_ts = created_at if next_attempt_at is None else next_attempt_at
        with self.transaction() as conn:
            cur = conn.execute(
                "INSERT INTO outbox "
                "(destination, payload_json, created_at, next_attempt_at, attempts) "
                "VALUES (?, ?, ?, ?, 0)",
                (destination, payload_json, format_utc(created_at), format_utc(next_ts)),
            )
            if cur.lastrowid is None:
                raise StoreError("SQLite INSERT into outbox did not return a row ID")
            return int(cur.lastrowid)

    def peek_oldest_outbox(self, destination: str) -> OutboxRow | None:
        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                "SELECT id, destination, payload_json, created_at, next_attempt_at, attempts "
                "FROM outbox WHERE destination = ? ORDER BY id ASC LIMIT 1",
                (destination,),
            ).fetchone()
            if row is None:
                return None
            return OutboxRow(
                id=int(row["id"]),
                destination=str(row["destination"]),
                payload_json=str(row["payload_json"]),
                created_at=parse_utc(str(row["created_at"])),
                next_attempt_at=parse_utc(str(row["next_attempt_at"])),
                attempts=int(row["attempts"]),
            )

    def outbox_counts(self, *, created_after: dt.datetime) -> dict[str, int]:
        """How many rows each destination name has queued, without the expired ones."""
        with self._lock:
            self._ensure_open()
            rows = self._conn.execute(
                "SELECT destination, COUNT(*) FROM outbox WHERE created_at > ? "
                "GROUP BY destination ORDER BY destination",
                (format_utc(created_after),),
            ).fetchall()
            return {str(row[0]): int(row[1]) for row in rows}

    def rename_outbox_destinations(self, renamed: Mapping[str, str]) -> int:
        """Move queued rows from each old destination name to its new one, all at once."""
        cases = " ".join("WHEN ? THEN ?" for _ in renamed)
        olds = ",".join("?" for _ in renamed)
        with self.transaction() as conn:
            cur = conn.execute(
                f"UPDATE outbox SET destination = CASE destination {cases} END "  # noqa: S608
                f"WHERE destination IN ({olds})",
                (*(name for pair in renamed.items() for name in pair), *renamed),
            )
            return int(cur.rowcount)

    def reschedule_outbox(
        self,
        row_id: int,
        *,
        next_attempt_at: dt.datetime,
        attempts: int,
        payload_json: str | None = None,
    ) -> None:
        with self.transaction() as conn:
            if payload_json is None:
                conn.execute(
                    "UPDATE outbox SET next_attempt_at = ?, attempts = ? WHERE id = ?",
                    (format_utc(next_attempt_at), attempts, row_id),
                )
            else:
                conn.execute(
                    "UPDATE outbox SET next_attempt_at = ?, attempts = ?, payload_json = ? "
                    "WHERE id = ?",
                    (format_utc(next_attempt_at), attempts, payload_json, row_id),
                )

    def delete_outbox(self, row_id: int) -> None:
        with self.transaction() as conn:
            conn.execute("DELETE FROM outbox WHERE id = ?", (row_id,))

    def max_outbox_id(self) -> int:
        with self._lock:
            self._ensure_open()
            row = self._conn.execute("SELECT COALESCE(MAX(id), 0) FROM outbox").fetchone()
            return int(row[0]) if row is not None else 0

    def delete_outbox_range(self, *, after_id: int, through_id: int) -> int:
        if through_id <= after_id:
            return 0
        with self.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM outbox WHERE id > ? AND id <= ?",
                (after_id, through_id),
            )
            return int(cur.rowcount)

    # --- Retention purges ---

    def purge_expired(self, now: dt.datetime) -> PurgeResult:
        sender_cutoff = format_utc(now - USUAL_SENDER_RETENTION)
        channel_cutoff = format_utc(now - UNWATCHED_CHANNEL_RETENTION)
        outbox_cutoff = format_utc(now - OUTBOX_RETENTION)

        with self.transaction() as conn:
            cur_senders = conn.execute(
                "DELETE FROM usual_senders WHERE last_post_at <= ?",
                (sender_cutoff,),
            )
            cur_channels = conn.execute(
                "DELETE FROM channels WHERE unwatched_since IS NOT NULL AND unwatched_since <= ?",
                (channel_cutoff,),
            )
            cur_outbox = conn.execute(
                "DELETE FROM outbox WHERE created_at <= ?",
                (outbox_cutoff,),
            )
            sweep_prefix = _CHANNEL_NEEDS_SWEEP_PREFIX
            conn.execute(
                "DELETE FROM meta WHERE substr(key, 1, ?) = ? "
                "AND substr(key, ?) NOT IN (SELECT channel_id FROM channels)",
                (len(sweep_prefix), sweep_prefix, len(sweep_prefix) + 1),
            )
            return PurgeResult(
                usual_senders=cur_senders.rowcount,
                channels=cur_channels.rowcount,
                outbox=cur_outbox.rowcount,
            )

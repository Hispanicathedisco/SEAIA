"""Migration bodies for live telemetry (PM1 Tasks 5-6).

How atomicity works
-------------------
``app.db`` runs each migration inside its own ``BEGIN IMMEDIATE`` transaction and
records it in ``schema_migrations`` in that same transaction. The functions here
therefore only issue statements (one ``conn.execute`` each; never a script) and
raise on any problem. SQLite DDL is transactional, so an exception - a refused
precondition, a conflicting object name, an injected failure in the middle of
the timestamp back-fill - rolls back EVERY column, index, table and row change
and leaves no ``schema_migrations`` record. Re-running ``init_db()`` then starts
the migration again from a clean slate.

Error messages are fixed text naming the migration and, where useful, one of OUR
fixed object names. They never contain SQL, row contents, or telemetry.

``MigrationError`` is passed in by ``app.db`` (this module must not import it:
``app.db`` imports this module).
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Optional, Tuple

from . import sql as telemetry_sql

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

MIGRATION_0003 = "0003_telemetry_live_columns"
MIGRATION_0004 = "0004_collectors"
MIGRATION_0005 = "0005_ingest_ledgers"

# Re-exported so tests can adjust them without touching sql.py constants.
BACKFILL_ROW_CAP = telemetry_sql.BACKFILL_ROW_CAP
BACKFILL_BATCH_SIZE = telemetry_sql.BACKFILL_BATCH_SIZE

ZONE_AWARE = "aware"
ZONE_NAIVE = "naive"
ZONE_UNPARSEABLE = "unparseable"


# ------------------------------ helpers ------------------------------------

def _object_exists(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE name = ?", (name,)).fetchone() is not None


def _table_columns(conn: sqlite3.Connection, table: str) -> Tuple[str, ...]:
    return tuple(row[1] for row in conn.execute(f"PRAGMA table_info({table})"))


def classify_legacy_timestamp(value) -> Tuple[Optional[int], str]:
    """Classify one legacy ``telemetry.ts`` value. Returns ``(epoch_us, zone)``.

    Historical rows were written by ``datetime.isoformat()`` or by hand, so this
    deliberately uses the PERMISSIVE ``datetime.fromisoformat`` (design 5.1), not
    the strict live-collector contract parser. The accepted forms therefore follow
    the running Python's ``fromisoformat``.

    * non-text or longer than 40 characters -> ``(None, 'unparseable')``;
    * parse failure -> ``(None, 'unparseable')``;
    * no UTC offset -> ``(None, 'naive')`` (a zone is never guessed);
    * explicit offset -> ``(epoch_us, 'aware')``, computed with integer
      arithmetic only (no float, so no precision loss).
    """
    if not isinstance(value, str) or len(value) > 40:
        return None, ZONE_UNPARSEABLE
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None, ZONE_NAIVE
        delta = parsed - _EPOCH                    # aware - aware -> exact timedelta
    except (ValueError, OverflowError):
        return None, ZONE_UNPARSEABLE
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds, ZONE_AWARE


# --------------------------- migration 0003 --------------------------------

def apply_0003(conn: sqlite3.Connection, error_cls) -> None:
    """Add the live-telemetry columns and indexes; back-fill ``ts_epoch_us``.

    Order matters and is deliberate: (1) refuse before changing anything - the
    row cap and every name conflict are checked first; (2) additive ALTERs;
    (3) bounded back-fill in id-ordered batches; (4) indexes (after the
    back-fill, so they are built once); (5) a final self-check. Original
    columns are never modified.
    """
    name = MIGRATION_0003
    table = conn.execute("SELECT type FROM sqlite_master WHERE name = 'telemetry'").fetchone()
    if table is None or table[0] != "table":
        raise error_cls(f"migration {name} failed: the telemetry table is missing; "
                        f"rolled back, nothing was recorded")

    rows = conn.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0]
    if rows > BACKFILL_ROW_CAP:                  # checked BEFORE any schema or data change
        raise error_cls(
            f"migration {name} refused: the telemetry table has more than "
            f"{BACKFILL_ROW_CAP} rows, which is too many to migrate in place; an offline "
            f"migration procedure is required. Nothing was changed or recorded")

    existing = set(_table_columns(conn, "telemetry"))
    for column in telemetry_sql.TELEMETRY_NEW_COLUMN_NAMES:
        if column in existing:
            raise error_cls(f"migration {name} failed: existing telemetry column '{column}' "
                            f"conflicts with the expected schema; rolled back, nothing was recorded")
    for index in telemetry_sql.TELEMETRY_INDEX_NAMES:
        if _object_exists(conn, index):
            raise error_cls(f"migration {name} failed: existing object '{index}' conflicts "
                            f"with the expected schema; rolled back, nothing was recorded")

    for column, definition in telemetry_sql.TELEMETRY_NEW_COLUMNS:
        conn.execute(f"ALTER TABLE telemetry ADD COLUMN {column} {definition}")

    _backfill_timestamps(conn)

    for _index_name, statement in telemetry_sql.TELEMETRY_INDEXES:
        conn.execute(statement)

    unprocessed = conn.execute("SELECT COUNT(*) FROM telemetry WHERE ts_zone IS NULL").fetchone()[0]
    if unprocessed:
        raise error_cls(f"migration {name} failed: the timestamp back-fill was incomplete; "
                        f"rolled back, nothing was recorded")


def _backfill_timestamps(conn: sqlite3.Connection) -> None:
    """Fill ``ts_epoch_us``/``ts_zone`` for every existing row in bounded,
    id-ordered batches. Parameterized SQL only; original columns untouched."""
    last_id = 0
    while True:
        batch = conn.execute(
            "SELECT id, ts FROM telemetry WHERE id > ? ORDER BY id LIMIT ?",
            (last_id, BACKFILL_BATCH_SIZE)).fetchall()
        if not batch:
            return
        updates = []
        for row_id, ts in batch:
            epoch_us, zone = classify_legacy_timestamp(ts)
            updates.append((epoch_us, zone, row_id))
        conn.executemany("UPDATE telemetry SET ts_epoch_us = ?, ts_zone = ? WHERE id = ?", updates)
        last_id = batch[-1][0]


# --------------------------- migration 0004 --------------------------------

def apply_0004(conn: sqlite3.Connection, error_cls) -> None:
    """Create the collector registry tables (hash-only credentials).

    Plain CREATE statements: a pre-existing object with one of our names fails
    the migration with a clear, sanitized message and rolls everything back, so
    a half-created registry can never be recorded.
    """
    name = MIGRATION_0004
    names = ([n for n, _ in telemetry_sql.COLLECTOR_TABLES]
             + [n for n, _ in telemetry_sql.COLLECTOR_INDEXES]
             + [n for n, _ in telemetry_sql.AUDIT_TRIGGERS])
    for object_name in names:
        if _object_exists(conn, object_name):
            raise error_cls(f"migration {name} failed: existing object '{object_name}' conflicts "
                            f"with the expected schema; rolled back, nothing was recorded")
    for _table, statement in telemetry_sql.COLLECTOR_TABLES:
        conn.execute(statement)
    for _index, statement in telemetry_sql.COLLECTOR_INDEXES:
        conn.execute(statement)
    for _trigger, statement in telemetry_sql.AUDIT_TRIGGERS:    # append-only enforcement
        conn.execute(statement)


# --------------------------- migration 0005 --------------------------------

def apply_0005(conn: sqlite3.Connection, error_cls) -> None:
    """Create the ingest ledgers, collector status/coverage tables, their
    indexes and the integrity triggers.

    Everything is one transaction (opened by ``app.db``): a conflicting
    pre-existing object, or any later failure, rolls back all of it and nothing
    is recorded. Names are checked first so the message names OUR fixed object.
    """
    name = MIGRATION_0005
    if not _object_exists(conn, "collectors"):               # 0004 must already be applied
        raise error_cls(f"migration {name} failed: the collector registry is missing; "
                        f"rolled back, nothing was recorded")
    for object_name in telemetry_sql.LEDGER_OBJECT_NAMES:
        if _object_exists(conn, object_name):
            raise error_cls(f"migration {name} failed: existing object '{object_name}' conflicts "
                            f"with the expected schema; rolled back, nothing was recorded")
    for _table, statement in telemetry_sql.LEDGER_TABLES:
        conn.execute(statement)
    for _index, statement in telemetry_sql.LEDGER_INDEXES:
        conn.execute(statement)
    for _trigger, statement in telemetry_sql.LEDGER_TRIGGERS:
        conn.execute(statement)

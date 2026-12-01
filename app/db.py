"""SQLite storage + audit layer.

Tables:
  telemetry              — normalized events
  incidents              — one row per opened incident
  tool_calls             — every tool call the agent makes (audit)
  assessments            — validated agent reports ONLY (never failures)
  schema_migrations      — applied migration versions
  investigation_failures — sanitized typed failures (append-only history)
  model_attempts         — sanitized model request/fallback audit metadata

Schema changes are versioned migrations (see MIGRATIONS), each applied inside
BEGIN IMMEDIATE and rolled back entirely on failure. Migrations are additive:
existing tables, rows and telemetry ids are never rebuilt, renamed, dropped or
overwritten. Back up the database before upgrading (see the README).
"""
from __future__ import annotations
import json
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import (Any, Callable, Dict, Iterable, Iterator, List, Optional,
                    Tuple)

from . import chat_schema
from .config import settings
from .telemetry import migrations as telemetry_migrations
from .report_validation import (FailureCategory, FailureDetail,
                                InvestigationFailure, InvestigationSuccess)
from .model_client import ModelAttempt

SCHEMA = """
CREATE TABLE IF NOT EXISTS telemetry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    host TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    event_type TEXT,
    process TEXT,
    pid INTEGER,
    parent_pid INTEGER,
    parent_process TEXT,
    command_line TEXT,
    username TEXT,
    dest_ip TEXT,
    dest_port INTEGER
);
CREATE INDEX IF NOT EXISTS ix_tel_host_ts ON telemetry(host, ts);
CREATE INDEX IF NOT EXISTS ix_tel_host_pid ON telemetry(host, pid);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule TEXT NOT NULL,
    host TEXT NOT NULL,
    pid INTEGER,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_ts TEXT NOT NULL,
    event_ids TEXT NOT NULL,
    UNIQUE(rule, host, pid)
);

CREATE TABLE IF NOT EXISTS tool_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    tool_name TEXT NOT NULL,
    args TEXT,
    result TEXT,
    error TEXT,
    ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_tc_incident ON tool_calls(incident_id);

CREATE TABLE IF NOT EXISTS assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    model TEXT,
    report_json TEXT NOT NULL,
    ts TEXT NOT NULL
);
"""


# ============================ errors and limits =============================

BUSY_TIMEOUT_SECONDS = 30
MAX_DETAILS_JSON_BYTES = 4096          # UTF-8 bytes of the encoded failure details
MAX_REPORT_JSON_BYTES = 128 * 1024     # UTF-8 bytes of a stored report
MAX_INCIDENT_EVENT_IDS = 500           # newest evidence retained per incident
_MODEL_RE = re.compile(r"[A-Za-z0-9._:/-]{1,128}")
_MIGRATION_NAME_RE = re.compile(r"[0-9]{4}_[a-z0-9_]{1,60}")


class MigrationError(RuntimeError):
    """A schema migration failed (and was rolled back) or the database state is
    not one this application can safely migrate. Messages never contain SQL or
    row data."""


class PersistenceError(RuntimeError):
    """A transactional write failed. Nothing was committed."""


class IncidentNotFoundError(PersistenceError):
    """The incident to update does not exist; the whole write was rolled back."""


class PersistenceConflictError(PersistenceError):
    """A correlation id already exists with different persisted content."""


class StoredFailureCorruptError(PersistenceError):
    """A stored failure row failed re-validation. Only the row id is named."""


# ============================== migrations ==================================
#
# SCHEMA (above) is the pre-versioning baseline and is intentionally unchanged.
# Migration 1 only RECORDS that the baseline exists: missing baseline tables
# are created, existing ones are verified to be compatible and preserved, and
# incompatible ones abort the migration before anything is recorded.

def _split_statements(script: str) -> List[str]:
    statements = [s.strip() for s in script.split(";") if s.strip()]
    for statement in statements:
        if not sqlite3.complete_statement(statement + ";"):
            raise RuntimeError("baseline SCHEMA could not be split safely")
    return statements


_BASELINE_STATEMENTS = _split_statements(SCHEMA)
_BASELINE_TABLE_DDL: List[Tuple[str, str]] = []
_BASELINE_INDEX_DDL: List[str] = []
for _stmt in _BASELINE_STATEMENTS:
    _m = re.match(r"CREATE TABLE IF NOT EXISTS (\w+)", _stmt)
    if _m:
        _BASELINE_TABLE_DDL.append((_m.group(1), _stmt))
    else:
        _BASELINE_INDEX_DDL.append(_stmt)

# table -> (primary-key column, {other required column: must be NOT NULL})
_BASELINE_EXPECTED: Dict[str, Tuple[str, Dict[str, bool]]] = {
    "telemetry": ("id", {
        "ts": True, "host": True, "event_id": True, "event_type": False,
        "process": False, "pid": False, "parent_pid": False,
        "parent_process": False, "command_line": False, "username": False,
        "dest_ip": False, "dest_port": False}),
    "incidents": ("id", {
        "rule": True, "host": True, "pid": False, "title": True,
        "severity": True, "status": True, "created_ts": True,
        "event_ids": True}),
    "tool_calls": ("id", {
        "incident_id": True, "tool_name": True, "args": False,
        "result": False, "error": False, "ts": True}),
    "assessments": ("id", {
        "incident_id": True, "model": False, "report_json": True,
        "ts": True}),
}


# Named baseline indexes: name -> (table, ordered key columns). They are plain
# ascending, non-unique, non-partial, non-expression indexes.
_BASELINE_INDEXES: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "ix_tel_host_ts": ("telemetry", ("host", "ts")),
    "ix_tel_host_pid": ("telemetry", ("host", "pid")),
    "ix_tc_incident": ("tool_calls", ("incident_id",)),
}
_BASELINE_INDEX_SQL: Dict[str, str] = {}
for _stmt in _BASELINE_INDEX_DDL:
    _m = re.match(r"CREATE INDEX IF NOT EXISTS (\w+)", _stmt)
    if not _m:
        raise RuntimeError("unrecognized baseline index statement")
    _BASELINE_INDEX_SQL[_m.group(1)] = _stmt
if set(_BASELINE_INDEX_SQL) != set(_BASELINE_INDEXES):
    raise RuntimeError("baseline index expectations are out of sync with SCHEMA")

# The baseline `incidents` table is UNIQUE(rule, host, pid), in this order.
_INCIDENTS_UNIQUE_COLUMNS = ("rule", "host", "pid")


class _IncompatibleSchema(Exception):
    """An existing schema object cannot be used as-is. Carries only a fixed
    kind ('table' or 'index') and a baseline object name."""

    def __init__(self, kind: str, name: str) -> None:
        super().__init__(name)
        self.kind = kind
        self.name = name


def _quote_identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _normalized_sql(sql: Optional[str]) -> str:
    """Upper-case the stored CREATE statement with comments removed and all
    whitespace collapsed, for structural matching."""
    text = re.sub(r"/\*.*?\*/", " ", sql or "", flags=re.DOTALL)
    text = re.sub(r"--[^\n]*", " ", text)
    return re.sub(r"\s+", " ", text).strip().upper()


def _has_autoincrement_primary_key(sql: Optional[str], pk_name: str) -> bool:
    # AUTOINCREMENT is invisible to PRAGMA table_info; it can only be read from
    # the stored CREATE statement, where it is a column constraint.
    pattern = (r"[(,] ?[\"`\[]?" + re.escape(pk_name.upper()) +
               r"[\"`\]]? INTEGER PRIMARY KEY(?: (?:ASC|DESC))? AUTOINCREMENT\b")
    return re.search(pattern, _normalized_sql(sql)) is not None


def _index_key_columns(conn: sqlite3.Connection, index_name: str):
    """Ordered key columns of an index as (name-or-None, descending, collation)."""
    rows = conn.execute(
        f"PRAGMA index_xinfo({_quote_identifier(index_name)})").fetchall()
    return [(r["name"], bool(r["desc"]), r["coll"]) for r in rows if r["key"]]


def _has_exact_unique_index(conn: sqlite3.Connection, table: str,
                            columns: Tuple[str, ...]) -> bool:
    """True if a unique, non-partial index/constraint covers exactly `columns`
    in exactly that order (expression columns never match)."""
    for entry in conn.execute(
            f"PRAGMA index_list({_quote_identifier(table)})").fetchall():
        if not entry["unique"] or entry["partial"]:
            continue
        keys = _index_key_columns(conn, entry["name"])
        if tuple(name for name, _desc, _coll in keys) == columns:
            return True
    return False


def _verify_baseline_table(conn: sqlite3.Connection, name: str) -> None:
    """Raise _IncompatibleSchema unless the existing table can be used as-is.

    Rules (nothing is ever altered):
      * it is a real table whose only primary key is `id INTEGER PRIMARY KEY
        AUTOINCREMENT` (so deleted maximum ids are never reused);
      * every known baseline column exists with EXACTLY the baseline nullability
        (a nullable baseline column must not be NOT NULL, a NOT NULL one must be);
      * any extra legacy column is nullable or has a default;
      * `incidents` has a unique index/constraint over exactly (rule, host, pid).
    """
    master = conn.execute("SELECT type, sql FROM sqlite_master WHERE name = ?",
                          (name,)).fetchone()
    if master is None or master["type"] != "table":
        raise _IncompatibleSchema("table", name)
    pk_name, required = _BASELINE_EXPECTED[name]
    info = conn.execute(f"PRAGMA table_info({_quote_identifier(name)})").fetchall()
    by_name = {row["name"]: row for row in info}
    if [row["name"] for row in info if row["pk"]] != [pk_name]:
        raise _IncompatibleSchema("table", name)
    if (by_name[pk_name]["type"] or "").upper() != "INTEGER":
        raise _IncompatibleSchema("table", name)
    if not _has_autoincrement_primary_key(master["sql"], pk_name):
        raise _IncompatibleSchema("table", name)
    for column, must_be_not_null in required.items():
        row = by_name.get(column)
        if row is None or bool(row["notnull"]) != must_be_not_null:
            raise _IncompatibleSchema("table", name)
    for column, row in by_name.items():
        # An extra legacy column is fine unless it would make our INSERTs fail.
        if column != pk_name and column not in required:
            if row["notnull"] and row["dflt_value"] is None:
                raise _IncompatibleSchema("table", name)
    if name == "incidents" and not _has_exact_unique_index(
            conn, "incidents", _INCIDENTS_UNIQUE_COLUMNS):
        raise _IncompatibleSchema("table", name)


def _verify_baseline_index(conn: sqlite3.Connection, index_name: str) -> None:
    """An existing index with a baseline name must be exactly the baseline index:
    same table, non-unique, non-partial, same ordered plain ascending columns."""
    table, columns = _BASELINE_INDEXES[index_name]
    master = conn.execute("SELECT type, tbl_name FROM sqlite_master WHERE name = ?",
                          (index_name,)).fetchone()
    if master is None or master["type"] != "index" or master["tbl_name"] != table:
        raise _IncompatibleSchema("index", index_name)
    listing = [e for e in conn.execute(
        f"PRAGMA index_list({_quote_identifier(table)})").fetchall()
        if e["name"] == index_name]
    if len(listing) != 1 or listing[0]["unique"] or listing[0]["partial"]:
        raise _IncompatibleSchema("index", index_name)
    keys = _index_key_columns(conn, index_name)
    if (tuple(name for name, _d, _c in keys) != columns
            or any(desc or (coll or "").upper() != "BINARY"
                   for _n, desc, coll in keys)):
        raise _IncompatibleSchema("index", index_name)


def _apply_baseline(conn: sqlite3.Connection) -> None:
    for name, create_sql in _BASELINE_TABLE_DDL:
        exists = conn.execute("SELECT 1 FROM sqlite_master WHERE name = ?",
                              (name,)).fetchone()
        if exists:
            _verify_baseline_table(conn, name)        # preserved, never altered
        else:
            conn.execute(create_sql)
    for index_name, index_sql in _BASELINE_INDEX_SQL.items():
        exists = conn.execute("SELECT 1 FROM sqlite_master WHERE name = ?",
                              (index_name,)).fetchone()
        if exists:
            _verify_baseline_index(conn, index_name)  # never replaced or altered
        else:
            conn.execute(index_sql)                   # a missing index may be created


_INVESTIGATION_FAILURES_DDL = (
    """CREATE TABLE investigation_failures (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id    INTEGER NOT NULL,
    correlation_id TEXT NOT NULL UNIQUE
        CHECK (length(correlation_id) = 12
               AND correlation_id NOT GLOB '*[^0-9a-f]*'),
    category       TEXT NOT NULL CHECK (category IN (
        'empty_output','oversized_output','invalid_json','not_an_object',
        'schema_invalid','citation_invalid','evidence_policy',
        'model_protocol','model_client')),
    reason         TEXT NOT NULL
        CHECK (length(reason) BETWEEN 1 AND 64
               AND reason NOT GLOB '*[^a-z0-9_]*'),
    retryable      INTEGER NOT NULL CHECK (retryable IN (0, 1)),
    details_json   TEXT NOT NULL CHECK (length(details_json) <= 4096),
    model          TEXT CHECK (model IS NULL OR length(model) BETWEEN 1 AND 128),
    created_ts     TEXT NOT NULL
        CHECK (length(created_ts) BETWEEN 20 AND 40
               AND created_ts GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*')
)""",
    "CREATE INDEX ix_if_incident_latest "
    "ON investigation_failures(incident_id, id DESC)",
)


def _apply_investigation_failures(conn: sqlite3.Connection) -> None:
    # Plain CREATE TABLE (no IF NOT EXISTS): a pre-existing unrecorded table of
    # this name fails the migration clearly instead of being silently adopted.
    for statement in _INVESTIGATION_FAILURES_DDL:
        conn.execute(statement)


def _apply_telemetry_live_columns(conn: sqlite3.Connection) -> None:
    # Body lives in app/telemetry/migrations.py. It runs inside this migration's
    # transaction, so any failure rolls back every column, index and back-filled row.
    telemetry_migrations.apply_0003(conn, MigrationError)


def _apply_collector_registry(conn: sqlite3.Connection) -> None:
    # Creates the collector registry tables (hash-only credentials) and their
    # indexes in this migration's transaction; a conflict rolls all of it back.
    telemetry_migrations.apply_0004(conn, MigrationError)


def _apply_ingest_ledgers(conn: sqlite3.Connection) -> None:
    # Ledger tables, indexes and integrity triggers, all in this migration's
    # transaction: a conflict or failure rolls every one of them back.
    telemetry_migrations.apply_0005(conn, MigrationError)


def _apply_incident_chat(conn: sqlite3.Connection) -> None:
    # Incident-scoped follow-up chat tables, indexes and scope/append-only triggers
    # (app/chat_schema.py), all in this migration's transaction.
    chat_schema.apply_0006(conn, MigrationError)


def _apply_incident_last_triggered(conn: sqlite3.Connection) -> None:
    """Add alert recency without changing the incident's original creation time.

    Existing rows are back-filled from their newest cited telemetry timestamp so
    an incident that was already reopened before this migration is surfaced too.
    The migration is additive and runs inside the migration transaction.
    """
    conn.execute("ALTER TABLE incidents ADD COLUMN last_triggered_ts TEXT")
    for row in conn.execute(
            "SELECT id, created_ts, event_ids FROM incidents ORDER BY id").fetchall():
        newest = row["created_ts"]
        try:
            ids = json.loads(row["event_ids"])
        except (TypeError, ValueError):
            ids = []
        valid_ids = [value for value in ids
                     if isinstance(value, int) and not isinstance(value, bool) and value > 0]
        for offset in range(0, len(valid_ids), 500):
            chunk = valid_ids[offset:offset + 500]
            placeholders = ",".join("?" for _ in chunk)
            found = conn.execute(
                f"SELECT MAX(ts) FROM telemetry WHERE id IN ({placeholders})", chunk
            ).fetchone()[0]
            if isinstance(found, str) and found > newest:
                newest = found
        conn.execute("UPDATE incidents SET last_triggered_ts = ? WHERE id = ?",
                     (newest, row["id"]))
    conn.execute(
        "CREATE INDEX ix_incidents_last_triggered "
        "ON incidents(last_triggered_ts DESC, id DESC)")


def _apply_model_attempts(conn: sqlite3.Connection) -> None:
    """Add a prompt-free audit trail for primary and fallback model requests."""
    conn.execute("""CREATE TABLE model_attempts (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id INTEGER NOT NULL,
        model       TEXT NOT NULL CHECK (length(model) BETWEEN 1 AND 128),
        outcome     TEXT NOT NULL CHECK (outcome IN ('success', 'failure')),
        category    TEXT CHECK (category IS NULL OR length(category) BETWEEN 1 AND 64),
        status_code INTEGER CHECK (status_code IS NULL OR status_code BETWEEN 100 AND 599),
        created_ts  TEXT NOT NULL
            CHECK (length(created_ts) BETWEEN 20 AND 40
                   AND created_ts GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*')
    )""")
    conn.execute(
        "CREATE INDEX ix_model_attempts_incident_latest "
        "ON model_attempts(incident_id, id DESC)")


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    apply: Callable[[sqlite3.Connection], None]


MIGRATIONS: Tuple[Migration, ...] = (
    Migration(1, "0001_baseline_schema", _apply_baseline),
    Migration(2, "0002_investigation_failures", _apply_investigation_failures),
    Migration(3, telemetry_migrations.MIGRATION_0003, _apply_telemetry_live_columns),
    Migration(4, telemetry_migrations.MIGRATION_0004, _apply_collector_registry),
    Migration(5, telemetry_migrations.MIGRATION_0005, _apply_ingest_ledgers),
    Migration(6, chat_schema.MIGRATION_NAME, _apply_incident_chat),
    Migration(7, "0007_incident_last_triggered", _apply_incident_last_triggered),
    Migration(8, "0008_model_attempts", _apply_model_attempts),
)


@dataclass(frozen=True)
class MigrationRecord:
    version: int
    name: str
    applied_ts: str


def _raw_connection(db_path: Path) -> sqlite3.Connection:
    """Autocommit-mode connection: transactions are controlled explicitly."""
    conn = sqlite3.connect(str(db_path), timeout=BUSY_TIMEOUT_SECONDS,
                           isolation_level=None)
    conn.row_factory = sqlite3.Row
    return conn


def _rollback(conn: sqlite3.Connection) -> None:
    if conn.in_transaction:
        conn.execute("ROLLBACK")


def _validate_migration_list(migrations: Tuple[Migration, ...]) -> None:
    versions = [m.version for m in migrations]
    names = [m.name for m in migrations]
    if versions != list(range(1, len(migrations) + 1)):
        raise ValueError("migration versions must be 1..n with no gaps")
    if len(set(names)) != len(names) or not all(
            _MIGRATION_NAME_RE.fullmatch(n) for n in names):
        raise ValueError("migration names must be unique and well formed")


def _apply_one_migration(conn: sqlite3.Connection, migration: Migration,
                         migrations: Tuple[Migration, ...]) -> None:
    try:
        conn.execute("BEGIN IMMEDIATE")        # write lock: starters serialize
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            " version INTEGER PRIMARY KEY CHECK (version > 0),"
            " name TEXT NOT NULL UNIQUE,"
            " applied_ts TEXT NOT NULL)")
        # Re-read the state AFTER acquiring the lock (another process may have
        # applied this migration while we waited).
        applied = {row["version"]: row["name"] for row in conn.execute(
            "SELECT version, name FROM schema_migrations ORDER BY version")}
        expected = [(m.version, m.name) for m in migrations][:len(applied)]
        if sorted(applied.items()) != expected:
            raise MigrationError(
                "database migration state is unknown, newer than this "
                "application, or inconsistent; nothing was changed")
        if migration.version in applied:
            conn.execute("COMMIT")
            return
        migration.apply(conn)
        conn.execute(
            "INSERT INTO schema_migrations (version, name, applied_ts) "
            "VALUES (?, ?, ?)",
            (migration.version, migration.name,
             datetime.now(timezone.utc).isoformat()))
        conn.execute("COMMIT")
    except MigrationError:
        _rollback(conn)
        raise
    except _IncompatibleSchema as exc:
        _rollback(conn)
        raise MigrationError(
            f"migration {migration.name} failed: existing {exc.kind} "
            f"'{exc.name}' is incompatible with the expected schema; "
            f"rolled back, nothing was recorded") from None
    except Exception as exc:  # noqa: BLE001 - sanitized, then re-raised typed
        _rollback(conn)
        raise MigrationError(
            f"migration {migration.name} failed "
            f"({type(exc).__name__}); rolled back") from exc
    except BaseException:
        _rollback(conn)
        raise


def _apply_migrations(db_path: Path,
                      migrations: Tuple[Migration, ...] = MIGRATIONS) -> None:
    """Apply pending migrations, each in its own BEGIN IMMEDIATE transaction.

    Internal on purpose: ``init_db()`` takes no arguments, so production
    callers cannot inject arbitrary migrations. Tests call this directly.
    """
    migrations = tuple(migrations)
    _validate_migration_list(migrations)
    conn = _raw_connection(db_path)
    try:
        for migration in migrations:
            _apply_one_migration(conn, migration, migrations)
    finally:
        conn.close()


def init_db() -> None:
    settings.db_path.parent.mkdir(parents=True, exist_ok=True)
    _apply_migrations(settings.db_path, MIGRATIONS)


def get_migration_state() -> Tuple[MigrationRecord, ...]:
    """Applied migrations in version order (empty if never initialized)."""
    with connect() as conn:
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master "
            "WHERE type='table' AND name='schema_migrations'").fetchone()
        if not exists:
            return ()
        rows = conn.execute(
            "SELECT version, name, applied_ts FROM schema_migrations "
            "ORDER BY version").fetchall()
    return tuple(MigrationRecord(r["version"], r["name"], r["applied_ts"])
                 for r in rows)


def current_schema_version() -> int:
    state = get_migration_state()
    return state[-1].version if state else 0


def pending_migrations(conn: sqlite3.Connection,
                       migrations: Tuple[Migration, ...] = MIGRATIONS) -> Tuple[Migration, ...]:
    """Migrations this code would still apply to the database behind ``conn``.

    Strictly read-only: it only SELECTs, so it works on a ``mode=ro`` connection
    and never creates ``schema_migrations``. A database that records migrations
    this code does not know (newer code wrote it) or whose history differs from
    this code's raises ``MigrationError``; nothing is ever applied here.
    """
    exists = conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' "
                          "AND name = 'schema_migrations'").fetchone()
    applied = []
    if exists:
        applied = [(row[0], row[1]) for row in conn.execute(
            "SELECT version, name FROM schema_migrations ORDER BY version")]
    known = [(m.version, m.name) for m in migrations]
    if applied != known[:len(applied)]:
        raise MigrationError(
            "database migration state is unknown, newer than this "
            "application, or inconsistent; nothing was changed")
    return tuple(migrations[len(applied):])


@contextmanager
def connect():
    conn = sqlite3.connect(settings.db_path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


# ---------- Telemetry ----------

def insert_events(events: Iterable[Dict[str, Any]]) -> List[int]:
    ids: List[int] = []
    with connect() as conn:
        for e in events:
            ts_text = (e["timestamp"].isoformat() if hasattr(e["timestamp"], "isoformat")
                       else str(e["timestamp"]))
            # Additive provenance for uploads: the same classification the migration
            # back-fill uses (aware -> exact epoch, naive/unparseable -> NULL, never a
            # guessed zone). The stored `ts` text is unchanged.
            epoch_us, ts_zone = telemetry_migrations.classify_legacy_timestamp(ts_text)
            cur = conn.execute(
                """INSERT INTO telemetry
                   (ts, host, event_id, event_type, process, pid, parent_pid,
                    parent_process, command_line, username, dest_ip, dest_port,
                    ts_epoch_us, ts_zone, ingest_source)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,'upload')""",
                (
                    ts_text,
                    e["host"], e["event_id"], e.get("event_type", "process"),
                    e.get("process"), e.get("pid"), e.get("parent_pid"),
                    e.get("parent_process"), e.get("command_line"),
                    e.get("user"), e.get("dest_ip"), e.get("dest_port"),
                    epoch_us, ts_zone,
                ),
            )
            ids.append(cur.lastrowid)
    return ids


def get_events_by_ids(ids: List[int]) -> List[Dict[str, Any]]:
    if not ids:
        return []
    placeholders = ",".join("?" for _ in ids)
    with connect() as conn:
        rows = conn.execute(
            f"SELECT * FROM telemetry WHERE id IN ({placeholders}) ORDER BY ts", ids
        ).fetchall()
    return [dict(r) for r in rows]


def get_events_for_incident(incident_id: int) -> List[Dict[str, Any]]:
    incident = get_incident(incident_id)
    if not incident:
        return []
    return get_events_by_ids(json.loads(incident["event_ids"]))


# ---------- Incidents ----------

def create_incident_if_new(rule: str, host: str, pid: Optional[int], title: str,
                           severity: str, event_ids: List[int]) -> Optional[int]:
    with connect() as conn:
        return create_incident_if_new_tx(conn, rule, host, pid, title, severity, event_ids)


def create_incident_if_new_tx(conn: sqlite3.Connection, rule: str, host: str, pid: Optional[int],
                              title: str, severity: str, event_ids: List[int],
                              created_ts: Optional[str] = None) -> Optional[int]:
    """Connection-aware ``create_incident_if_new`` for use INSIDE the caller's transaction.

    It never begins, commits, or rolls back: the incident row lives or dies with
    whatever else the caller's transaction does (detection ledger: incident rows and
    the batch state change commit together). A duplicate returns ``None`` but
    atomically merges its evidence into, and reopens, the existing incident.
    """
    # SQLite UNIQUE constraints permit multiple NULL values. Explicitly close
    # that gap so host-level rules (which intentionally have no process id) are
    # idempotent too. The ledger caller holds BEGIN IMMEDIATE, so this check and
    # insert are serialized with every competing detector.
    triggered_ts = (created_ts if created_ts is not None
                    else datetime.now(timezone.utc).isoformat())
    new_ids = list(dict.fromkeys(
        value for value in event_ids
        if isinstance(value, int) and not isinstance(value, bool) and value > 0
    ))[-MAX_INCIDENT_EVENT_IDS:]
    existing = conn.execute(
        "SELECT id, event_ids FROM incidents WHERE rule = ? AND host = ? AND "
        + ("pid IS NULL" if pid is None else "pid = ?"),
        (rule, host) if pid is None else (rule, host, pid)).fetchone()
    if existing is not None:
        try:
            old_ids = json.loads(existing["event_ids"])
        except (TypeError, ValueError):
            old_ids = []
        if not isinstance(old_ids, list):
            old_ids = []
        merged = list(dict.fromkeys(
            value for value in old_ids + new_ids
            if isinstance(value, int) and not isinstance(value, bool) and value > 0))
        merged = merged[-MAX_INCIDENT_EVENT_IDS:]
        conn.execute(
            "UPDATE incidents SET event_ids = ?, status = 'open', last_triggered_ts = ? "
            "WHERE id = ?", (json.dumps(merged), triggered_ts, existing["id"]))
        return None
    cur = conn.execute(
        """INSERT INTO incidents
           (rule, host, pid, title, severity, status, created_ts, event_ids,
            last_triggered_ts)
           VALUES (?,?,?,?,?, 'open', ?, ?, ?)
           ON CONFLICT (rule, host, pid) DO NOTHING""",
        (rule, host, pid, title, severity,
         triggered_ts, json.dumps(new_ids), triggered_ts),
    )
    return cur.lastrowid if cur.rowcount == 1 else None


def list_incidents() -> List[Dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM incidents "
            "ORDER BY COALESCE(last_triggered_ts, created_ts) DESC, id DESC").fetchall()
    return [dict(r) for r in rows]


def get_incident(incident_id: int) -> Optional[Dict[str, Any]]:
    with connect() as conn:
        row = conn.execute(
            "SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    return dict(row) if row else None


def set_incident_status(incident_id: int, status: str) -> None:
    with connect() as conn:
        conn.execute("UPDATE incidents SET status=? WHERE id=?",
                     (status, incident_id))


# ---------- Tool call audit ----------

def log_tool_call(incident_id: int, tool_name: str, args: Dict[str, Any],
                  result: Any = None, error: Optional[str] = None) -> None:
    with connect() as conn:
        conn.execute(
            """INSERT INTO tool_calls
               (incident_id, tool_name, args, result, error, ts)
               VALUES (?,?,?,?,?,?)""",
            (
                incident_id, tool_name,
                json.dumps(args, default=str)[:8000],
                json.dumps(result, default=str)[:8000] if result is not None else None,
                error,
                datetime.now(timezone.utc).isoformat(),
            ),
        )


def list_tool_calls(incident_id: int) -> List[Dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM tool_calls WHERE incident_id=? ORDER BY id",
            (incident_id,)).fetchall()
    return [dict(r) for r in rows]


# ---------- Assessments ----------

def save_assessment(incident_id: int, model: str, report: Dict[str, Any]) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO assessments (incident_id, model, report_json, ts) VALUES (?,?,?,?)",
            (incident_id, model, json.dumps(report, default=str),
             datetime.now(timezone.utc).isoformat()),
        )


def latest_assessment(incident_id: int) -> Optional[Dict[str, Any]]:
    with connect() as conn:
        row = conn.execute(
            "SELECT * FROM assessments WHERE incident_id=? ORDER BY id DESC LIMIT 1",
            (incident_id,)).fetchone()
    if not row:
        return None
    return {"model": row["model"], "ts": row["ts"],
            "report": json.loads(row["report_json"])}


# ===================== atomic typed-outcome persistence =====================

class FailureRecordResult(str, Enum):
    RECORDED = "recorded"
    DUPLICATE = "duplicate"


@dataclass(frozen=True)
class StoredFailure:
    """A re-validated stored failure, safe to show in the UI."""
    id: int
    incident_id: int
    failure: InvestigationFailure
    model: Optional[str]
    created_ts: str


@contextmanager
def _write_transaction(operation: str) -> Iterator[sqlite3.Connection]:
    """BEGIN IMMEDIATE ... COMMIT, with a full rollback on any exception.

    SQLite errors surface as a sanitized PersistenceError (operation name and
    exception class only; the cause stays chained for operators).
    """
    conn = _raw_connection(settings.db_path)
    try:
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            if conn.in_transaction:         # a body may already have rolled back
                conn.execute("COMMIT")
        except PersistenceError:
            _rollback(conn)
            raise
        except sqlite3.Error as exc:
            _rollback(conn)
            raise PersistenceError(
                f"persistence failed: {operation} ({type(exc).__name__})"
            ) from exc
        except BaseException:
            _rollback(conn)
            raise
    finally:
        conn.close()


def _model_for_assessment(model: Any) -> Optional[str]:
    # Unchanged legacy semantics: the configured model string, as given.
    return model if isinstance(model, str) else None


def _safe_model(model: Any) -> Optional[str]:
    """Store the model identifier only if it is a short safe string (as given,
    never normalized); otherwise NULL."""
    if isinstance(model, str) and _MODEL_RE.fullmatch(model):
        return model
    return None


def _serialize_report(outcome: InvestigationSuccess) -> str:
    try:
        text = json.dumps(outcome.report.model_dump(mode="json"),
                          ensure_ascii=False, allow_nan=False,
                          separators=(",", ":"))
        size = len(text.encode("utf-8"))
    except (TypeError, ValueError):
        raise PersistenceError(
            "persistence failed: record_success (report_not_serializable)"
        ) from None
    if size > MAX_REPORT_JSON_BYTES:
        raise PersistenceError(
            "persistence failed: record_success (report_too_large)")
    return text


def _encode_details(details: Tuple[FailureDetail, ...]) -> str:
    """Compact, deterministic JSON array of [path, code, number|null] triples.
    Oversize data is rejected, never truncated."""
    text = json.dumps([[d.path, d.code, d.number] for d in details],
                      separators=(",", ":"), sort_keys=False)
    if len(text.encode("utf-8")) > MAX_DETAILS_JSON_BYTES:
        raise PersistenceError(
            "persistence failed: record_failure (details_too_large)")
    return text


def _insert_model_attempts(conn: sqlite3.Connection, incident_id: int,
                           attempts: Iterable[ModelAttempt], now: str) -> None:
    for attempt in attempts:
        if not isinstance(attempt, ModelAttempt):
            raise TypeError("attempts must contain only ModelAttempt instances")
        conn.execute(
            "INSERT INTO model_attempts "
            "(incident_id, model, outcome, category, status_code, created_ts) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (incident_id, attempt.model, attempt.outcome, attempt.category,
             attempt.status_code, now))


def record_investigation_success(incident_id: int, outcome: InvestigationSuccess,
                                 *, model: Any = None,
                                 attempts: Iterable[ModelAttempt] = ()) -> None:
    """Atomically mark the incident ``investigated`` and store the report.

    Only ``report.model_dump(mode="json")`` is stored. If either statement
    fails, neither is committed.
    """
    if not isinstance(outcome, InvestigationSuccess):
        raise TypeError("record_investigation_success requires an "
                        "InvestigationSuccess")
    report_json = _serialize_report(outcome)
    now = datetime.now(timezone.utc).isoformat()
    with _write_transaction("record_success") as conn:
        cursor = conn.execute("UPDATE incidents SET status = ? WHERE id = ?",
                              ("investigated", incident_id))
        if cursor.rowcount != 1:
            raise IncidentNotFoundError(
                "persistence failed: record_success (incident_not_found)")
        conn.execute(
            "INSERT INTO assessments (incident_id, model, report_json, ts) "
            "VALUES (?, ?, ?, ?)",
            (incident_id, _model_for_assessment(model), report_json, now))
        _insert_model_attempts(conn, incident_id, attempts, now)


def record_investigation_failure(incident_id: int, outcome: InvestigationFailure,
                                 *, model: Any = None,
                                 attempts: Iterable[ModelAttempt] = ()) -> FailureRecordResult:
    """Atomically store one sanitized failure row and mark the incident ``error``.

    Only the fixed fields of ``InvestigationFailure`` are stored. A repeat of an
    already-stored correlation id with identical content is an idempotent
    no-op (``DUPLICATE``; status untouched); with different content it raises
    ``PersistenceConflictError`` and changes nothing.
    """
    if not isinstance(outcome, InvestigationFailure):
        raise TypeError("record_investigation_failure requires an "
                        "InvestigationFailure")
    details_json = _encode_details(outcome.details)
    stored_model = _safe_model(model)
    retryable = 1 if outcome.retryable else 0
    now = datetime.now(timezone.utc).isoformat()
    with _write_transaction("record_failure") as conn:
        cursor = conn.execute(
            "INSERT INTO investigation_failures "
            "(incident_id, correlation_id, category, reason, retryable, "
            " details_json, model, created_ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(correlation_id) DO NOTHING",
            (incident_id, outcome.correlation_id, outcome.category.value,
             outcome.reason, retryable, details_json, stored_model, now))
        if cursor.rowcount == 0:
            existing = conn.execute(
                "SELECT incident_id, category, reason, retryable, details_json, "
                "model FROM investigation_failures WHERE correlation_id = ?",
                (outcome.correlation_id,)).fetchone()
            same = existing is not None and (
                existing["incident_id"] == incident_id
                and existing["category"] == outcome.category.value
                and existing["reason"] == outcome.reason
                and existing["retryable"] == retryable
                and existing["details_json"] == details_json
                and existing["model"] == stored_model)
            conn.execute("ROLLBACK")          # nothing was written either way
            if not same:
                raise PersistenceConflictError(
                    "persistence failed: record_failure "
                    "(correlation_id_conflict)")
            return FailureRecordResult.DUPLICATE
        cursor = conn.execute("UPDATE incidents SET status = ? WHERE id = ?",
                              ("error", incident_id))
        if cursor.rowcount != 1:
            raise IncidentNotFoundError(
                "persistence failed: record_failure (incident_not_found)")
        _insert_model_attempts(conn, incident_id, attempts, now)
    return FailureRecordResult.RECORDED


def _decode_stored_failure(row: sqlite3.Row) -> StoredFailure:
    """Rebuild and re-validate a stored row; any irregularity is corruption."""
    row_id = row["id"]
    try:
        details_json = row["details_json"]
        if (not isinstance(details_json, str)
                or len(details_json.encode("utf-8")) > MAX_DETAILS_JSON_BYTES):
            raise ValueError("details")
        triples = json.loads(details_json)
        if not isinstance(triples, list) or any(
                not isinstance(t, list) or len(t) != 3 for t in triples):
            raise ValueError("details")
        details = tuple(FailureDetail(path, code, number)
                        for path, code, number in triples)
        if row["retryable"] not in (0, 1):
            raise ValueError("retryable")
        failure = InvestigationFailure(
            category=FailureCategory(row["category"]),
            reason=row["reason"],
            correlation_id=row["correlation_id"],
            retryable=bool(row["retryable"]),
            details=details)
        model = row["model"]
        if model is not None and not (isinstance(model, str)
                                      and _MODEL_RE.fullmatch(model)):
            raise ValueError("model")
        created_ts = row["created_ts"]
        if not isinstance(created_ts, str):
            raise ValueError("created_ts")
        incident_id = row["incident_id"]
        if isinstance(incident_id, bool) or not isinstance(incident_id, int):
            raise ValueError("incident_id")
    except (ValueError, TypeError):
        raise StoredFailureCorruptError(
            f"stored failure record {int(row_id)} is corrupt") from None
    return StoredFailure(id=row_id, incident_id=incident_id, failure=failure,
                         model=model, created_ts=created_ts)


def latest_failure(incident_id: int) -> Optional[StoredFailure]:
    """The most recent failure for the incident (highest row id), or None."""
    with connect() as conn:
        row = conn.execute(
            "SELECT id, incident_id, correlation_id, category, reason, "
            "retryable, details_json, model, created_ts "
            "FROM investigation_failures WHERE incident_id = ? "
            "ORDER BY id DESC LIMIT 1", (incident_id,)).fetchone()
    return _decode_stored_failure(row) if row else None


# ============================ incident status values ========================
#
# Plain strings in the existing `incidents.status` column; no schema change.
#   open             no current completed attempt
#   investigated     a validated report was persisted
#   error            a typed InvestigationFailure was atomically persisted
#   error_unrecorded an unexpected error occurred and NO typed failure was
#                    persisted (so no stored failure may be shown for it)

STATUS_OPEN = "open"
STATUS_INVESTIGATED = "investigated"
STATUS_ERROR = "error"
STATUS_ERROR_UNRECORDED = "error_unrecorded"

MAX_RECENT_ASSESSMENTS = 5


def recent_assessment_rows(incident_id: int,
                           limit: int = MAX_RECENT_ASSESSMENTS) -> List[Dict[str, Any]]:
    """Newest-first raw assessment rows for the presentation layer.

    Read-only and bounded: parameterized, ordered by row id descending, and
    hard-capped at MAX_RECENT_ASSESSMENTS rows. `report_json` is returned as
    stored text and is NOT parsed here, so corrupt or legacy content cannot
    raise inside the database layer.
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("limit must be a positive integer")
    effective = min(limit, MAX_RECENT_ASSESSMENTS)
    with connect() as conn:
        rows = conn.execute(
            "SELECT id, model, report_json, ts FROM assessments "
            "WHERE incident_id = ? ORDER BY id DESC LIMIT ?",
            (incident_id, effective)).fetchall()
    return [dict(row) for row in rows]

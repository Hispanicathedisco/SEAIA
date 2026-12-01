"""Migration tests: isolated temporary SQLite databases only."""
from __future__ import annotations

import sqlite3
import threading

import pytest

import app.db as db
from app.config import settings
from app.db import (MIGRATIONS, Migration, MigrationError, SCHEMA,
                    _apply_migrations, current_schema_version,
                    get_migration_state, init_db)

# The exact, pinned migration list. Adding or renaming a migration is a deliberate
# edit here; it can never happen by accident.
EXPECTED_MIGRATIONS = (
    (1, "0001_baseline_schema"),
    (2, "0002_investigation_failures"),
    (3, "0003_telemetry_live_columns"),
    (4, "0004_collectors"),
    (5, "0005_ingest_ledgers"),
    (6, "0006_incident_chat"),
    (7, "0007_incident_last_triggered"),
    (8, "0008_model_attempts"),
)
LATEST_VERSION = len(EXPECTED_MIGRATIONS)
NEXT_VERSION = len(MIGRATIONS) + 1          # version for test-only extra migrations

# Columns the pre-PM1 telemetry table had. Preservation checks compare these only,
# so additive PM1 columns never mask (or break) a legacy-data comparison.
ORIGINAL_TELEMETRY_COLUMNS = ("id", "ts", "host", "event_id", "event_type", "process",
                              "pid", "parent_pid", "parent_process", "command_line",
                              "username", "dest_ip", "dest_port")
ORIGINAL_INCIDENT_COLUMNS = ("id", "rule", "host", "pid", "title", "severity", "status",
                             "created_ts", "event_ids")

EXPECTED_TABLES = {"telemetry", "incidents", "tool_calls", "assessments",
                   "schema_migrations", "investigation_failures",
                   "collectors", "collector_enrollments", "collector_audit",
                   "ingest_batches", "ingest_rejections", "collector_status",
                   "collector_channel_state", "coverage_anomalies",
                   "chat_conversations", "chat_messages", "chat_tool_calls", "chat_failures",
                   "model_attempts"}


def new_path(tmp_path, name="seaia_test.db"):
    return tmp_path / name


def table_names(path):
    conn = sqlite3.connect(str(path))
    try:
        return {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%'")}
    finally:
        conn.close()


def dump(path, table):
    conn = sqlite3.connect(str(path))
    try:
        columns = "*"
        if table == "telemetry":                 # never SELECT * on the evolving table
            columns = ", ".join(ORIGINAL_TELEMETRY_COLUMNS)
        elif table == "incidents":               # migration 7 adds recency metadata
            columns = ", ".join(ORIGINAL_INCIDENT_COLUMNS)
        return conn.execute(f"SELECT {columns} FROM {table} ORDER BY 1").fetchall()
    finally:
        conn.close()


def make_legacy_db(path, *, with_rows=True):
    """Build a database exactly as the pre-Task-5 application would have."""
    conn = sqlite3.connect(str(path))
    conn.executescript(SCHEMA)
    if with_rows:
        conn.executescript("""
            INSERT INTO telemetry (id, ts, host, event_id, event_type, process, pid,
                parent_pid, parent_process, command_line, username, dest_ip, dest_port)
              VALUES (41, '2026-11-10T14:00:00+00:00', 'H', 4688, 'process', 'a.exe', 1,
                      0, 'p.exe', 'cmd', 'LAB\\u', NULL, NULL),
                     (97, '2026-11-10T14:01:00+00:00', 'H', 5156, 'network', 'a.exe', 1,
                      NULL, NULL, '', NULL, '203.0.113.9', 443);
            INSERT INTO incidents (id, rule, host, pid, title, severity, status, created_ts, event_ids)
              VALUES (5, 'R1', 'H', 1, 'legacy incident', 'high', 'open',
                      '2026-11-10T14:02:00+00:00', '[41, 97]');
            INSERT INTO tool_calls (id, incident_id, tool_name, args, result, error, ts)
              VALUES (3, 5, 'get_process_context', '{"host": "H"}', '{"id": 41, "event_id": 4688}',
                      NULL, '2026-11-10T14:03:00+00:00');
            INSERT INTO assessments (id, incident_id, model, report_json, ts)
              VALUES (2, 5, 'legacy-model',
                      '{"evidence": [{"event_id": 41, "why": "legacy"}], "summary": "old"}',
                      '2026-11-10T14:04:00+00:00');
        """)
    conn.commit()
    conn.close()


@pytest.fixture
def point_at(monkeypatch):
    def _point(path):
        monkeypatch.setattr(settings, "db_path", path, raising=False)
        return path
    return _point


# ------------------------------ fresh database ------------------------------

def test_fresh_database_gets_every_table_and_both_versions(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    init_db()
    assert table_names(path) == EXPECTED_TABLES
    assert [(m.version, m.name) for m in get_migration_state()] == list(EXPECTED_MIGRATIONS)
    assert current_schema_version() == LATEST_VERSION
    assert all(m.applied_ts for m in get_migration_state())


def test_migration_state_of_an_uninitialized_database_is_empty(tmp_path, point_at):
    point_at(new_path(tmp_path))
    assert get_migration_state() == () and current_schema_version() == 0


def test_init_db_takes_no_arguments_so_callers_cannot_inject_migrations():
    import inspect
    assert list(inspect.signature(init_db).parameters) == []
    with pytest.raises(TypeError):
        init_db(migrations=())            # type: ignore[call-arg]


def test_failure_table_has_the_approved_shape(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    init_db()
    conn = sqlite3.connect(str(path))
    columns = {r[1]: (r[2], r[3]) for r in conn.execute(
        "PRAGMA table_info(investigation_failures)")}
    indexes = {r[1] for r in conn.execute("PRAGMA index_list(investigation_failures)")}
    conn.close()
    assert columns == {
        "id": ("INTEGER", 0), "incident_id": ("INTEGER", 1),
        "correlation_id": ("TEXT", 1), "category": ("TEXT", 1),
        "reason": ("TEXT", 1), "retryable": ("INTEGER", 1),
        "details_json": ("TEXT", 1), "model": ("TEXT", 0),
        "created_ts": ("TEXT", 1)}
    assert "ix_if_incident_latest" in indexes


def test_model_attempt_table_contains_only_sanitized_audit_fields(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    init_db()
    conn = sqlite3.connect(str(path))
    columns = {row[1]: (row[2], row[3]) for row in conn.execute(
        "PRAGMA table_info(model_attempts)")}
    indexes = {row[1] for row in conn.execute("PRAGMA index_list(model_attempts)")}
    conn.close()
    assert columns == {
        "id": ("INTEGER", 0), "incident_id": ("INTEGER", 1),
        "model": ("TEXT", 1), "outcome": ("TEXT", 1),
        "category": ("TEXT", 0), "status_code": ("INTEGER", 0),
        "created_ts": ("TEXT", 1),
    }
    assert "ix_model_attempts_incident_latest" in indexes


def test_baseline_script_splits_into_exactly_the_original_statements():
    assert len(db._BASELINE_STATEMENTS) == 7
    assert [n for n, _ in db._BASELINE_TABLE_DDL] == [
        "telemetry", "incidents", "tool_calls", "assessments"]
    assert len(db._BASELINE_INDEX_DDL) == 3


# ----------------------------- legacy databases -----------------------------

def test_compatible_legacy_database_is_migrated_with_every_row_preserved(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    before = {t: dump(path, t) for t in
              ("telemetry", "incidents", "tool_calls", "assessments")}
    init_db()
    assert table_names(path) == EXPECTED_TABLES
    for table, rows in before.items():
        assert dump(path, table) == rows, table             # byte-for-byte
    assert [r[0] for r in dump(path, "telemetry")] == [41, 97]   # ids unchanged
    assert current_schema_version() == LATEST_VERSION


def test_new_telemetry_ids_continue_after_migration_without_reuse(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    init_db()
    conn = sqlite3.connect(str(path))
    cursor = conn.execute(
        "INSERT INTO telemetry (ts, host, event_id) VALUES ('2026-11-10T15:00:00+00:00', 'H', 1)")
    conn.commit()
    new_id = cursor.lastrowid
    conn.close()
    assert new_id > 97


def test_legacy_database_without_rows_and_partial_legacy_database(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path, with_rows=False)
    init_db()
    assert table_names(path) == EXPECTED_TABLES

    partial = point_at(new_path(tmp_path, "partial.db"))
    conn = sqlite3.connect(str(partial))
    conn.executescript(SCHEMA.split("CREATE TABLE IF NOT EXISTS tool_calls")[0])  # telemetry+incidents
    conn.execute("INSERT INTO incidents (rule, host, pid, title, severity, created_ts, event_ids) "
                 "VALUES ('R','H',1,'t','high','2026-11-10T14:00:00+00:00','[]')")
    conn.commit()
    conn.close()
    init_db()
    assert table_names(partial) == EXPECTED_TABLES               # missing tables created
    assert len(dump(partial, "incidents")) == 1                  # existing row kept


def test_legacy_table_with_extra_nullable_column_is_compatible(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    conn = sqlite3.connect(str(path))
    conn.execute("ALTER TABLE incidents ADD COLUMN analyst_note TEXT")
    conn.commit()
    conn.close()
    init_db()
    assert current_schema_version() == LATEST_VERSION


def _legacy_with(path, replacement_table_sql, table):
    make_legacy_db(path, with_rows=False)
    conn = sqlite3.connect(str(path))
    conn.execute(f"DROP TABLE {table}")
    conn.execute(replacement_table_sql)
    conn.commit()
    conn.close()


INCOMPATIBLE = {
    "missing_column": ("incidents", "CREATE TABLE incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                       "rule TEXT NOT NULL, host TEXT NOT NULL, pid INTEGER, title TEXT NOT NULL, "
                       "severity TEXT NOT NULL, status TEXT NOT NULL, created_ts TEXT NOT NULL)"),
    "required_not_null_missing": ("assessments", "CREATE TABLE assessments (id INTEGER PRIMARY KEY "
                                  "AUTOINCREMENT, incident_id INTEGER NOT NULL, model TEXT, "
                                  "report_json TEXT, ts TEXT NOT NULL)"),
    "no_primary_key": ("tool_calls", "CREATE TABLE tool_calls (id INTEGER, incident_id INTEGER NOT NULL, "
                       "tool_name TEXT NOT NULL, args TEXT, result TEXT, error TEXT, ts TEXT NOT NULL)"),
    "text_primary_key": ("telemetry", "CREATE TABLE telemetry (id TEXT PRIMARY KEY, ts TEXT NOT NULL, "
                         "host TEXT NOT NULL, event_id INTEGER NOT NULL, event_type TEXT, process TEXT, "
                         "pid INTEGER, parent_pid INTEGER, parent_process TEXT, command_line TEXT, "
                         "username TEXT, dest_ip TEXT, dest_port INTEGER)"),
    "extra_required_column": ("incidents", "CREATE TABLE incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                              "rule TEXT NOT NULL, host TEXT NOT NULL, pid INTEGER, title TEXT NOT NULL, "
                              "severity TEXT NOT NULL, status TEXT NOT NULL, created_ts TEXT NOT NULL, "
                              "event_ids TEXT NOT NULL, owner TEXT NOT NULL)"),
}


@pytest.mark.parametrize("case", sorted(INCOMPATIBLE))
def test_incompatible_legacy_table_is_rejected_and_nothing_is_recorded(tmp_path, point_at, case):
    table, sql = INCOMPATIBLE[case]
    path = point_at(new_path(tmp_path))
    _legacy_with(path, sql, table)
    schema_before = sqlite3.connect(str(path)).execute(
        "SELECT name, sql FROM sqlite_master ORDER BY name").fetchall()
    with pytest.raises(MigrationError) as info:
        init_db()
    assert table in str(info.value) and "incompatible" in str(info.value)
    assert "rolled back" in str(info.value)
    # Nothing recorded, nothing created, nothing rebuilt or altered.
    assert "schema_migrations" not in table_names(path)
    assert "investigation_failures" not in table_names(path)
    schema_after = sqlite3.connect(str(path)).execute(
        "SELECT name, sql FROM sqlite_master ORDER BY name").fetchall()
    assert schema_after == schema_before


def test_a_view_masquerading_as_a_baseline_table_is_rejected(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path, with_rows=False)
    conn = sqlite3.connect(str(path))
    conn.execute("DROP TABLE assessments")
    conn.execute("CREATE VIEW assessments AS SELECT 1 AS id")
    conn.commit()
    conn.close()
    with pytest.raises(MigrationError):
        init_db()
    assert "schema_migrations" not in table_names(path)


def test_incompatible_table_does_not_leave_earlier_created_tables_behind(tmp_path, point_at):
    # telemetry/incidents are fine; tool_calls is wrong; assessments is missing.
    path = point_at(new_path(tmp_path))
    conn = sqlite3.connect(str(path))
    conn.execute(INCOMPATIBLE["no_primary_key"][1])
    conn.commit()
    conn.close()
    with pytest.raises(MigrationError):
        init_db()
    assert table_names(path) == {"tool_calls"}          # telemetry/incidents creation rolled back


# ------------------------------- idempotency --------------------------------

def test_repeated_init_is_a_no_op(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    init_db()
    first = get_migration_state()
    rows = {t: dump(path, t) for t in ("telemetry", "incidents", "tool_calls", "assessments")}
    for _ in range(3):
        init_db()
    assert get_migration_state() == first               # same versions, same applied_ts
    for table, content in rows.items():
        assert dump(path, table) == content


def test_resuming_after_only_the_baseline_was_applied(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    _apply_migrations(path, MIGRATIONS[:1])
    assert current_schema_version() == 1 and "investigation_failures" not in table_names(path)
    init_db()
    assert current_schema_version() == LATEST_VERSION and "investigation_failures" in table_names(path)


# -------------------------------- rollback ----------------------------------

FAILING_NAME = f"{NEXT_VERSION:04d}_intentionally_failing"


def _failing_migration(version=NEXT_VERSION):
    def apply(conn):
        conn.execute("CREATE TABLE partial_one (x INTEGER)")
        conn.execute("INSERT INTO incidents (rule, host, pid, title, severity, status, created_ts, "
                     "event_ids) VALUES ('R','H',1,'t','high','open','2026-11-10T14:00:00+00:00','[]')")
        conn.execute("CREATE TABLE partial_two (x INTEGER)")
        conn.execute("THIS IS NOT VALID SQL")
    return Migration(version, FAILING_NAME, apply)


def test_failing_migration_rolls_back_every_partial_change(tmp_path):
    path = new_path(tmp_path)
    _apply_migrations(path, MIGRATIONS)
    with pytest.raises(MigrationError) as info:
        _apply_migrations(path, MIGRATIONS + (_failing_migration(),))
    message = str(info.value)
    assert FAILING_NAME in message and "rolled back" in message
    assert "OperationalError" in message
    assert "NOT VALID SQL" not in message and "INSERT" not in message     # no SQL in messages
    tables = table_names(path)
    assert "partial_one" not in tables and "partial_two" not in tables
    assert dump(path, "incidents") == []                                   # the DML rolled back too
    conn = sqlite3.connect(str(path))
    versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")]
    conn.close()
    assert versions == list(range(1, NEXT_VERSION))                        # failing one never recorded


def test_failure_on_a_fresh_database_leaves_earlier_migrations_intact(tmp_path):
    path = new_path(tmp_path)
    with pytest.raises(MigrationError):
        _apply_migrations(path, MIGRATIONS + (_failing_migration(),))
    conn = sqlite3.connect(str(path))
    versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")]
    conn.close()
    assert versions == list(range(1, NEXT_VERSION))   # each migration is its own transaction


def test_a_failed_migration_can_be_retried_after_it_is_fixed(tmp_path):
    path = new_path(tmp_path)
    with pytest.raises(MigrationError):
        _apply_migrations(path, MIGRATIONS + (_failing_migration(),))
    fixed = Migration(NEXT_VERSION, FAILING_NAME,
                      lambda conn: conn.execute("CREATE TABLE partial_one (x INTEGER)"))
    _apply_migrations(path, MIGRATIONS + (fixed,))
    assert "partial_one" in table_names(path)


def test_preexisting_unrecorded_failures_table_fails_clearly(tmp_path):
    path = new_path(tmp_path)
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE investigation_failures (junk TEXT)")
    conn.commit()
    conn.close()
    with pytest.raises(MigrationError) as info:
        _apply_migrations(path, MIGRATIONS)
    assert "0002_investigation_failures" in str(info.value)
    assert "partial" not in str(info.value)
    # The unrelated pre-existing table was not touched or replaced.
    conn = sqlite3.connect(str(path))
    assert [r[1] for r in conn.execute("PRAGMA table_info(investigation_failures)")] == ["junk"]
    conn.close()


# ----------------------- future versions and mismatches ---------------------

def _record(path, version, name):
    conn = sqlite3.connect(str(path))
    conn.execute("INSERT INTO schema_migrations (version, name, applied_ts) VALUES (?, ?, 'x')",
                 (version, name))
    conn.commit()
    conn.close()


def test_unknown_future_version_is_rejected_and_nothing_changes(tmp_path):
    path = new_path(tmp_path)
    _apply_migrations(path, MIGRATIONS)
    _record(path, 99, "0099_from_the_future")
    before = (table_names(path), dump(path, "schema_migrations"))
    with pytest.raises(MigrationError) as info:
        _apply_migrations(path, MIGRATIONS)
    assert "newer" in str(info.value) or "unknown" in str(info.value)
    assert (table_names(path), dump(path, "schema_migrations")) == before


def test_mismatched_migration_name_is_rejected(tmp_path):
    path = new_path(tmp_path)
    _apply_migrations(path, MIGRATIONS)
    conn = sqlite3.connect(str(path))
    conn.execute("UPDATE schema_migrations SET name = '0002_something_else' WHERE version = 2")
    conn.commit()
    conn.close()
    with pytest.raises(MigrationError):
        _apply_migrations(path, MIGRATIONS)


def test_gap_in_recorded_versions_is_rejected(tmp_path):
    path = new_path(tmp_path)
    _apply_migrations(path, MIGRATIONS)
    conn = sqlite3.connect(str(path))
    conn.execute("DELETE FROM schema_migrations WHERE version = 1")
    conn.commit()
    conn.close()
    with pytest.raises(MigrationError):
        _apply_migrations(path, MIGRATIONS)


@pytest.mark.parametrize("bad", [
    (Migration(2, "0002_x", lambda c: None),),                         # does not start at 1
    (Migration(1, "0001_x", lambda c: None), Migration(3, "0003_x", lambda c: None)),
    (Migration(1, "0001_x", lambda c: None), Migration(2, "0001_x", lambda c: None)),
    (Migration(1, "Bad Name", lambda c: None),),
])
def test_invalid_migration_lists_are_programming_errors(tmp_path, bad):
    with pytest.raises(ValueError):
        _apply_migrations(new_path(tmp_path), bad)


# ------------------------------- concurrency --------------------------------

def test_concurrent_initialization_applies_each_migration_exactly_once(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    errors, barrier = [], threading.Barrier(6)

    def worker():
        try:
            barrier.wait(timeout=10)
            init_db()
        except BaseException as exc:          # noqa: BLE001 - collected for the assertion
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert errors == []
    conn = sqlite3.connect(str(path))
    rows = conn.execute("SELECT version, name FROM schema_migrations ORDER BY version").fetchall()
    conn.close()
    assert rows == list(EXPECTED_MIGRATIONS)
    assert table_names(path) == EXPECTED_TABLES
    assert [r[0] for r in dump(path, "telemetry")] == [41, 97]


def test_concurrent_fresh_database_initialization(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    errors, barrier = [], threading.Barrier(4)

    def worker():
        try:
            barrier.wait(timeout=10)
            init_db()
        except BaseException as exc:          # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert errors == [] and current_schema_version() == LATEST_VERSION


# --------------------------- environment guarantees -------------------------

def test_migration_code_never_uses_executescript_wal_or_network():
    import inspect
    import re
    import importlib
    functions = [db._apply_one_migration, db._apply_migrations, db._apply_baseline,
                 db._apply_investigation_failures, db.init_db]
    # every registered migration's apply callable is scanned, whatever it is called
    functions += [m.apply for m in MIGRATIONS]
    for function in functions:
        assert "executescript" not in inspect.getsource(function), function.__name__
    sources = [inspect.getsource(db)]
    # telemetry migration/SQL modules are scanned too, whenever they exist
    for name in ("app.telemetry.sql", "app.telemetry.migrations"):
        try:
            sources.append(inspect.getsource(importlib.import_module(name)))
        except ModuleNotFoundError:
            pass
    for module_source in sources:
        assert "journal_mode" not in module_source
        assert "executescript" not in module_source
        assert not re.search(r"\bwal\b", module_source, re.IGNORECASE)
        for network_module in ("import socket", "import urllib", "import requests", "import httpx"):
            assert network_module not in module_source


def test_migration_list_is_exactly_the_pinned_expectation():
    assert tuple((m.version, m.name) for m in MIGRATIONS) == EXPECTED_MIGRATIONS
    assert NEXT_VERSION == len(EXPECTED_MIGRATIONS) + 1


@pytest.mark.parametrize("known", range(1, len(EXPECTED_MIGRATIONS)))
def test_older_code_refuses_a_database_recorded_at_a_newer_version(tmp_path, known):
    # "Older code" = the first `known` migrations, i.e. N-1 or fewer of the full list.
    path = new_path(tmp_path)
    _apply_migrations(path, MIGRATIONS)
    before_schema, before_versions = snapshot(path), dump(path, "schema_migrations")
    with pytest.raises(MigrationError) as info:
        _apply_migrations(path, MIGRATIONS[:known])
    assert "newer than this application" in str(info.value)
    assert snapshot(path) == before_schema                       # nothing altered
    assert dump(path, "schema_migrations") == before_versions


# ============================================================================
# Baseline compatibility: nullability, incident uniqueness, AUTOINCREMENT, and
# the three named indexes. Legacy objects are only ever VERIFIED, never altered.
# ============================================================================

def baseline_ddl(table):
    return dict(db._BASELINE_TABLE_DDL)[table]


def replace_once(text, old, new):
    assert old in text, f"test setup: {old!r} not found"
    return text.replace(old, new, 1)


def run_sql(path, *statements):
    conn = sqlite3.connect(str(path))
    try:
        for statement in statements:
            conn.execute(statement)
        conn.commit()
    finally:
        conn.close()


def snapshot(path):
    conn = sqlite3.connect(str(path))
    try:
        return conn.execute("SELECT type, name, tbl_name, sql FROM sqlite_master "
                            "ORDER BY type, name").fetchall()
    finally:
        conn.close()


def legacy_with_table(path, table, new_sql):
    """A legacy database whose `table` is replaced by a variant definition."""
    make_legacy_db(path, with_rows=False)
    run_sql(path, f"DROP TABLE {table}", new_sql)


def legacy_with_index(path, drop_name, create_sql=None):
    make_legacy_db(path, with_rows=False)
    run_sql(path, f"DROP INDEX {drop_name}", *([create_sql] if create_sql else []))


def assert_rejected(path, kind, name):
    """init_db() must refuse: sanitized message, migration 1 rolled back and
    unrecorded, and the database byte-for-byte as it was (nothing created,
    rebuilt, or altered)."""
    before = snapshot(path)
    with pytest.raises(MigrationError) as info:
        init_db()
    message = str(info.value)
    assert f"existing {kind} '{name}' is incompatible" in message
    assert "0001_baseline_schema" in message
    assert "rolled back" in message and "nothing was recorded" in message
    assert "CREATE" not in message and "SELECT" not in message      # no SQL in messages
    assert snapshot(path) == before
    assert "schema_migrations" not in table_names(path)
    assert "investigation_failures" not in table_names(path)


# ---------------------- 1. nullability must match exactly -------------------

NULLABLE_BECOMES_NOT_NULL = [
    ("assessments", "model TEXT,", "model TEXT NOT NULL,"),
    ("tool_calls", "result TEXT,", "result TEXT NOT NULL,"),
    ("telemetry", "dest_ip TEXT,", "dest_ip TEXT NOT NULL,"),
    ("tool_calls", "args TEXT,", "args TEXT NOT NULL,"),
    ("tool_calls", "error TEXT,", "error TEXT NOT NULL,"),
    ("incidents", "pid INTEGER,", "pid INTEGER NOT NULL,"),
    ("telemetry", "username TEXT,", "username TEXT NOT NULL,"),
    ("telemetry", "dest_port INTEGER\n", "dest_port INTEGER NOT NULL\n"),
    # Even a NOT NULL with a usable default is rejected: nullability must match.
    ("assessments", "model TEXT,", "model TEXT NOT NULL DEFAULT '',"),
    ("telemetry", "username TEXT,", "username TEXT NOT NULL DEFAULT '',"),
]


@pytest.mark.parametrize("table,old,new", NULLABLE_BECOMES_NOT_NULL,
                         ids=[f"{t}:{n.split()[0]}{'+default' if 'DEFAULT' in n else ''}"
                              for t, _o, n in NULLABLE_BECOMES_NOT_NULL])
def test_nullable_baseline_column_declared_not_null_is_rejected(tmp_path, point_at, table, old, new):
    path = point_at(new_path(tmp_path))
    legacy_with_table(path, table, replace_once(baseline_ddl(table), old, new))
    assert_rejected(path, "table", table)


def test_required_columns_keep_their_original_not_null_rule(tmp_path, point_at):
    # The mirror case (a NOT NULL baseline column that became nullable) is still rejected.
    path = point_at(new_path(tmp_path))
    legacy_with_table(path, "tool_calls",
                      replace_once(baseline_ddl("tool_calls"), "tool_name TEXT NOT NULL,", "tool_name TEXT,"))
    assert_rejected(path, "table", "tool_calls")


def test_extra_legacy_column_is_allowed_only_when_nullable_or_defaulted(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    run_sql(path,
            "ALTER TABLE incidents ADD COLUMN analyst_note TEXT",
            "ALTER TABLE assessments ADD COLUMN reviewed INTEGER NOT NULL DEFAULT 0")
    before = {t: dump(path, t) for t in ("telemetry", "incidents", "tool_calls", "assessments")}
    init_db()
    assert current_schema_version() == LATEST_VERSION
    for table, rows in before.items():
        assert dump(path, table) == rows


# --------------------- 2. incidents UNIQUE(rule, host, pid) -----------------

INCIDENT_UNIQUE = "UNIQUE(rule, host, pid)"

UNIQUENESS_VARIANTS = {
    "missing_constraint": lambda ddl: replace_once(ddl, ",\n    " + INCIDENT_UNIQUE, ""),
    "wrong_order": lambda ddl: replace_once(ddl, INCIDENT_UNIQUE, "UNIQUE(host, rule, pid)"),
    "wrong_order_pid_first": lambda ddl: replace_once(ddl, INCIDENT_UNIQUE, "UNIQUE(pid, rule, host)"),
    "missing_column": lambda ddl: replace_once(ddl, INCIDENT_UNIQUE, "UNIQUE(rule, host)"),
    "wrong_columns": lambda ddl: replace_once(ddl, INCIDENT_UNIQUE, "UNIQUE(rule, title, pid)"),
    "extra_column": lambda ddl: replace_once(ddl, INCIDENT_UNIQUE, "UNIQUE(rule, host, pid, title)"),
    "single_column": lambda ddl: replace_once(ddl, INCIDENT_UNIQUE, "UNIQUE(rule)"),
}


@pytest.mark.parametrize("variant", sorted(UNIQUENESS_VARIANTS))
def test_incidents_without_the_exact_unique_constraint_are_rejected(tmp_path, point_at, variant):
    path = point_at(new_path(tmp_path))
    legacy_with_table(path, "incidents", UNIQUENESS_VARIANTS[variant](baseline_ddl("incidents")))
    assert_rejected(path, "table", "incidents")      # and no constraint was auto-created


def test_non_unique_or_partial_or_expression_index_does_not_satisfy_uniqueness(tmp_path, point_at):
    no_unique = UNIQUENESS_VARIANTS["missing_constraint"](baseline_ddl("incidents"))
    for index_sql in (
        "CREATE INDEX ix_inc ON incidents(rule, host, pid)",                              # not unique
        "CREATE UNIQUE INDEX ux_inc ON incidents(rule, host, pid) WHERE pid IS NOT NULL",  # partial
        "CREATE UNIQUE INDEX ux_inc ON incidents(rule, host, lower(title))",               # expression
        "CREATE UNIQUE INDEX ux_inc ON incidents(host, rule, pid)",                        # wrong order
    ):
        path = point_at(new_path(tmp_path, f"u{abs(hash(index_sql)) % 10**8}.db"))
        legacy_with_table(path, "incidents", no_unique)
        run_sql(path, index_sql)
        assert_rejected(path, "table", "incidents")


def test_a_separate_unique_index_over_exactly_those_columns_is_accepted(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    legacy_with_table(path, "incidents", UNIQUENESS_VARIANTS["missing_constraint"](baseline_ddl("incidents")))
    run_sql(path, "CREATE UNIQUE INDEX ux_incidents_identity ON incidents(rule, host, pid)")
    init_db()
    assert current_schema_version() == LATEST_VERSION


# --------------------------- 3. AUTOINCREMENT identity ----------------------

@pytest.mark.parametrize("table", ["telemetry", "incidents", "tool_calls", "assessments"])
def test_table_without_autoincrement_is_rejected(tmp_path, point_at, table):
    path = point_at(new_path(tmp_path))
    legacy_with_table(path, table, replace_once(baseline_ddl(table), " AUTOINCREMENT", ""))
    assert_rejected(path, "table", table)


def test_autoincrement_hidden_in_a_comment_does_not_count(tmp_path, point_at):
    ddl = replace_once(baseline_ddl("telemetry"), " AUTOINCREMENT", "")
    for comment in ("-- id INTEGER PRIMARY KEY AUTOINCREMENT\n    ",
                    "/* id INTEGER PRIMARY KEY AUTOINCREMENT */ "):
        path = point_at(new_path(tmp_path, f"c{abs(hash(comment)) % 10**8}.db"))
        legacy_with_table(path, "telemetry", replace_once(ddl, "(\n    id", "(\n    " + comment + "id"))
        assert_rejected(path, "table", "telemetry")


def test_deleted_maximum_ids_are_not_reused_which_is_why_autoincrement_is_required(tmp_path):
    path = new_path(tmp_path)
    for label, ddl in (("with", baseline_ddl("telemetry")),
                       ("without", replace_once(baseline_ddl("telemetry"), " AUTOINCREMENT", ""))):
        conn = sqlite3.connect(str(path.with_name(f"reuse_{label}.db")))
        conn.execute(ddl)
        conn.execute("INSERT INTO telemetry (ts, host, event_id) VALUES ('2026-11-10T14:00:00+00:00', 'H', 1)")
        conn.execute("DELETE FROM telemetry")
        conn.execute("INSERT INTO telemetry (ts, host, event_id) VALUES ('2026-11-10T14:00:00+00:00', 'H', 1)")
        reused = conn.execute("SELECT id FROM telemetry").fetchone()[0] == 1
        conn.close()
        assert reused is (label == "without")


@pytest.mark.parametrize("spelling", [
    'id INTEGER PRIMARY KEY AUTOINCREMENT',
    '"id" INTEGER PRIMARY KEY AUTOINCREMENT',
    'id   integer   primary key\n        autoincrement',
    '[id] INTEGER PRIMARY KEY AUTOINCREMENT',
])
def test_equivalent_spellings_of_the_autoincrement_primary_key_are_accepted(tmp_path, point_at, spelling):
    path = point_at(new_path(tmp_path))
    legacy_with_table(path, "telemetry",
                      replace_once(baseline_ddl("telemetry"), "id INTEGER PRIMARY KEY AUTOINCREMENT", spelling))
    init_db()
    assert current_schema_version() == LATEST_VERSION


# ---------------------------- 4. the named indexes --------------------------

BAD_INDEXES = {
    "wrong_column_order": ("ix_tel_host_ts", "CREATE INDEX ix_tel_host_ts ON telemetry(ts, host)"),
    "missing_column": ("ix_tel_host_ts", "CREATE INDEX ix_tel_host_ts ON telemetry(host)"),
    "extra_column": ("ix_tel_host_pid", "CREATE INDEX ix_tel_host_pid ON telemetry(host, pid, ts)"),
    "wrong_columns": ("ix_tel_host_pid", "CREATE INDEX ix_tel_host_pid ON telemetry(host, ts)"),
    "wrong_columns_single": ("ix_tc_incident", "CREATE INDEX ix_tc_incident ON tool_calls(tool_name)"),
    "wrong_table": ("ix_tc_incident", "CREATE INDEX ix_tc_incident ON assessments(incident_id)"),
    "wrong_table_other": ("ix_tel_host_ts", "CREATE INDEX ix_tel_host_ts ON incidents(host, created_ts)"),
    "unique": ("ix_tel_host_pid", "CREATE UNIQUE INDEX ix_tel_host_pid ON telemetry(host, pid)"),
    "partial": ("ix_tel_host_pid",
                "CREATE INDEX ix_tel_host_pid ON telemetry(host, pid) WHERE pid IS NOT NULL"),
    "expression": ("ix_tel_host_ts", "CREATE INDEX ix_tel_host_ts ON telemetry(host, lower(ts))"),
    "descending": ("ix_tel_host_ts", "CREATE INDEX ix_tel_host_ts ON telemetry(host, ts DESC)"),
    "other_collation": ("ix_tel_host_ts", "CREATE INDEX ix_tel_host_ts ON telemetry(host, ts COLLATE NOCASE)"),
    "name_is_a_table": ("ix_tc_incident", "CREATE TABLE ix_tc_incident (incident_id INTEGER)"),
    "name_is_a_view": ("ix_tc_incident", "CREATE VIEW ix_tc_incident AS SELECT 1 AS incident_id"),
}


@pytest.mark.parametrize("variant", sorted(BAD_INDEXES))
def test_conflicting_named_index_is_rejected_not_replaced(tmp_path, point_at, variant):
    drop_name, create_sql = BAD_INDEXES[variant]
    path = point_at(new_path(tmp_path))
    legacy_with_index(path, drop_name, create_sql)
    assert_rejected(path, "index", drop_name)


def test_rejection_rolls_back_even_the_missing_indexes_it_would_have_created(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path, with_rows=False)
    run_sql(path, "DROP INDEX ix_tc_incident", "DROP INDEX ix_tel_host_ts",
            "CREATE INDEX ix_tel_host_ts ON telemetry(ts, host)")        # conflicting
    assert_rejected(path, "index", "ix_tel_host_ts")                     # ix_tc_incident stays absent
    assert "ix_tc_incident" not in {row[1] for row in snapshot(path)}


def _index_definitions(path):
    conn = sqlite3.connect(str(path))
    try:
        result = {}
        for name in ("ix_tel_host_ts", "ix_tel_host_pid", "ix_tc_incident"):
            table = conn.execute("SELECT tbl_name FROM sqlite_master WHERE name = ? AND type = 'index'",
                                 (name,)).fetchone()
            columns = [r[2] for r in conn.execute(f"PRAGMA index_info({name})")]
            unique = [r[2] for r in conn.execute(f"PRAGMA index_list({table[0]})") if r[1] == name]
            result[name] = (table[0], columns, unique)
        return result
    finally:
        conn.close()


def test_missing_named_indexes_are_created_with_the_baseline_definition(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    run_sql(path, "DROP INDEX ix_tel_host_ts", "DROP INDEX ix_tel_host_pid", "DROP INDEX ix_tc_incident")
    rows_before = {t: dump(path, t) for t in ("telemetry", "incidents", "tool_calls", "assessments")}
    init_db()
    assert _index_definitions(path) == {
        "ix_tel_host_ts": ("telemetry", ["host", "ts"], [0]),
        "ix_tel_host_pid": ("telemetry", ["host", "pid"], [0]),
        "ix_tc_incident": ("tool_calls", ["incident_id"], [0]),
    }
    assert current_schema_version() == LATEST_VERSION
    for table, rows in rows_before.items():
        assert dump(path, table) == rows


def test_a_single_missing_index_is_created_and_correct_ones_are_left_alone(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    run_sql(path, "DROP INDEX ix_tc_incident")
    existing = {r[1]: r[3] for r in snapshot(path) if r[0] == "index" and r[1].startswith("ix_tel")}
    init_db()
    after = {r[1]: r[3] for r in snapshot(path) if r[0] == "index"}
    assert "ix_tc_incident" in after
    for name, sql_text in existing.items():
        assert after[name] == sql_text                       # untouched


def test_unrelated_extra_indexes_on_baseline_tables_do_not_interfere(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    run_sql(path, "CREATE INDEX ix_custom_process ON telemetry(process)")
    init_db()
    assert "ix_custom_process" in {r[1] for r in snapshot(path)}
    assert current_schema_version() == LATEST_VERSION


def test_a_fully_compatible_legacy_database_still_migrates_after_the_stricter_checks(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    before = {t: dump(path, t) for t in ("telemetry", "incidents", "tool_calls", "assessments")}
    init_db()
    init_db()
    assert current_schema_version() == LATEST_VERSION
    for table, rows in before.items():
        assert dump(path, table) == rows

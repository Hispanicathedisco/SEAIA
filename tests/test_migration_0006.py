"""Migration 0006: incident-scoped follow-up chat (tables, indexes, scope and append-only triggers).

Isolated temporary SQLite files only. Earlier migrations keep their own pinned
tests (test_migrations.py, test_migration_0003..0005.py)."""
from __future__ import annotations

import sqlite3

import pytest

from app import chat_schema
from app.config import settings
from app.db import MIGRATIONS, Migration, MigrationError, _apply_migrations, current_schema_version
from app.telemetry import admin
from tests.test_migrations import dump, make_legacy_db, new_path, snapshot

MIGRATION_NAME = "0006_incident_chat"
PRE6 = 5
UP_TO_0006 = MIGRATIONS[:PRE6 + 1]
ALL_OBJECTS = set(chat_schema.TABLE_NAMES) | set(chat_schema.INDEX_NAMES) | set(chat_schema.TRIGGER_NAMES)
PRESERVED = ("telemetry", "incidents", "tool_calls", "assessments", "investigation_failures",
             "collectors", "ingest_batches")


def versions(path):
    with sqlite3.connect(str(path)) as conn:
        return [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")]


def objects(path):
    with sqlite3.connect(str(path)) as conn:
        return {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}


def chat_objects(path):
    return objects(path) & ALL_OBJECTS


@pytest.fixture
def migrated(tmp_path):
    path = new_path(tmp_path)
    _apply_migrations(path, UP_TO_0006)
    return path


def seed(path):
    """An incident with telemetry and a saved assessment, written at migration 5."""
    with sqlite3.connect(str(path)) as conn:
        conn.execute("INSERT INTO telemetry (ts, host, event_id, pid, command_line) "
                     "VALUES ('2026-11-10T14:00:00+00:00', 'H', 4688, 1, 'cmd')")
        conn.execute("INSERT INTO incidents (rule, host, pid, title, severity, status, created_ts, event_ids) "
                     "VALUES ('R1', 'H', 1, 't', 'high', 'investigated', '2026-11-10T14:00:00+00:00', '[1]')")
        conn.execute("INSERT INTO incidents (rule, host, pid, title, severity, status, created_ts, event_ids) "
                     "VALUES ('R2', 'H', 1, 't', 'high', 'investigated', '2026-11-10T14:00:00+00:00', '[1]')")
        conn.execute("INSERT INTO assessments (incident_id, model, report_json, ts) VALUES (1, 'm', '{}', 't')")
        conn.execute("INSERT INTO assessments (incident_id, model, report_json, ts) VALUES (2, 'm', '{}', 't')")
        conn.execute("INSERT INTO tool_calls (incident_id, tool_name, args, ts) VALUES (1, 'get_process_context', '{}', 't')")


# ------------------------------- registration -------------------------------

def test_registered_sixth_exactly_once_after_the_unchanged_history():
    names = [(m.version, m.name) for m in MIGRATIONS]
    assert names[PRE6] == (6, MIGRATION_NAME) and chat_schema.MIGRATION_NAME == MIGRATION_NAME
    assert sum(1 for _, n in names if n == MIGRATION_NAME) == 1
    assert [n for _, n in names[:PRE6]] == ["0001_baseline_schema", "0002_investigation_failures",
                                           "0003_telemetry_live_columns", "0004_collectors",
                                           "0005_ingest_ledgers"]


def test_it_creates_exactly_the_chat_objects_and_records_version_6(migrated):
    assert versions(migrated) == [1, 2, 3, 4, 5, 6]
    before_6 = new_path(migrated.parent, "five.db")
    _apply_migrations(before_6, MIGRATIONS[:PRE6])
    added = objects(migrated) - objects(before_6)
    implicit = {"sqlite_autoindex_chat_conversations_1", "sqlite_autoindex_chat_failures_1"}   # UNIQUE constraints
    assert added == ALL_OBJECTS | implicit
    assert chat_objects(before_6) == set()


def test_expected_columns_and_triggers(migrated):
    with sqlite3.connect(str(migrated)) as conn:
        cols = {t: [r[1] for r in conn.execute(f"PRAGMA table_info({t})")] for t in chat_schema.TABLE_NAMES}
        triggers = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger' "
                                               "AND name LIKE 'trg_chat%'")}
    assert cols["chat_messages"] == ["id", "conversation_id", "incident_id", "role", "content", "citations_json",
                                     "created_ts"]
    assert "withheld_count" in cols["chat_tool_calls"] and "result" not in cols["chat_tool_calls"]
    assert cols["chat_failures"] == ["id", "conversation_id", "incident_id", "correlation_id", "category",
                                     "created_ts"]
    assert triggers == set(chat_schema.TRIGGER_NAMES)


def test_admin_restore_check_requires_every_chat_object(migrated):
    assert admin.restore_check(migrated).integrity == "ok"
    with sqlite3.connect(str(migrated)) as conn:
        conn.execute("DROP TRIGGER trg_chat_messages_incident_scope")
    with pytest.raises(admin.AdminError) as info:
        admin.restore_check(migrated)
    assert MIGRATION_NAME in str(info.value)


# ---------------------------- trigger behaviour ----------------------------

def test_scope_and_append_only_triggers(tmp_path):
    path = new_path(tmp_path)
    _apply_migrations(path, MIGRATIONS[:PRE6])
    seed(path)
    _apply_migrations(path, UP_TO_0006)
    with sqlite3.connect(str(path)) as conn:
        with pytest.raises(sqlite3.IntegrityError):              # assessment 2 belongs to incident 2
            conn.execute("INSERT INTO chat_conversations (incident_id, assessment_id, created_ts) VALUES (1, 2, 't')")
        conn.execute("INSERT INTO chat_conversations (incident_id, assessment_id, created_ts) VALUES (1, 1, 't')")
        for table, extra_cols, extra_vals in (
                ("chat_messages", "role, content", "'user', 'x'"),
                ("chat_tool_calls", "tool_name, args_json, outcome", "'get_process_context', '{}', 'ok'"),
                ("chat_failures", "correlation_id, category", "'0123456789ab', 'unexpected'")):
            with pytest.raises(sqlite3.IntegrityError):          # wrong incident for conversation 1
                conn.execute(f"INSERT INTO {table} (conversation_id, incident_id, {extra_cols}, created_ts) "
                             f"VALUES (1, 2, {extra_vals}, 't')")
            conn.execute(f"INSERT INTO {table} (conversation_id, incident_id, {extra_cols}, created_ts) "
                         f"VALUES (1, 1, {extra_vals}, 't')")
            for statement in (f"UPDATE {table} SET incident_id = 2", f"DELETE FROM {table}"):
                with pytest.raises(sqlite3.IntegrityError):
                    conn.execute(statement)
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO chat_conversations (incident_id, assessment_id, created_ts) VALUES (1, 1, 't')")
        for bad in ("'system', 'x'", "'user', ''", f"'user', '{'a' * (chat_schema.MAX_STORED_MESSAGE_BYTES + 1)}'"):
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(f"INSERT INTO chat_messages (conversation_id, incident_id, role, content, created_ts) "
                             f"VALUES (1, 1, {bad}, 't')")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO chat_failures (conversation_id, incident_id, correlation_id, category, "
                         "created_ts) VALUES (1, 1, 'NOT-HEX-0000', 'unexpected', 't')")


# ------------------------- rollback and collisions -------------------------

def test_a_failure_part_way_rolls_back_every_chat_object(tmp_path, monkeypatch):
    path = new_path(tmp_path)
    _apply_migrations(path, MIGRATIONS[:PRE6])
    seed(path)
    before = snapshot(path)
    broken = chat_schema.CHAT_TRIGGERS[:3] + (("trg_broken", "CREATE BROKEN NONSENSE"),)
    monkeypatch.setattr(chat_schema, "CHAT_TRIGGERS", broken)
    with pytest.raises(MigrationError) as info:
        _apply_migrations(path, UP_TO_0006)
    assert MIGRATION_NAME in str(info.value) and "rolled back" in str(info.value)
    assert "NONSENSE" not in str(info.value)
    assert snapshot(path) == before and versions(path) == [1, 2, 3, 4, 5] and chat_objects(path) == set()
    monkeypatch.undo()
    _apply_migrations(path, UP_TO_0006)
    assert versions(path) == [1, 2, 3, 4, 5, 6] and chat_objects(path) == ALL_OBJECTS


def test_a_crash_before_commit_records_nothing(tmp_path):
    path = new_path(tmp_path)
    _apply_migrations(path, MIGRATIONS[:PRE6])
    before = snapshot(path)

    def crashing(conn):
        chat_schema.apply_0006(conn, MigrationError)
        raise RuntimeError("crash after the last statement")

    with pytest.raises(MigrationError):
        _apply_migrations(path, MIGRATIONS[:PRE6] + (Migration(6, MIGRATION_NAME, crashing),))
    assert snapshot(path) == before and versions(path) == [1, 2, 3, 4, 5]


@pytest.mark.parametrize("name,ddl", [
    ("chat_messages", "CREATE TABLE chat_messages (x INTEGER)"),
    ("ix_chat_msg_conv", "CREATE INDEX ix_chat_msg_conv ON telemetry(host)"),
    ("trg_chat_messages_no_delete", "CREATE TRIGGER trg_chat_messages_no_delete BEFORE DELETE ON telemetry "
                                    "BEGIN SELECT 1; END"),
])
def test_a_pre_existing_object_with_a_chat_name_aborts_without_adopting_it(tmp_path, name, ddl):
    path = new_path(tmp_path)
    _apply_migrations(path, MIGRATIONS[:PRE6])
    with sqlite3.connect(str(path)) as conn:
        conn.execute(ddl)
    before = snapshot(path)
    with pytest.raises(MigrationError) as info:
        _apply_migrations(path, UP_TO_0006)
    assert MIGRATION_NAME in str(info.value) and "rolled back" in str(info.value)
    assert snapshot(path) == before and versions(path) == [1, 2, 3, 4, 5]


# ------------------------- upgrades and preservation -------------------------

@pytest.mark.parametrize("start", [0, 2, 5])
def test_upgrades_from_older_versions_preserve_existing_data(tmp_path, start):
    path = new_path(tmp_path)
    if start:
        _apply_migrations(path, MIGRATIONS[:start])
        if start == 5:
            seed(path)
    else:
        make_legacy_db(path)
    before = {t: dump(path, t) for t in PRESERVED if t in objects(path)}
    _apply_migrations(path, UP_TO_0006)
    assert versions(path) == [1, 2, 3, 4, 5, 6] and chat_objects(path) == ALL_OBJECTS
    assert {t: dump(path, t) for t in before} == before


def test_reapplying_is_a_no_op_and_older_code_refuses_a_version_6_database(migrated):
    before = snapshot(migrated)
    _apply_migrations(migrated, UP_TO_0006)
    assert snapshot(migrated) == before
    with pytest.raises(MigrationError) as info:
        _apply_migrations(migrated, MIGRATIONS[:PRE6])
    assert "newer than this application" in str(info.value) and snapshot(migrated) == before


def test_init_db_reaches_version_6(tmp_path, monkeypatch):
    from app.db import init_db
    monkeypatch.setattr(settings, "db_path", new_path(tmp_path), raising=False)
    init_db()
    assert current_schema_version() == len(MIGRATIONS) >= 6

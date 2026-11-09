"""Migration 0004 (collector registry): isolated temporary SQLite databases only."""
from __future__ import annotations

import inspect
import re
import sqlite3
import threading

import pytest

import app.telemetry.migrations as tm
import app.telemetry.sql as tsql
from app.config import settings
from app.db import (MIGRATIONS, Migration, MigrationError, _apply_migrations,
                    current_schema_version, get_migration_state, init_db)
from tests.test_migrations import dump, make_legacy_db, new_path, run_sql, snapshot

MIGRATION_NAME = "0004_collectors"
HEX = "a" * 64
TABLES = ("collectors", "collector_enrollments", "collector_audit")


@pytest.fixture
def point_at(monkeypatch):
    def _point(path):
        monkeypatch.setattr(settings, "db_path", path, raising=False)
        return path
    return _point


@pytest.fixture
def migrated(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    init_db()
    return path


def versions(path):
    conn = sqlite3.connect(str(path))
    try:
        return [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")]
    finally:
        conn.close()


def table_columns(path, table):
    conn = sqlite3.connect(str(path))
    try:
        return {r[1]: r for r in conn.execute(f"PRAGMA table_info({table})")}
    finally:
        conn.close()


def cid(letter="a"):
    return "col_" + letter * 26


def execute(path, sql_text, params=()):
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(sql_text, params)
        conn.commit()
    finally:
        conn.close()


_DERIVE = object()          # "compute the canonical key"; None and "" are passed through as-is


def add_collector(path, *, collector_id=_DERIVE, host_label="WS-01", host_key=_DERIVE,
                  status="active", **extra):
    values = dict(collector_id=cid() if collector_id is _DERIVE else collector_id,
                  display_name="Workstation 1", host_label=host_label,
                  host_key=host_label.lower() if host_key is _DERIVE else host_key,
                  status=status, created_ts="2026-11-10T14:00:00+00:00")
    values.update(extra)
    names = ", ".join(values)
    marks = ", ".join("?" for _ in values)
    execute(path, f"INSERT INTO collectors ({names}) VALUES ({marks})", tuple(values.values()))


# ------------------------------ registration / shape ------------------------

def test_registered_fourth_and_recorded(migrated):
    assert [(m.version, m.name) for m in MIGRATIONS][3] == (4, MIGRATION_NAME)
    assert 4 in versions(migrated) and current_schema_version() >= 4


def test_tables_and_columns_match_the_design(migrated):
    assert set(table_columns(migrated, "collectors")) == {
        "collector_id", "display_name", "host_label", "host_key", "status", "token_hash",
        "prev_token_hash", "prev_token_expires_ts", "token_version", "created_ts", "enrolled_ts",
        "last_seen_ts", "collector_version", "last_batch_seq"}
    assert set(table_columns(migrated, "collector_enrollments")) == {
        "id", "collector_id", "code_hash", "created_ts", "expires_ts", "used_ts", "state"}
    assert set(table_columns(migrated, "collector_audit")) == {
        "id", "ts", "collector_id", "event", "actor", "detail_code", "number"}


def test_schema_has_no_plaintext_credential_columns(migrated):
    credential_words = re.compile(r"token|secret|code|password|credential|key|passphrase|bearer",
                                  re.IGNORECASE)
    # Plain names that are not credentials: allow-listed explicitly, one by one.
    allowed = {"detail_code", "token_version", "host_key", "prev_token_expires_ts"}
    for table in TABLES:
        for column in table_columns(migrated, table):
            if column in allowed or not credential_words.search(column):
                continue
            assert column.endswith("_hash"), f"{table}.{column} looks like a plaintext credential"
    hashes = {c for t in TABLES for c in table_columns(migrated, t) if c.endswith("_hash")}
    assert hashes == {"token_hash", "prev_token_hash", "code_hash"}


def test_hash_columns_only_accept_64_lowercase_hex(migrated):
    add_collector(migrated, token_hash=HEX, prev_token_hash="b" * 64)
    for bad in ("plaintext-token", "a" * 63, "A" * 64, "g" * 64, ""):
        with pytest.raises(sqlite3.IntegrityError):
            add_collector(migrated, collector_id=cid("b"), host_label="OTHER", token_hash=bad)
        with pytest.raises(sqlite3.IntegrityError):
            add_collector(migrated, collector_id=cid("b"), host_label="OTHER", prev_token_hash=bad)


# ------------------------------- constraints --------------------------------

COLLECTOR_ALLOWED = ("pending", "enrolled_unconfirmed", "active", "disabled", "revoked")


@pytest.mark.parametrize("status", COLLECTOR_ALLOWED)
def test_every_status_is_accepted(migrated, status):
    add_collector(migrated, status=status)


@pytest.mark.parametrize("override", [
    dict(status="deleted"), dict(status=None), dict(collector_id="col_short"),
    dict(collector_id="COL_" + "a" * 26), dict(collector_id="col_" + "1" * 26),   # '1' not base32
    dict(display_name=""), dict(display_name="x" * 65), dict(host_label=""),
    dict(host_label="x" * 129), dict(host_key="WS-01"), dict(host_key=""),
    dict(host_key="different-key"), dict(host_key="ws-02"), dict(host_key="ws-01 "),
    dict(host_key=" ws-01"), dict(host_key=None),
    dict(token_version=-1), dict(collector_version="x" * 16), dict(last_batch_seq=-1),
    dict(created_ts=None),
])
def test_collector_checks_reject_bad_rows(migrated, override):
    with pytest.raises(sqlite3.IntegrityError):
        add_collector(migrated, **override)


def test_collector_defaults_and_boundaries(migrated):
    add_collector(migrated, display_name="x" * 64, host_label="H" * 128, host_key="h" * 128,
                  collector_version="1" * 15, last_batch_seq=0)
    conn = sqlite3.connect(str(migrated))
    assert conn.execute("SELECT token_version, token_hash FROM collectors").fetchone() == (0, None)
    conn.close()


def add_enrollment(path, *, state="open", used_ts=None, code_hash=HEX, collector="a"):
    execute(path, "INSERT INTO collector_enrollments (collector_id, code_hash, created_ts, "
                  "expires_ts, used_ts, state) VALUES (?,?,?,?,?,?)",
            (cid(collector), code_hash, "2026-11-10T14:00:00+00:00", "2026-11-10T14:10:00+00:00",
             used_ts, state))


@pytest.mark.parametrize("state,used_ts", [
    ("open", None), ("expired", None), ("cancelled", None), ("used", "2026-11-10T14:05:00+00:00")])
def test_enrollment_states_accepted(migrated, state, used_ts):
    add_enrollment(migrated, state=state, used_ts=used_ts)


@pytest.mark.parametrize("state,used_ts,code_hash", [
    ("bogus", None, HEX), ("used", None, HEX), ("open", "2026-11-10T14:05:00+00:00", HEX),
    ("open", None, "secret-enrollment-code"), ("open", None, "A" * 64), ("open", None, "a" * 63),
])
def test_enrollment_checks_reject_bad_rows(migrated, state, used_ts, code_hash):
    with pytest.raises(sqlite3.IntegrityError):
        add_enrollment(migrated, state=state, used_ts=used_ts, code_hash=code_hash)


def test_enrollment_code_hash_is_unique(migrated):
    add_enrollment(migrated)
    with pytest.raises(sqlite3.IntegrityError):
        add_enrollment(migrated)


def add_audit(path, **values):
    values = {"ts": "2026-11-10T14:00:00+00:00", "event": "enrolled", "actor": "cli", **values}
    execute(path, f"INSERT INTO collector_audit ({', '.join(values)}) "
                  f"VALUES ({', '.join('?' for _ in values)})", tuple(values.values()))


@pytest.mark.parametrize("event", tsql.AUDIT_EVENTS)
def test_audit_events_accepted(migrated, event):
    add_audit(migrated, event=event, collector_id=cid(), detail_code="ok_1", number=3)


@pytest.mark.parametrize("override", [
    dict(event="login"), dict(actor="admin"), dict(detail_code="Has Space"),
    dict(detail_code=""), dict(detail_code="x" * 65), dict(ts=None),
])
def test_audit_checks_reject_bad_rows(migrated, override):
    with pytest.raises(sqlite3.IntegrityError):
        add_audit(migrated, **override)


def test_audit_rows_get_increasing_ids(migrated):
    for _ in range(3):
        add_audit(migrated)
    conn = sqlite3.connect(str(migrated))
    assert [r[0] for r in conn.execute("SELECT id FROM collector_audit ORDER BY id")] == [1, 2, 3]
    conn.close()


# ------------------- collector id parity: wire model == SQL -----------------

ID_CASES = [
    ("col_" + "a" * 26, True), ("col_" + "z" * 26, True), ("col_" + "2" * 26, True),
    ("col_" + "7" * 26, True), ("col_" + "abcdefghijklmnopqrstuvwxyz"[:20] + "234567", True),
    ("col_" + "a" * 25 + "_", False), ("col_" + "a" * 13 + "_" + "a" * 12, False),   # extra underscore
    ("col__" + "a" * 25, False),
    ("col_" + "a" * 25 + "0", False), ("col_" + "a" * 25 + "1", False),
    ("col_" + "a" * 25 + "8", False), ("col_" + "a" * 25 + "9", False),
    ("col_" + "A" * 26, False), ("col_" + "a" * 25 + "Z", False), ("COL_" + "a" * 26, False),
    ("col_" + "a" * 25, False), ("col_" + "a" * 27, False), ("col_", False), ("", False),
    ("col" + "a" * 27, False), ("xyz_" + "a" * 26, False),
    ("col_" + "a" * 25 + "-", False), ("col_" + "a" * 25 + ".", False),
    ("col_" + "a" * 25 + " ", False), ("col_" + "a" * 25 + "!", False),
    ("col_" + "a" * 25 + "é", False),
]


def wire_accepts(value):
    from pydantic import TypeAdapter, ValidationError
    from app.telemetry import schema
    try:
        TypeAdapter(schema._COLLECTOR_ID).validate_python(value, strict=True)
        return True
    except ValidationError:
        return False


def sql_accepts(path, table, value):
    try:
        if table == "collectors":
            add_collector(path, collector_id=value)
        else:
            execute(path, "INSERT INTO telemetry (ts, host, event_id, collector_id) VALUES (?,?,?,?)",
                    ("2026-11-10T14:00:00+00:00", "h", 1, value))
        return True
    except sqlite3.IntegrityError:
        return False


@pytest.mark.parametrize("value,valid", ID_CASES)
def test_collector_id_check_matches_the_wire_model(migrated, value, valid):
    assert wire_accepts(value) is valid                            # the contract itself
    assert sql_accepts(migrated, "collectors", value) is valid     # collectors.collector_id
    assert sql_accepts(migrated, "telemetry", value) is valid      # telemetry.collector_id


# ------------------------- collector_audit is append-only -------------------

def test_audit_insert_is_allowed_but_update_and_delete_are_not(migrated):
    for _ in range(2):
        add_audit(migrated, collector_id=cid(), detail_code="secretish_value")
    conn = sqlite3.connect(str(migrated))
    before = conn.execute("SELECT * FROM collector_audit ORDER BY id").fetchall()
    for statement in ("UPDATE collector_audit SET actor = 'system'",
                      "UPDATE collector_audit SET detail_code = NULL WHERE id = 1",
                      "UPDATE collector_audit SET id = 99 WHERE id = 1",
                      "DELETE FROM collector_audit WHERE id = 1",
                      "DELETE FROM collector_audit"):
        with pytest.raises(sqlite3.DatabaseError) as info:
            conn.execute(statement)
        message = str(info.value)
        assert message == "collector_audit is append-only"         # fixed text only
        assert "secretish_value" not in message and cid() not in message
    conn.rollback()
    assert conn.execute("SELECT * FROM collector_audit ORDER BY id").fetchall() == before
    conn.close()


def test_audit_rows_cannot_be_overwritten_with_insert_or_replace(migrated):
    add_audit(migrated, collector_id=cid(), detail_code="original")
    for verb in ("INSERT OR REPLACE", "REPLACE", "INSERT OR IGNORE"):
        conn = sqlite3.connect(str(migrated))
        try:
            with pytest.raises(sqlite3.DatabaseError) as info:
                conn.execute(f"{verb} INTO collector_audit (id, ts, event, actor, detail_code) "
                             "VALUES (1, '2026-11-10T15:00:00+00:00', 'revoked', 'cli', 'tampered')")
            assert "original" not in str(info.value) and "tampered" not in str(info.value)
        finally:
            conn.close()
    conn = sqlite3.connect(str(migrated))
    assert conn.execute("SELECT detail_code FROM collector_audit").fetchall() == [("original",)]
    conn.close()


def test_audit_triggers_exist_with_fixed_messages(migrated):
    assert set(TRIGGER_NAMES) <= trigger_names(migrated) and len(TRIGGER_NAMES) == 3
    for _name, statement in tsql.AUDIT_TRIGGERS:
        assert statement.count("'collector_audit is append-only'") == 1
        assert "NEW." not in statement.replace("NEW.id", "") and "OLD." not in statement


def test_audit_inserts_keep_working_with_explicit_and_automatic_ids(migrated):
    add_audit(migrated)
    add_audit(migrated, id=50)
    add_audit(migrated)
    conn = sqlite3.connect(str(migrated))
    assert [r[0] for r in conn.execute("SELECT id FROM collector_audit ORDER BY id")] == [1, 50, 51]
    conn.close()


# --------------------------- one live collector per host --------------------

def test_second_live_collector_for_the_same_host_is_refused(migrated):
    add_collector(migrated, collector_id=cid("a"), host_label="WS-01", status="active")
    for status in ("pending", "enrolled_unconfirmed", "active", "disabled"):
        with pytest.raises(sqlite3.IntegrityError):
            add_collector(migrated, collector_id=cid("b"), host_label="WS-01", status=status)


@pytest.mark.parametrize("live", ["pending", "enrolled_unconfirmed", "active", "disabled"])
def test_host_label_is_reusable_only_after_revocation(migrated, live):
    add_collector(migrated, collector_id=cid("a"), status=live)
    with pytest.raises(sqlite3.IntegrityError):
        add_collector(migrated, collector_id=cid("b"))             # still owned
    execute(migrated, "UPDATE collectors SET status = 'revoked' WHERE collector_id = ?", (cid("a"),))
    add_collector(migrated, collector_id=cid("b"))                 # freed by revocation
    # several revoked rows may share a label, and a revoked row cannot be revived
    add_collector(migrated, collector_id=cid("c"), status="revoked")
    with pytest.raises(sqlite3.IntegrityError):
        execute(migrated, "UPDATE collectors SET status = 'active' WHERE collector_id = ?", (cid("a"),))


def test_host_key_must_be_the_lowercase_of_the_label(migrated):
    add_collector(migrated, collector_id=cid("a"), host_label="Ws-Lab_01", host_key="ws-lab_01")
    for bad in ("Ws-Lab_01", "WS-LAB_01", "ws-lab_02", ""):
        with pytest.raises(sqlite3.IntegrityError):
            add_collector(migrated, collector_id=cid("b"), host_label="Ws-Lab_01", host_key=bad)
    # a label that differs only by case collides on the canonical key
    with pytest.raises(sqlite3.IntegrityError):
        add_collector(migrated, collector_id=cid("c"), host_label="WS-LAB_01")


def test_attacker_chosen_keys_cannot_bypass_one_live_collector_per_host(migrated):
    add_collector(migrated, collector_id=cid("a"), host_label="WS-01", host_key="ws-01")
    for status in ("pending", "enrolled_unconfirmed", "active", "disabled"):
        with pytest.raises(sqlite3.IntegrityError):               # the reproduced bypass
            add_collector(migrated, collector_id=cid("b"), host_label="WS-01",
                          host_key="different-key", status=status)
    with pytest.raises(sqlite3.IntegrityError):                   # nor via UPDATE
        add_collector(migrated, collector_id=cid("b"), host_label="WS-02")
        execute(migrated, "UPDATE collectors SET host_label = 'WS-01' WHERE collector_id = ?", (cid("b"),))
    conn = sqlite3.connect(str(migrated))
    live = conn.execute("SELECT COUNT(*) FROM collectors WHERE host_label = 'WS-01'").fetchone()[0]
    conn.close()
    assert live == 1


def test_different_hosts_do_not_conflict(migrated):
    add_collector(migrated, collector_id=cid("a"), host_label="WS-01")
    add_collector(migrated, collector_id=cid("b"), host_label="WS-02")


def test_collector_id_is_unique(migrated):
    add_collector(migrated, host_label="WS-01")
    with pytest.raises(sqlite3.IntegrityError):
        add_collector(migrated, host_label="WS-02")


# ------------------------- preservation, reruns, interruption ---------------

def test_legacy_data_is_untouched_by_0004(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    _apply_migrations(path, MIGRATIONS[:3])
    before = {t: dump(path, t) for t in ("telemetry", "incidents", "tool_calls", "assessments")}
    columns_before = table_columns(path, "telemetry")
    init_db()
    assert {t: dump(path, t) for t in before} == before
    assert table_columns(path, "telemetry") == columns_before
    assert [r[0] for r in dump(path, "telemetry")] == [41, 97]


def test_rerun_is_a_no_op(migrated):
    first, state = snapshot(migrated), get_migration_state()
    init_db()
    init_db()
    assert snapshot(migrated) == first and get_migration_state() == state


def test_interrupted_migration_rolls_back_and_a_rerun_completes(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    _apply_migrations(path, MIGRATIONS[:3])
    before = snapshot(path)

    def interrupted(conn):                       # does ALL the real work, then dies before commit
        tm.apply_0004(conn, MigrationError)
        raise RuntimeError("simulated crash after the last statement")

    with pytest.raises(MigrationError) as info:
        _apply_migrations(path, MIGRATIONS[:3] + (Migration(4, MIGRATION_NAME, interrupted),))
    assert "rolled back" in str(info.value) and "simulated crash" not in str(info.value)
    assert snapshot(path) == before and versions(path) == [1, 2, 3]
    assert trigger_names(path) == set()          # the triggers were rolled back too
    init_db()                                    # the normal entry point finishes the job
    assert versions(path)[:4] == [1, 2, 3, 4] and set(TRIGGER_NAMES) <= trigger_names(path)
    assert set(TABLES) <= {r[1] for r in snapshot(path) if r[0] == "table"}


def test_failure_midway_leaves_no_partial_registry(tmp_path, point_at, monkeypatch):
    path = point_at(new_path(tmp_path))
    _apply_migrations(path, MIGRATIONS[:3])
    before = snapshot(path)
    original = tsql.COLLECTOR_TABLES
    statements = list(original)
    statements[2] = ("collector_audit", "CREATE TABLE collector_audit (THIS IS NOT VALID")
    monkeypatch.setattr(tsql, "COLLECTOR_TABLES", tuple(statements))
    with pytest.raises(MigrationError) as info:
        init_db()
    assert "OperationalError" in str(info.value) and "NOT VALID" not in str(info.value)
    assert snapshot(path) == before                # collectors/enrollments rolled back with it
    monkeypatch.setattr(tsql, "COLLECTOR_TABLES", original)      # fix it; db_path stays patched
    init_db()
    assert versions(path)[:4] == [1, 2, 3, 4]


TRIGGER_NAMES = [name for name, _ in tsql.AUDIT_TRIGGERS]


def trigger_names(path):
    conn = sqlite3.connect(str(path))
    try:
        return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'")}
    finally:
        conn.close()


@pytest.mark.parametrize("name", TRIGGER_NAMES)
def test_preexisting_conflicting_trigger_names_fail_clearly(tmp_path, point_at, name):
    path = point_at(new_path(tmp_path))
    _apply_migrations(path, MIGRATIONS[:3])
    run_sql(path, f"CREATE TRIGGER {name} BEFORE DELETE ON incidents BEGIN SELECT 1; END")
    before = snapshot(path)
    with pytest.raises(MigrationError) as info:
        init_db()
    assert name in str(info.value) and "rolled back" in str(info.value)
    assert snapshot(path) == before and versions(path) == [1, 2, 3]
    assert not {"collectors", "collector_audit"} & {r[1] for r in snapshot(path) if r[0] == "table"}


def test_failure_while_creating_a_trigger_rolls_back_the_whole_registry(tmp_path, point_at, monkeypatch):
    path = point_at(new_path(tmp_path))
    _apply_migrations(path, MIGRATIONS[:3])
    before = snapshot(path)
    original = tsql.AUDIT_TRIGGERS
    monkeypatch.setattr(tsql, "AUDIT_TRIGGERS",
                        original[:2] + (("tr_collector_audit_no_replace", "CREATE TRIGGER broken"),))
    with pytest.raises(MigrationError) as info:
        init_db()
    assert "rolled back" in str(info.value)
    assert snapshot(path) == before and versions(path) == [1, 2, 3]   # tables, indexes, 2 triggers undone
    monkeypatch.setattr(tsql, "AUDIT_TRIGGERS", original)
    init_db()
    assert versions(path)[:4] == [1, 2, 3, 4] and set(TRIGGER_NAMES) <= trigger_names(path)


OBJECT_NAMES = [name for name, _ in tsql.COLLECTOR_TABLES] + [name for name, _ in tsql.COLLECTOR_INDEXES]


@pytest.mark.parametrize("name", OBJECT_NAMES)
def test_preexisting_conflicting_object_names_fail_clearly(tmp_path, point_at, name):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    _apply_migrations(path, MIGRATIONS[:3])
    run_sql(path, f"CREATE TABLE {name} (junk TEXT)")
    before, rows = snapshot(path), dump(path, "telemetry")
    with pytest.raises(MigrationError) as info:
        init_db()
    message = str(info.value)
    assert name in message and "rolled back" in message and MIGRATION_NAME in message
    assert snapshot(path) == before and dump(path, "telemetry") == rows
    assert versions(path) == [1, 2, 3]                            # nothing recorded
    assert "junk" not in message


def test_conflicting_index_of_another_table_is_refused(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    _apply_migrations(path, MIGRATIONS[:3])
    run_sql(path, "CREATE INDEX ux_collectors_live_host ON incidents(rule)")
    before = snapshot(path)
    with pytest.raises(MigrationError):
        init_db()
    assert snapshot(path) == before and versions(path) == [1, 2, 3]


def test_concurrent_initialization_applies_once(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    errors, barrier = [], threading.Barrier(6)

    def worker():
        try:
            barrier.wait(timeout=10)
            init_db()
        except BaseException as exc:                              # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert errors == []
    assert versions(path) == list(range(1, len(MIGRATIONS) + 1))


def test_apply_0004_source_is_parameter_free_and_script_free():
    source = inspect.getsource(tm.apply_0004)
    assert "executescript" not in source and "journal_mode" not in source

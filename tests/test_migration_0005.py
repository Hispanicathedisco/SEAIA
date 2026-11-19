"""Migration 0005 (ingest ledgers, status, anomalies): temporary SQLite databases only."""
from __future__ import annotations

import inspect
import re
import sqlite3
import threading

import pytest

import app.telemetry.migrations as tm
import app.telemetry.sql as tsql
from app.config import settings
from app.db import (MIGRATIONS, MigrationError, _apply_migrations, current_schema_version,
                    get_migration_state, init_db)
from app.telemetry.vocab import (AnomalyKind, Channel, CoverageState, QueueState, RejectionCode,
                                 values)
from tests.test_migrations import dump, make_legacy_db, new_path, run_sql, snapshot

MIGRATION_NAME = "0005_ingest_ledgers"
HEX = "a" * 64
SYSMON = Channel.SYSMON.value
POWERSHELL = Channel.POWERSHELL.value
SECURITY = Channel.SECURITY.value
LEDGER_TABLES = ("ingest_batches", "ingest_rejections", "collector_status",
                 "collector_channel_state", "coverage_anomalies")
PRE5 = 4                                    # migrations before this one
UP_TO_0005 = MIGRATIONS[:PRE5 + 1]          # this file describes 0005: later migrations are never applied here


def init_0005():
    """``init_db()`` restricted to the migration history ending at 0005 (same path, same code)."""
    settings.db_path.parent.mkdir(parents=True, exist_ok=True)
    _apply_migrations(settings.db_path, UP_TO_0005)


@pytest.fixture
def point_at(monkeypatch):
    def _point(path):
        monkeypatch.setattr(settings, "db_path", path, raising=False)
        return path
    return _point


@pytest.fixture
def migrated(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    init_0005()
    return path


def versions(path):
    conn = sqlite3.connect(str(path))
    try:
        return [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")]
    finally:
        conn.close()


def columns(path, table):
    conn = sqlite3.connect(str(path))
    try:
        return {r[1]: r for r in conn.execute(f"PRAGMA table_info({table})")}
    finally:
        conn.close()


def objects(path, kind):
    conn = sqlite3.connect(str(path))
    try:
        return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = ?", (kind,))}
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


def insert(path, table, **values_):
    execute(path, f"INSERT INTO {table} ({', '.join(values_)}) "
                  f"VALUES ({', '.join('?' for _ in values_)})", tuple(values_.values()))


def add_collector(path, letter="a", host="ws-01"):
    insert(path, "collectors", collector_id=cid(letter), display_name="W", host_label=host,
           host_key=host.lower(), status="active", created_ts="2026-11-10T14:00:00+00:00")


def batch_values(**override):
    base = dict(collector_id=cid(), batch_id="batch-0000000001", batch_seq=1, payload_sha256=HEX,
                received_ts="2026-11-10T14:00:00Z", sent_ts="2026-11-10T14:00:00Z", event_count=3,
                accepted=1, duplicate=1, conflicting=0, rejected=1, ack_json='{"v":1}')
    base.update(override)
    return base


def add_batch(path, **override):
    insert(path, "ingest_batches", **batch_values(**override))


@pytest.fixture
def world(migrated):
    add_collector(migrated)
    add_batch(migrated)
    return migrated


# ------------------------------ registration / shape ------------------------

def test_registered_fifth_exactly_once():
    names = [(m.version, m.name) for m in MIGRATIONS]
    assert names[4] == (5, MIGRATION_NAME)
    assert sum(1 for _v, n in names if n == MIGRATION_NAME) == 1
    # The history up to and including 0005 is fixed; later migrations may only be appended after it.
    assert [n for _v, n in names[:5]] == ["0001_baseline_schema", "0002_investigation_failures",
                                          "0003_telemetry_live_columns", "0004_collectors", MIGRATION_NAME]


def test_recorded_and_all_objects_exist(migrated):
    assert versions(migrated) == [1, 2, 3, 4, 5] and current_schema_version() == 5
    tables = objects(migrated, "table")
    assert set(LEDGER_TABLES) <= tables
    assert {n for n, _ in tsql.LEDGER_INDEXES} <= objects(migrated, "index")
    assert {n for n, _ in tsql.LEDGER_TRIGGERS} <= objects(migrated, "trigger")
    assert set(tsql.LEDGER_OBJECT_NAMES) == (set(LEDGER_TABLES) | {n for n, _ in tsql.LEDGER_INDEXES}
                                             | {n for n, _ in tsql.LEDGER_TRIGGERS})


def test_exact_columns(migrated):
    assert list(columns(migrated, "ingest_batches")) == [
        "id", "collector_id", "batch_id", "batch_seq", "payload_sha256", "received_ts", "sent_ts",
        "event_count", "accepted", "duplicate", "conflicting", "rejected", "ack_json",
        "detection_state", "detection_attempts", "detection_error", "detection_next_attempt_ts",
        "detection_updated_ts", "detection_rows"]
    assert list(columns(migrated, "ingest_rejections")) == [
        "id", "batch_pk", "event_index", "outcome", "code", "channel", "source_record_id",
        "content_sha256", "created_ts"]
    assert list(columns(migrated, "collector_status")) == [
        "collector_id", "last_heartbeat_ts", "queue_state", "queue_depth_bucket",
        "auth_failures_since_success", "last_auth_failure_ts", "envelope_rejects_24h",
        "stored_batches_24h", "clock_skew_flag"]
    assert list(columns(migrated, "collector_channel_state")) == [
        "collector_id", "channel", "source", "state", "max_record_id", "oldest_record_id",
        "newest_record_id", "updated_ts"]
    assert list(columns(migrated, "coverage_anomalies")) == [
        "collector_id", "kind", "channel", "first_ts", "last_ts", "occurrences"]


def test_detection_defaults(world):
    conn = sqlite3.connect(str(world))
    row = conn.execute("SELECT detection_state, detection_attempts, detection_error, "
                       "detection_next_attempt_ts, detection_updated_ts, detection_rows "
                       "FROM ingest_batches").fetchone()
    conn.close()
    assert row == ("pending", 0, None, None, None, 0)


def test_no_pragma_or_framework_dependency_in_the_new_code():
    for source in (inspect.getsource(tm.apply_0005), inspect.getsource(tsql)):
        assert not re.search(r"pragma\s+foreign_keys", source, re.IGNORECASE)
    assert "executescript" not in inspect.getsource(tm)


# ------------------------------ ingest_batches ------------------------------

def test_batch_identity_is_unique_per_collector(world):
    with pytest.raises(sqlite3.IntegrityError):
        add_batch(world)                                           # same collector + batch_id
    with pytest.raises(sqlite3.IntegrityError):
        add_batch(world, batch_seq=2)
    add_batch(world, batch_id="batch-0000000002", batch_seq=2)
    add_collector(world, "b", "ws-02")
    add_batch(world, collector_id=cid("b"))                        # same batch_id, other collector


ACK_LIMIT = 262_144


def test_ack_json_is_bounded_in_bytes(world):
    add_batch(world, batch_id="batch-ack-exact-1", ack_json="x" * ACK_LIMIT)
    with pytest.raises(sqlite3.IntegrityError):
        add_batch(world, batch_id="batch-ack-over-01", ack_json="x" * (ACK_LIMIT + 1))
    # bytes, not characters: 131,073 two-byte characters is 262,146 bytes
    with pytest.raises(sqlite3.IntegrityError):
        add_batch(world, batch_id="batch-ack-utf8-01", ack_json="é" * 131_073)
    add_batch(world, batch_id="batch-ack-utf8-02", ack_json="é" * 131_072)
    for tiny in ("", "x"):
        with pytest.raises(sqlite3.IntegrityError):
            add_batch(world, batch_id="batch-ack-tiny-01", ack_json=tiny)


BAD_BATCH = [
    dict(collector_id="col_short"), dict(collector_id=cid() + "x"),
    dict(batch_id="short"), dict(batch_id="b" * 65), dict(batch_id="-" + "b" * 16),
    dict(batch_id="BATCH-0000000009"), dict(batch_id="batch_0000000009"),
    dict(batch_seq=-1), dict(batch_seq=2 ** 53 + 1),
    dict(payload_sha256="g" * 64), dict(payload_sha256="a" * 63), dict(payload_sha256="A" * 64),
    dict(received_ts=""), dict(received_ts="x" * 41), dict(sent_ts="x" * 41),
    dict(event_count=-1), dict(event_count=1001, accepted=1001, duplicate=0, rejected=0),
    dict(accepted=2),                                     # counts no longer sum to event_count
    dict(accepted=-1, rejected=3), dict(conflicting=1),
    dict(detection_state="done"), dict(detection_state=None),
    dict(detection_attempts=-1), dict(detection_attempts=1001),
    dict(detection_error="free text error"), dict(detection_error=""),
    dict(detection_rows=-1), dict(detection_rows=1001),
    dict(ack_json=None),
]


@pytest.mark.parametrize("override", BAD_BATCH)
def test_batch_checks_reject_bad_rows(world, override):
    override = {"batch_id": "batch-0000000009", **override}
    with pytest.raises(sqlite3.IntegrityError):
        add_batch(world, **override)


@pytest.mark.parametrize("state", ["pending", "completed", "failed"])
@pytest.mark.parametrize("error", [None, "detector_error", "persistence_error", "timeout", "unknown"])
def test_batch_accepts_documented_detection_vocabulary(world, state, error):
    add_batch(world, batch_id="batch-0000000008", detection_state=state, detection_error=error)


def test_zero_event_batch_is_valid(world):
    add_batch(world, batch_id="batch-zero-00001", event_count=0, accepted=0, duplicate=0,
              conflicting=0, rejected=0, detection_state="completed", detection_rows=0)


# ------------------------- immutable acknowledgment -------------------------

IMMUTABLE_MESSAGE = "ingest_batches acknowledgment is immutable"


@pytest.mark.parametrize("column", tsql.INGEST_BATCH_IMMUTABLE_COLUMNS)
def test_acknowledgment_and_identity_columns_cannot_be_updated(world, column):
    conn = sqlite3.connect(str(world))
    before = conn.execute("SELECT * FROM ingest_batches").fetchall()
    with pytest.raises(sqlite3.IntegrityError) as info:
        conn.execute(f"UPDATE ingest_batches SET {column} = {column}")   # even a no-op write
    assert str(info.value) == IMMUTABLE_MESSAGE
    conn.rollback()
    assert conn.execute("SELECT * FROM ingest_batches").fetchall() == before
    conn.close()


def test_ack_json_cannot_be_rewritten_to_a_different_value(world):
    conn = sqlite3.connect(str(world))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE ingest_batches SET ack_json = ? WHERE id = 1", ('{"v":1,"forged":1}',))
    conn.close()
    conn = sqlite3.connect(str(world))
    assert conn.execute("SELECT ack_json FROM ingest_batches").fetchone() == ('{"v":1}',)
    conn.close()


def test_detection_status_fields_remain_updateable(world):
    conn = sqlite3.connect(str(world))
    conn.execute("UPDATE ingest_batches SET detection_state = 'failed', detection_attempts = 2, "
                 "detection_error = 'timeout', detection_next_attempt_ts = '2026-11-10T15:00:00Z', "
                 "detection_updated_ts = '2026-11-10T14:30:00Z', detection_rows = 1 WHERE id = 1")
    conn.commit()
    row = conn.execute("SELECT detection_state, detection_attempts, detection_error, "
                       "detection_next_attempt_ts, detection_updated_ts, detection_rows, ack_json "
                       "FROM ingest_batches").fetchone()
    conn.close()
    assert row == ("failed", 2, "timeout", "2026-11-10T15:00:00Z", "2026-11-10T14:30:00Z", 1, '{"v":1}')


@pytest.mark.parametrize("verb", ["INSERT OR REPLACE", "REPLACE", "INSERT OR IGNORE"])
def test_stored_acknowledgment_cannot_be_replaced_through_insert(world, verb):
    conn = sqlite3.connect(str(world))
    cols = ("collector_id, batch_id, batch_seq, payload_sha256, received_ts, sent_ts, event_count, "
            "accepted, duplicate, conflicting, rejected, ack_json")
    marks = ", ".join("?" for _ in range(12))
    with pytest.raises(sqlite3.IntegrityError) as info:
        conn.execute(f"{verb} INTO ingest_batches ({cols}) VALUES ({marks})",
                     (cid(), "batch-0000000001", 1, HEX, "t", "t", 0, 0, 0, 0, 0, '{"forged":1}'))
    assert str(info.value) == IMMUTABLE_MESSAGE
    conn.close()
    conn = sqlite3.connect(str(world))
    assert conn.execute("SELECT ack_json FROM ingest_batches").fetchall() == [('{"v":1}',)]
    conn.close()


# ----------------------------- ingest_rejections ----------------------------

def add_rejection(path, **override):
    row = dict(batch_pk=1, event_index=0, outcome="rejected", code="field_too_long",
               channel=SYSMON, source_record_id=5, content_sha256=HEX,
               created_ts="2026-11-10T14:00:00Z")
    row.update(override)
    insert(path, "ingest_rejections", **row)


def test_rejections_hold_no_raw_telemetry_columns(migrated):
    names = list(columns(migrated, "ingest_rejections"))
    assert set(names) == {"id", "batch_pk", "event_index", "outcome", "code", "channel",
                          "source_record_id", "content_sha256", "created_ts"}
    forbidden = re.compile(r"command|script|body|payload|raw|text|message|detail|error|event_json|"
                           r"line|value|token|secret", re.IGNORECASE)
    assert not [n for n in names if forbidden.search(n)]
    for name, definition in columns(migrated, "ingest_rejections").items():
        if name in ("id", "batch_pk", "event_index", "source_record_id"):
            assert definition[2] == "INTEGER"


def test_rejection_accepts_every_closed_code_with_matching_outcome(world):
    index = 0
    for code in sorted(values(RejectionCode)):
        outcome = "conflict" if code == "event_conflict" else "rejected"
        add_rejection(world, event_index=index, outcome=outcome, code=code)
        index += 1
    add_rejection(world, event_index=index, channel=None, source_record_id=None)   # identity unknown


@pytest.mark.parametrize("override", [
    dict(outcome="accepted"), dict(outcome="duplicate"), dict(code="free text"), dict(code=""),
    dict(outcome="conflict", code="field_too_long"), dict(outcome="rejected", code="event_conflict"),
    dict(channel="Application"), dict(source_record_id=-1),
    dict(content_sha256="x" * 64), dict(content_sha256="a" * 16), dict(content_sha256=None),
    dict(event_index=-1), dict(event_index=1000), dict(batch_pk=0), dict(created_ts=""),
    dict(created_ts="x" * 41),
])
def test_rejection_checks(world, override):
    with pytest.raises(sqlite3.IntegrityError):
        add_rejection(world, **override)


def test_rejection_position_is_unique_per_batch(world):
    add_rejection(world)
    with pytest.raises(sqlite3.IntegrityError):
        add_rejection(world)
    add_rejection(world, event_index=1)


# ------------------------------ collector_status ----------------------------

def test_collector_status_defaults_and_checks(world):
    insert(world, "collector_status", collector_id=cid())
    conn = sqlite3.connect(str(world))
    assert conn.execute("SELECT queue_state, auth_failures_since_success, envelope_rejects_24h, "
                        "stored_batches_24h, clock_skew_flag, queue_depth_bucket, last_heartbeat_ts "
                        "FROM collector_status").fetchone() == ("unknown", 0, 0, 0, 0, None, None)
    conn.close()
    with pytest.raises(sqlite3.IntegrityError):                  # one row per collector
        insert(world, "collector_status", collector_id=cid())


@pytest.mark.parametrize("state", sorted(values(QueueState)))
def test_every_queue_state_is_accepted(world, state):
    insert(world, "collector_status", collector_id=cid(), queue_state=state)


@pytest.mark.parametrize("override", [
    dict(queue_state="stuck"), dict(queue_depth_bucket=5), dict(queue_depth_bucket=-1),
    dict(auth_failures_since_success=-1), dict(auth_failures_since_success=2 ** 53 + 1),
    dict(envelope_rejects_24h=-1), dict(stored_batches_24h=-1), dict(clock_skew_flag=2),
    dict(last_heartbeat_ts="x" * 41), dict(last_auth_failure_ts="x" * 41),
])
def test_collector_status_rejects_bad_values(world, override):
    with pytest.raises(sqlite3.IntegrityError):
        insert(world, "collector_status", collector_id=cid(), **override)


# -------------------------- collector_channel_state -------------------------

def add_channel(path, **override):
    row = dict(collector_id=cid(), channel=SYSMON, source="sysmon", state="ok",
               max_record_id=10, oldest_record_id=1, newest_record_id=10,
               updated_ts="2026-11-10T14:00:00Z")
    row.update(override)
    insert(path, "collector_channel_state", **row)


def test_channel_state_accepts_each_channel_with_its_source_and_every_state(world):
    add_channel(world)
    add_channel(world, channel=POWERSHELL, source="powershell")
    add_channel(world, channel=SECURITY, source="security", max_record_id=None,
                oldest_record_id=None, newest_record_id=None)
    for state in sorted(values(CoverageState)):
        execute(world, "UPDATE collector_channel_state SET state = ?", (state,))


@pytest.mark.parametrize("override", [
    dict(channel="Application"), dict(source="other"), dict(state="broken"),
    dict(source="powershell"), dict(channel=POWERSHELL),            # mismatched pairing
    dict(max_record_id=-1), dict(oldest_record_id=-1), dict(newest_record_id=-5),
    dict(oldest_record_id=11, newest_record_id=10), dict(updated_ts=""), dict(updated_ts="x" * 41),
])
def test_channel_state_rejects_bad_values(world, override):
    with pytest.raises(sqlite3.IntegrityError):
        add_channel(world, **override)


def test_channel_state_is_one_row_per_collector_and_channel(world):
    add_channel(world)
    with pytest.raises(sqlite3.IntegrityError):
        add_channel(world)
    add_collector(world, "b", "ws-02")
    add_channel(world, collector_id=cid("b"))


# ---------------------------- coverage_anomalies ----------------------------

def add_anomaly(path, **override):
    row = dict(collector_id=cid(), kind="record_id_reuse", channel=SYSMON,
               first_ts="2026-11-10T14:00:00Z", last_ts="2026-11-10T14:00:00Z")
    row.update(override)
    insert(path, "coverage_anomalies", **row)


def test_anomaly_rows_are_bounded_to_one_per_collector_kind_channel(world):
    add_anomaly(world)
    for _ in range(3):
        with pytest.raises(sqlite3.IntegrityError):
            add_anomaly(world)
    add_anomaly(world, channel=POWERSHELL)
    add_anomaly(world, channel="")                                  # collector-wide sentinel
    with pytest.raises(sqlite3.IntegrityError):
        add_anomaly(world, channel="")
    with pytest.raises(sqlite3.IntegrityError):
        add_anomaly(world, channel=None)                            # NULL would defeat the key
    # the documented upsert pattern keeps it at one row however often it runs
    for _ in range(50):
        execute(world, "INSERT INTO coverage_anomalies (collector_id, kind, channel, first_ts, "
                       "last_ts) VALUES (?,?,?,?,?) ON CONFLICT (collector_id, kind, channel) "
                       "DO UPDATE SET last_ts = excluded.last_ts, occurrences = occurrences + 1",
                (cid(), "gap_possible", SECURITY, "t1", "t2"))
    conn = sqlite3.connect(str(world))
    assert conn.execute("SELECT COUNT(*), MAX(occurrences) FROM coverage_anomalies "
                        "WHERE kind = 'gap_possible'").fetchone() == (1, 50)
    conn.close()


@pytest.mark.parametrize("kind", sorted(values(AnomalyKind)))
def test_every_documented_kind_is_accepted(world, kind):
    add_anomaly(world, kind=kind)


def test_nine_documented_kinds():
    assert sorted(values(AnomalyKind)) == sorted([
        "record_id_reuse", "channel_reset_suspected", "gap_possible", "log_cleared", "queue_full",
        "checkpoint_regression_suspected", "clock_skew", "stale_events", "future_events"])


@pytest.mark.parametrize("override", [
    dict(kind="other"), dict(kind=""), dict(channel="Application"), dict(occurrences=0),
    dict(occurrences=-1), dict(occurrences=2 ** 53 + 1), dict(first_ts=""), dict(last_ts="x" * 41),
])
def test_anomaly_rejects_bad_values(world, override):
    with pytest.raises(sqlite3.IntegrityError):
        add_anomaly(world, **override)


# --------------------- foreign-key-like integrity (no pragma) ---------------

def test_the_foreign_key_pragma_is_not_relied_on(migrated):
    conn = sqlite3.connect(str(migrated))
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 0
    conn.close()


MISSING_PARENT = [
    ("ingest_batches", lambda p: add_batch(p, collector_id=cid("z"))),
    ("collector_status", lambda p: insert(p, "collector_status", collector_id=cid("z"))),
    ("collector_channel_state", lambda p: add_channel(p, collector_id=cid("z"))),
    ("coverage_anomalies", lambda p: add_anomaly(p, collector_id=cid("z"))),
    ("ingest_rejections", lambda p: add_rejection(p, batch_pk=999)),
]


@pytest.mark.parametrize("table,action", MISSING_PARENT, ids=[t for t, _ in MISSING_PARENT])
def test_children_cannot_point_at_missing_parents(world, table, action):
    with pytest.raises(sqlite3.IntegrityError) as info:
        action(world)
    assert str(info.value) == "referenced row does not exist"
    assert cid("z") not in str(info.value)


@pytest.mark.parametrize("verb", ["INSERT OR REPLACE", "INSERT OR IGNORE", "REPLACE"])
def test_conflict_clauses_do_not_bypass_the_parent_check(world, verb):
    conn = sqlite3.connect(str(world))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(f"{verb} INTO collector_status (collector_id) VALUES (?)", (cid("z"),))
    conn.close()


def test_children_cannot_be_re_pointed_at_missing_parents(world):
    insert(world, "collector_status", collector_id=cid())
    add_rejection(world)
    for sql_text, params in (
            ("UPDATE collector_status SET collector_id = ?", (cid("z"),)),
            ("UPDATE ingest_batches SET collector_id = ?", (cid("z"),)),
            ("UPDATE ingest_rejections SET batch_pk = ?", (999,))):
        conn = sqlite3.connect(str(world))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(sql_text, params)
        conn.close()


def test_a_referenced_collector_can_be_neither_deleted_nor_re_keyed(world):
    for sql_text in ("DELETE FROM collectors", "UPDATE collectors SET collector_id = 'col_" + "b" * 26 + "'"):
        conn = sqlite3.connect(str(world))
        with pytest.raises(sqlite3.IntegrityError) as info:
            conn.execute(sql_text)
        assert str(info.value) in ("row is still referenced", "collector_id is immutable")
        conn.close()
    conn = sqlite3.connect(str(world))
    assert conn.execute("SELECT COUNT(*) FROM collectors").fetchone() == (1,)
    conn.close()


def test_an_unreferenced_collector_can_still_be_deleted_and_other_updates_work(migrated):
    add_collector(migrated, "c", "ws-03")
    execute(migrated, "UPDATE collectors SET display_name = 'renamed', status = 'disabled'")
    execute(migrated, "UPDATE collectors SET collector_id = collector_id")        # unchanged key
    execute(migrated, "DELETE FROM collectors")


def test_a_batch_with_rejections_cannot_be_deleted(world):
    add_rejection(world)
    conn = sqlite3.connect(str(world))
    with pytest.raises(sqlite3.IntegrityError) as info:
        conn.execute("DELETE FROM ingest_batches")
    assert str(info.value) == "row is still referenced"
    conn.close()


# ------------------------------------ indexes -------------------------------

def plan(path, sql_text):
    conn = sqlite3.connect(str(path))
    try:
        return " ".join(r[3] for r in conn.execute("EXPLAIN QUERY PLAN " + sql_text))
    finally:
        conn.close()


def test_documented_indexes_exist_with_the_documented_shape(migrated):
    conn = sqlite3.connect(str(migrated))
    sql = dict(conn.execute("SELECT name, sql FROM sqlite_master WHERE type = 'index'").fetchall())
    conn.close()
    assert re.search(r"ON ingest_batches\(detection_state, id\) WHERE detection_state <> 'completed'",
                     sql["ix_ib_detection_open"])
    assert "ON ingest_batches(collector_id, id DESC)" in sql["ix_ib_collector_recent"]


def test_pending_detection_lookup_uses_the_partial_index(world):
    # SQLite only uses a partial index when the query's WHERE implies the index's own
    # WHERE, so the work-finding query must be spelled `detection_state <> 'completed'`.
    text = plan(world, "SELECT id FROM ingest_batches WHERE detection_state <> 'completed'")
    assert "ix_ib_detection_open" in text, text


def test_boundary_ids_are_accepted(world):
    big = 2 ** 63 - 1
    add_rejection(world, source_record_id=big)
    add_channel(world, max_record_id=big, oldest_record_id=0, newest_record_id=big)


def test_collector_history_lookup_uses_the_history_index(world):
    text = plan(world, "SELECT id FROM ingest_batches WHERE collector_id = 'x' ORDER BY id DESC")
    assert "ix_ib_collector_recent" in text


def test_completed_batches_are_not_in_the_partial_index(world):
    add_batch(world, batch_id="batch-0000000003", detection_state="completed")
    # a query for completed rows cannot use an index that excludes them
    assert "ix_ib_detection_open" not in plan(
        world, "SELECT id FROM ingest_batches WHERE detection_state = 'completed' ORDER BY id")


# --------------------------- conflicts and interruption ---------------------

TABLE_NAMES = list(LEDGER_TABLES)
INDEX_NAMES = [n for n, _ in tsql.LEDGER_INDEXES]
TRIGGER_NAMES = [n for n, _ in tsql.LEDGER_TRIGGERS]


def upto4(path, with_rows=True):
    make_legacy_db(path, with_rows=with_rows)
    _apply_migrations(path, MIGRATIONS[:PRE5])


@pytest.mark.parametrize("name", TABLE_NAMES + INDEX_NAMES)
def test_preexisting_table_or_index_name_conflicts_fail_clearly_and_atomically(tmp_path, point_at, name):
    path = point_at(new_path(tmp_path))
    upto4(path)
    run_sql(path, f"CREATE TABLE {name} (junk TEXT)")
    before, rows = snapshot(path), dump(path, "telemetry")
    with pytest.raises(MigrationError) as info:
        init_0005()
    message = str(info.value)
    assert name in message and MIGRATION_NAME in message and "rolled back" in message
    assert "junk" not in message
    assert snapshot(path) == before and dump(path, "telemetry") == rows
    assert versions(path) == [1, 2, 3, 4]


@pytest.mark.parametrize("name", TRIGGER_NAMES)
def test_preexisting_trigger_name_conflicts_fail_clearly_and_atomically(tmp_path, point_at, name):
    path = point_at(new_path(tmp_path))
    upto4(path)
    run_sql(path, f"CREATE TRIGGER {name} BEFORE DELETE ON incidents BEGIN SELECT 1; END")
    before = snapshot(path)
    with pytest.raises(MigrationError) as info:
        init_0005()
    assert name in str(info.value) and "rolled back" in str(info.value)
    assert snapshot(path) == before and versions(path) == [1, 2, 3, 4]
    assert not set(LEDGER_TABLES) & objects(path, "table")


def test_conflicting_view_name_is_also_refused(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    upto4(path)
    run_sql(path, "CREATE VIEW ingest_batches AS SELECT 1 AS x")
    with pytest.raises(MigrationError):
        init_0005()
    assert versions(path) == [1, 2, 3, 4]


@pytest.mark.parametrize("broken", ["table", "index", "trigger"])
def test_interruption_rolls_back_every_task_7_object_and_a_rerun_completes(
        tmp_path, point_at, monkeypatch, broken):
    path = point_at(new_path(tmp_path))
    upto4(path)
    before = snapshot(path)
    patch = {"table": "LEDGER_TABLES", "index": "LEDGER_INDEXES", "trigger": "LEDGER_TRIGGERS"}[broken]
    original = getattr(tsql, patch)
    monkeypatch.setattr(tsql, patch, original[:-1] + ((original[-1][0], "CREATE BROKEN NONSENSE"),))
    with pytest.raises(MigrationError) as info:
        init_0005()
    assert "rolled back" in str(info.value) and "NONSENSE" not in str(info.value)
    assert snapshot(path) == before and versions(path) == [1, 2, 3, 4]
    assert not set(LEDGER_TABLES) & objects(path, "table")
    assert not set(INDEX_NAMES) & objects(path, "index")
    assert not set(TRIGGER_NAMES) & objects(path, "trigger")
    monkeypatch.setattr(tsql, patch, original)
    init_0005()
    assert versions(path) == [1, 2, 3, 4, 5] and set(TRIGGER_NAMES) <= objects(path, "trigger")


def test_crash_after_the_last_statement_but_before_commit_rolls_back(tmp_path, point_at):
    from app.db import Migration
    path = point_at(new_path(tmp_path))
    upto4(path)
    before = snapshot(path)

    def crashing(conn):
        tm.apply_0005(conn, MigrationError)
        raise RuntimeError("simulated crash")

    with pytest.raises(MigrationError):
        _apply_migrations(path, MIGRATIONS[:PRE5] + (Migration(5, MIGRATION_NAME, crashing),))
    assert snapshot(path) == before and versions(path) == [1, 2, 3, 4]
    init_0005()
    assert versions(path) == [1, 2, 3, 4, 5]


def test_migration_requires_the_collector_registry(tmp_path):
    from app.db import Migration
    path = new_path(tmp_path)
    _apply_migrations(path, MIGRATIONS[:3])
    skip_0004 = (MIGRATIONS[0], MIGRATIONS[1], MIGRATIONS[2],
                 Migration(4, "0004_collectors", lambda conn: None),
                 Migration(5, MIGRATION_NAME, MIGRATIONS[4].apply))
    with pytest.raises(MigrationError) as info:
        _apply_migrations(path, skip_0004)
    assert "registry is missing" in str(info.value) and versions(path) == [1, 2, 3, 4]


# ------------------------------ upgrade paths -------------------------------

def test_upgrade_from_version_2_preserves_legacy_data(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    _apply_migrations(path, MIGRATIONS[:2])
    before = {t: dump(path, t) for t in ("telemetry", "incidents", "tool_calls", "assessments")}
    init_0005()
    assert versions(path) == [1, 2, 3, 4, 5]
    assert {t: dump(path, t) for t in before} == before
    assert set(LEDGER_TABLES) <= objects(path, "table")


def test_upgrade_from_version_4_preserves_registry_and_telemetry(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    upto4(path)
    add_collector(path)
    insert(path, "collector_audit", ts="2026-11-10T14:00:00Z", event="enrolled", actor="cli")
    insert(path, "telemetry", ts="2026-11-10T14:00:00+00:00", host="ws-01", event_id=7,
           collector_id=cid(), ingest_source="collector")
    before = {t: dump(path, t) for t in ("telemetry", "collectors", "collector_audit", "incidents")}
    init_0005()
    assert versions(path) == [1, 2, 3, 4, 5]
    assert {t: dump(path, t) for t in before} == before
    assert objects(path, "trigger") >= set(TRIGGER_NAMES)
    add_batch(path)                                               # the registry row is usable at once


def test_upgrade_from_a_raw_baseline_database_and_from_nothing(tmp_path, point_at):
    for name, legacy in (("legacy.db", True), ("fresh.db", False)):
        path = point_at(new_path(tmp_path, name))
        if legacy:
            make_legacy_db(path)
        init_0005()
        assert versions(path) == [1, 2, 3, 4, 5]
        assert current_schema_version() == 5


# ----------------- older code, idempotence, concurrency ---------------------

@pytest.mark.parametrize("known", range(1, 5))
def test_older_migration_lists_refuse_a_version_5_database(tmp_path, known):
    path = new_path(tmp_path)
    _apply_migrations(path, UP_TO_0005)
    before, state = snapshot(path), dump(path, "schema_migrations")
    with pytest.raises(MigrationError) as info:
        _apply_migrations(path, MIGRATIONS[:known])
    assert "newer than this application" in str(info.value)
    assert snapshot(path) == before and dump(path, "schema_migrations") == state


def test_init_db_is_idempotent(migrated):
    first, state = snapshot(migrated), get_migration_state()
    for _ in range(3):
        init_0005()
    assert snapshot(migrated) == first and get_migration_state() == state


def test_concurrent_initialization_applies_exactly_once(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    _apply_migrations(path, MIGRATIONS[:PRE5])
    errors, barrier = [], threading.Barrier(6)

    def worker():
        try:
            barrier.wait(timeout=10)
            init_0005()
        except BaseException as exc:                                # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert errors == [] and versions(path) == [1, 2, 3, 4, 5]
    assert len(objects(path, "trigger") & set(TRIGGER_NAMES)) == len(TRIGGER_NAMES)

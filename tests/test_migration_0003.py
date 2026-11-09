"""Migration 0003 (live telemetry columns): isolated temporary SQLite databases only."""
from __future__ import annotations

import inspect
import pathlib
import re
import sqlite3
import subprocess
import sys
import threading
from datetime import datetime, timezone

import pytest

import app.db as db
import app.telemetry.migrations as tm
import app.telemetry.sql as tsql
from app.config import settings
from app.db import MIGRATIONS, MigrationError, _apply_migrations, current_schema_version, init_db
from app.telemetry.schema import FIELD_SPECS
from tests.test_migrations import (ORIGINAL_TELEMETRY_COLUMNS, dump, make_legacy_db,
                                   new_path, run_sql, snapshot)

MIGRATION_NAME = "0003_telemetry_live_columns"
CHANNEL = next(spec for spec in FIELD_SPECS if spec.name == "channel").values[0]
COLLECTOR = "col_" + "a" * 26                    # 30 chars, base32 alphabet
SHA = "a" * 64


@pytest.fixture
def point_at(monkeypatch):
    def _point(path):
        monkeypatch.setattr(settings, "db_path", path, raising=False)
        return path
    return _point


def migrate_to(path, version):
    _apply_migrations(path, MIGRATIONS[:version])


def versions(path):
    conn = sqlite3.connect(str(path))
    try:
        return [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")]
    finally:
        conn.close()


def columns(path):
    conn = sqlite3.connect(str(path))
    try:
        return {r[1]: r for r in conn.execute("PRAGMA table_info(telemetry)")}
    finally:
        conn.close()


def epoch(text):
    """Whole-second epoch in microseconds, integer arithmetic (the reference)."""
    delta = datetime.fromisoformat(text) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86_400 + delta.seconds) * 1_000_000


def insert_legacy(path, rows):
    conn = sqlite3.connect(str(path))
    try:
        conn.executemany("INSERT INTO telemetry (ts, host, event_id) VALUES (?, ?, ?)", rows)
        conn.commit()
    finally:
        conn.close()


@pytest.fixture
def migrated(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    init_db()
    return path


def insert_event(path, **values):
    values.setdefault("ts", "2026-11-10T14:03:00+00:00")
    values.setdefault("host", "H1")
    values.setdefault("event_id", 1)
    names = ", ".join(values)
    marks = ", ".join("?" for _ in values)
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(f"INSERT INTO telemetry ({names}) VALUES ({marks})", tuple(values.values()))
        conn.commit()
    finally:
        conn.close()


# ------------------------------ registration --------------------------------

def test_migration_is_registered_third_and_recorded(migrated):
    assert (3, MIGRATION_NAME) in [(m.version, m.name) for m in MIGRATIONS]
    assert current_schema_version() >= 3 and 3 in versions(migrated)


def test_new_columns_exist_with_expected_defaults(migrated):
    cols = columns(migrated)
    assert tuple(cols)[:len(ORIGINAL_TELEMETRY_COLUMNS)] == ORIGINAL_TELEMETRY_COLUMNS
    assert set(tsql.TELEMETRY_NEW_COLUMN_NAMES) <= set(cols)
    assert len(tsql.TELEMETRY_NEW_COLUMN_NAMES) == len(set(tsql.TELEMETRY_NEW_COLUMN_NAMES))
    for name in tsql.TELEMETRY_NEW_COLUMN_NAMES:
        _cid, _n, _type, notnull, default, _pk = cols[name]
        if name == "ingest_source":
            assert notnull == 1 and default == "'upload'"
        else:
            assert notnull == 0 and default is None, name        # everything else is nullable
    # hash columns carry the design's renamed names; no plaintext-named duplicates
    assert {"hash_sha256", "hash_md5", "hash_imphash"} <= set(cols)
    assert not {"sha256", "md5", "imphash"} & set(cols)


def test_original_column_definitions_are_unchanged(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    migrate_to(path, 2)
    before = list(columns(path).values())
    init_db()
    after = columns(path)
    for row in before:
        assert after[row[1]] == row


# ----------------------------- legacy preservation --------------------------

def test_legacy_rows_ids_and_original_columns_survive(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    before = dump(path, "telemetry")
    init_db()
    assert dump(path, "telemetry") == before
    assert [r[0] for r in before] == [41, 97]
    for table in ("incidents", "tool_calls", "assessments"):
        assert dump(path, table)                                  # legacy rows still present
    conn = sqlite3.connect(str(path))
    conn.execute("INSERT INTO telemetry (ts, host, event_id) VALUES ('2026-11-10T14:05:00+00:00','h',1)")
    new_id = conn.execute("SELECT MAX(id) FROM telemetry").fetchone()[0]
    conn.close()
    assert new_id == 98                                           # AUTOINCREMENT continues


def test_existing_queries_still_work(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    init_db()
    rows = db.get_events_by_ids([41, 97])                         # the existing SELECT * query
    assert [r["id"] for r in rows] == [41, 97]
    for row in rows:                                              # original keys keep their values
        assert set(ORIGINAL_TELEMETRY_COLUMNS) <= set(row)
        assert row["ingest_source"] == "upload" and row["collector_id"] is None
    assert [tuple(r[c] for c in ORIGINAL_TELEMETRY_COLUMNS) for r in rows] == dump(path, "telemetry")


def test_raw_legacy_insert_still_works_and_defaults(migrated):
    insert_event(migrated)                                        # only ts/host/event_id
    conn = sqlite3.connect(str(migrated))
    row = conn.execute("SELECT ingest_source, collector_id, ts_epoch_us, ts_zone, source_record_id "
                       "FROM telemetry").fetchone()
    conn.close()
    assert row == ("upload", None, None, None, None)


# ------------------------------- back-fill ----------------------------------

BACKFILL_CASES = [
    ("2026-11-10T14:03:00+00:00", epoch("2026-11-10T14:03:00+00:00"), "aware"),
    ("2026-11-10T14:03:00Z", epoch("2026-11-10T14:03:00+00:00"), "aware"),
    ("2026-11-10T16:03:00+02:00", epoch("2026-11-10T14:03:00+00:00"), "aware"),
    ("2026-11-10T14:03:00.123456+00:00", epoch("2026-11-10T14:03:00+00:00") + 123456, "aware"),
    ("2026-11-10T14:03:00", None, "naive"),
    ("2026-11-10T14:03:00.5", None, "naive"),
    ("yesterday", None, "unparseable"),
    ("", None, "unparseable"),
    ("2026-13-45T00:00:00Z", None, "unparseable"),
    # the permissive legacy parser accepts what the strict live parser rejects:
    ("2026-11-10 14:03:00+00:00", epoch("2026-11-10T14:03:00+00:00"), "aware"),   # space separator
    ("2026-11-10 14:03:00", None, "naive"),
    ("2026-11-10", None, "naive"),                                                 # date only
    (" 2026-11-10T14:03:00Z", None, "unparseable"),
    ("2026-11-10T14:03:00+00:00" + "x" * 20, None, "unparseable"),
    ("2026-11-10T14:03:00+00:00" + "x" * 40, None, "unparseable"),     # longer than 40
]


def test_backfill_classifies_every_legacy_timestamp_shape(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path, with_rows=False)
    insert_legacy(path, [(ts, "h", n) for n, (ts, _e, _z) in enumerate(BACKFILL_CASES)])
    before = dump(path, "telemetry")
    init_db()
    conn = sqlite3.connect(str(path))
    rows = conn.execute("SELECT ts, ts_epoch_us, ts_zone FROM telemetry ORDER BY id").fetchall()
    conn.close()
    assert rows == list(BACKFILL_CASES)                          # original ts text never rewritten
    assert dump(path, "telemetry") == before


def test_legacy_parser_is_permissive_while_the_live_parser_stays_strict():
    from app.telemetry.normalize import NormalizationError, normalize_timestamp
    for legacy_only in ("2026-11-10 14:03:00+00:00", "2026-11-10 14:03:00+02:00"):
        assert tm.classify_legacy_timestamp(legacy_only)[1] == "aware"
        with pytest.raises(NormalizationError):
            normalize_timestamp(legacy_only)                      # live collectors must not send these
    assert "normalize" not in inspect.getsource(tm.classify_legacy_timestamp)
    assert "fromisoformat" in inspect.getsource(tm.classify_legacy_timestamp)


def test_backfill_epoch_is_exact_integer_arithmetic():
    day = lambda y, m, d: (datetime(y, m, d) - datetime(1970, 1, 1)).days   # noqa: E731
    cases = {
        "2999-12-31T23:59:59.999999+00:00": (day(2999, 12, 31) * 86_400 + 86_399) * 10**6 + 999_999,
        "1970-01-01T00:00:00.000001+00:00": 1,
        "1969-12-31T23:59:59.999999+00:00": -1,
        "1969-12-31T23:59:59+00:00": -1_000_000,
        "2026-11-10T16:03:00.000001+02:00": epoch("2026-11-10T14:03:00+00:00") + 1,
        "0001-01-01T00:00:00+00:00": (datetime(1, 1, 1) - datetime(1970, 1, 1)).days * 86_400 * 10**6,
    }
    for text, expected in cases.items():
        assert tm.classify_legacy_timestamp(text) == (expected, "aware"), text
    # extreme offsets near the datetime range limits never raise out of the migration
    for extreme in ("0001-01-01T00:00:00+23:59", "9999-12-31T23:59:59.999999-23:59"):
        assert tm.classify_legacy_timestamp(extreme)[1] in ("aware", "unparseable")


@pytest.mark.parametrize("value", [None, 5, 1.5, b"2026-11-10T14:03:00Z", ["x"]])
def test_non_text_values_are_unparseable(value):
    assert tm.classify_legacy_timestamp(value) == (None, "unparseable")


def test_backfill_spans_multiple_batches(tmp_path, point_at, monkeypatch):
    monkeypatch.setattr(tm, "BACKFILL_BATCH_SIZE", 3)
    path = point_at(new_path(tmp_path))
    make_legacy_db(path, with_rows=False)
    insert_legacy(path, [(f"2026-11-10T14:03:{n:02d}+00:00", "h", n) for n in range(10)])
    init_db()
    conn = sqlite3.connect(str(path))
    got = [r[0] for r in conn.execute("SELECT ts_epoch_us FROM telemetry ORDER BY id")]
    conn.close()
    base = epoch("2026-11-10T14:03:00+00:00")
    assert got == [base + n * 1_000_000 for n in range(10)]


# --------------------------------- cap --------------------------------------

def fill(path, count):
    conn = sqlite3.connect(str(path))
    conn.execute(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?) "
        "INSERT INTO telemetry (ts, host, event_id) "
        "SELECT '2026-11-10T14:03:00+00:00', 'h', i FROM n", (count,))
    conn.commit()
    conn.close()


def test_cap_is_the_approved_value():
    assert tsql.BACKFILL_ROW_CAP == 500_000 and tm.BACKFILL_ROW_CAP == 500_000


def test_one_row_over_the_cap_refuses_before_any_change(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path, with_rows=False)
    fill(path, 500_001)
    migrate_to(path, 2)
    before = snapshot(path)
    with pytest.raises(MigrationError) as info:
        init_db()
    message = str(info.value)
    assert "offline migration procedure" in message and MIGRATION_NAME in message
    assert "500000" in message and "2026-11-10" not in message   # no row contents leak
    assert snapshot(path) == before                              # no partial migration
    assert versions(path) == [1, 2]                              # no migration record


def test_exactly_at_the_cap_migrates(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path, with_rows=False)
    fill(path, 500_000)
    init_db()
    conn = sqlite3.connect(str(path))
    counts = conn.execute("SELECT COUNT(*), SUM(ts_zone = 'aware'), SUM(ts_epoch_us IS NOT NULL) "
                          "FROM telemetry").fetchone()
    conn.close()
    assert counts == (500_000, 500_000, 500_000)
    assert 3 in versions(path)


def test_cap_refusal_with_small_patched_cap_and_retry(tmp_path, point_at, monkeypatch):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)                                         # 2 legacy rows
    migrate_to(path, 2)
    before = snapshot(path)
    monkeypatch.setattr(tm, "BACKFILL_ROW_CAP", 1)
    with pytest.raises(MigrationError):
        init_db()
    assert snapshot(path) == before and versions(path) == [1, 2]
    monkeypatch.setattr(tm, "BACKFILL_ROW_CAP", 2)
    init_db()
    assert 3 in versions(path)


# ---------------------- conflicts and injected failures ---------------------

def test_conflicting_index_name_rolls_back_everything(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    migrate_to(path, 2)
    run_sql(path, "CREATE TABLE ix_tel_host_epoch (x INTEGER)")     # same name, other type
    before, rows = snapshot(path), dump(path, "telemetry")
    with pytest.raises(MigrationError) as info:
        init_db()
    assert "ix_tel_host_epoch" in str(info.value) and "rolled back" in str(info.value)
    assert snapshot(path) == before and dump(path, "telemetry") == rows
    assert versions(path) == [1, 2]
    assert "ts_epoch_us" not in columns(path)


@pytest.mark.parametrize("name", tsql.TELEMETRY_INDEX_NAMES)
def test_every_index_name_conflict_is_detected(tmp_path, point_at, name):
    path = point_at(new_path(tmp_path))
    migrate_to(path, 2)
    run_sql(path, f"CREATE INDEX {name} ON incidents(rule)")
    before = snapshot(path)
    with pytest.raises(MigrationError):
        init_db()
    assert snapshot(path) == before and versions(path) == [1, 2]


def test_preexisting_new_column_name_is_refused_unchanged(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    migrate_to(path, 2)
    run_sql(path, "ALTER TABLE telemetry ADD COLUMN process_guid TEXT")
    before = snapshot(path)
    with pytest.raises(MigrationError) as info:
        init_db()
    assert "process_guid" in str(info.value)
    assert snapshot(path) == before and versions(path) == [1, 2]


def test_injected_mid_backfill_failure_rolls_back_and_a_retry_succeeds(tmp_path, point_at, monkeypatch):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path, with_rows=False)
    insert_legacy(path, [(f"2026-11-10T14:03:{n:02d}+00:00", "SECRET-HOST", n) for n in range(7)])
    migrate_to(path, 2)
    before, rows = snapshot(path), dump(path, "telemetry")
    monkeypatch.setattr(tm, "BACKFILL_BATCH_SIZE", 2)
    real, calls = tm.classify_legacy_timestamp, {"n": 0}

    def flaky(value):
        calls["n"] += 1
        if calls["n"] == 5:                                       # third batch: columns + 4 rows done
            raise RuntimeError("SENTINEL-ROW-CONTENT 2026-11-10T14:03:04+00:00")
        return real(value)

    monkeypatch.setattr(tm, "classify_legacy_timestamp", flaky)
    with pytest.raises(MigrationError) as info:
        init_db()
    message = str(info.value)
    assert MIGRATION_NAME in message and "rolled back" in message and "RuntimeError" in message
    assert "SENTINEL" not in message and "SECRET-HOST" not in message
    assert snapshot(path) == before                              # columns and indexes rolled back
    assert dump(path, "telemetry") == rows and versions(path) == [1, 2]

    monkeypatch.setattr(tm, "classify_legacy_timestamp", real)
    init_db()
    conn = sqlite3.connect(str(path))
    assert conn.execute("SELECT COUNT(*) FROM telemetry WHERE ts_zone = 'aware'").fetchone()[0] == 7
    conn.close()
    assert 3 in versions(path)


# ---------------------------- idempotence / concurrency ---------------------

def test_rerun_is_a_no_op(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    init_db()
    first, state = snapshot(path), db.get_migration_state()
    init_db()
    init_db()
    assert snapshot(path) == first and db.get_migration_state() == state


def test_concurrent_initialization_applies_the_migration_exactly_once(tmp_path, point_at):
    path = point_at(new_path(tmp_path))
    make_legacy_db(path)
    migrate_to(path, 2)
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
    assert versions(path).count(3) == 1 and versions(path) == list(range(1, len(MIGRATIONS) + 1))
    assert [r[0] for r in dump(path, "telemetry")] == [41, 97]


# ------------------------------ constraints ---------------------------------

def test_partial_unique_identity_does_not_constrain_legacy_rows(migrated):
    for _ in range(3):                                           # identical legacy rows are fine
        insert_event(migrated)
    for _ in range(2):                                           # NULL record id / NULL collector too
        insert_event(migrated, collector_id=COLLECTOR, channel=CHANNEL, ts_epoch_us=5)


def test_collector_identity_is_unique_per_epoch(migrated):
    identity = dict(collector_id=COLLECTOR, channel=CHANNEL, source_record_id=10, ts_epoch_us=7)
    insert_event(migrated, **identity)
    with pytest.raises(sqlite3.IntegrityError):
        insert_event(migrated, **identity)
    insert_event(migrated, **{**identity, "ts_epoch_us": 8})      # different epoch
    insert_event(migrated, **{**identity, "source_record_id": 11})
    insert_event(migrated, **{**identity, "collector_id": "col_" + "b" * 26})


BAD_VALUES = [
    ("ts_zone", "local"), ("ingest_source", "other"), ("ingest_source", None),
    ("collector_id", "col_short"), ("collector_id", "COL_" + "a" * 26),
    ("collector_id", "col_" + "A" * 26), ("ingest_batch_pk", 0),
    ("collector_id", "col_" + "a" * 25 + "_"), ("collector_id", "col_" + "a" * 25 + "1"),
    ("event_sha256", "A" * 64), ("event_sha256", "a" * 63), ("process_guid", "x" * 35),
    ("hash_sha256", "g" * 64), ("hash_md5", "a" * 31), ("signature_status", "bogus"),
    ("src_port", 70000), ("src_port", -1), ("channel", "bogus"), ("protocol", "bogus"),
    ("script_text_truncated", 2), ("provider", "x" * 129), ("script_text", "x" * 4097),
    ("source_record_id", -1),
]


@pytest.mark.parametrize("column,value", BAD_VALUES)
def test_check_constraints_reject_out_of_contract_values(migrated, column, value):
    with pytest.raises(sqlite3.IntegrityError):
        insert_event(migrated, **{column: value})


GOOD_VALUES = [
    ("ts_zone", "naive"), ("ingest_source", "collector"), ("collector_id", COLLECTOR),
    ("event_sha256", SHA), ("hash_md5", "b" * 32), ("src_port", 65535), ("channel", CHANNEL),
    ("provider", "x" * 128), ("script_text_truncated", 1), ("source_record_id", 0),
]


@pytest.mark.parametrize("column,value", GOOD_VALUES)
def test_check_constraints_accept_in_contract_values(migrated, column, value):
    insert_event(migrated, **{column: value})


# ------------------------------ query plans ---------------------------------

def plan(path, sql_text, params=()):
    conn = sqlite3.connect(str(path))
    try:
        return " ".join(r[3] for r in conn.execute("EXPLAIN QUERY PLAN " + sql_text, params))
    finally:
        conn.close()


@pytest.mark.parametrize("index,query", [
    ("ix_tel_host_epoch",
     "SELECT id FROM telemetry INDEXED BY ix_tel_host_epoch WHERE host = 'h' AND ts_epoch_us >= 1"),
    ("ix_tel_host_guid",
     "SELECT id FROM telemetry WHERE host = 'h' AND process_guid = 'g' AND process_guid IS NOT NULL"),
    ("ix_tel_host_pid_epoch",
     "SELECT id FROM telemetry INDEXED BY ix_tel_host_pid_epoch "
     "WHERE host = 'h' AND pid = 1 AND ts_epoch_us >= 1"),
    ("ix_tel_parent_guid",
     "SELECT id FROM telemetry WHERE host = 'h' AND parent_process_guid = 'g'"),
    ("ix_tel_target_guid",
     "SELECT id FROM telemetry WHERE host = 'h' AND target_process_guid = 'g'"),
    ("ix_tel_batch", "SELECT id FROM telemetry WHERE ingest_batch_pk = 3"),
    ("ix_tel_collector_record",
     "SELECT id FROM telemetry WHERE collector_id = 'c' AND channel = 'x' AND source_record_id = 3"),
])
def test_new_indexes_are_used_by_their_queries(migrated, index, query):
    text = plan(migrated, query)
    assert index in text or (index == "ix_tel_collector_record" and "ux_tel_event_identity" in text), text


def test_legacy_indexes_are_untouched_and_still_used(migrated):
    assert "ix_tel_host_ts" in plan(migrated, "SELECT id FROM telemetry WHERE host = 'h' AND ts >= 'a'")


def test_all_eight_new_indexes_exist(migrated):
    conn = sqlite3.connect(str(migrated))
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    conn.close()
    assert set(tsql.TELEMETRY_INDEX_NAMES) <= names and len(tsql.TELEMETRY_INDEX_NAMES) == 8


# --------------------------------- hygiene ----------------------------------

def test_migration_modules_are_import_safe_and_script_free():
    for module in (tm, tsql):
        source = inspect.getsource(module)
        for banned in ("executescript", "journal_mode", "import socket", "import urllib",
                       "import requests", "import httpx", "fastapi"):
            assert banned not in source, (module.__name__, banned)
        assert not re.search(r"\bwal\b", source, re.IGNORECASE), module.__name__
    # importing them in a fresh interpreter pulls in no web framework, LLM client or network module
    probe = ("import sys, app.telemetry.migrations, app.telemetry.sql; "
             "print(sorted(m for m in ('fastapi', 'starlette', 'httpx', 'requests', 'openai', "
             "'socket', 'urllib.request') if m in sys.modules))")
    root = pathlib.Path(__file__).resolve().parent.parent
    out = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True,
                         cwd=str(root), timeout=60)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "[]", out.stdout


def test_no_value_is_interpolated_into_sql_by_the_backfill():
    source = inspect.getsource(tm._backfill_timestamps)
    assert "executemany" in source and "?" in source and "f\"" not in source and "f'" not in source

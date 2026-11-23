"""Durable detection ledger and reconciliation (PM1 Task 11, design 7).

Isolated temporary SQLite databases only (the ``temp_db`` fixture)."""
from __future__ import annotations

import inspect
import itertools
import json
import pathlib
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest

import app.db as db_module
import app.telemetry.detection_ledger as ledger
from app.config import settings
from app.detection import detect
from app.telemetry.detection_ledger import (DetectionError, DetectionOutcome, LedgerError, Status,
                                            attempt_after_ingest, backoff_seconds, reconcile,
                                            reset_failed, run_detection)
from app.telemetry.ingest import ingest_batch
from tests.test_telemetry_ingest import NOW, add_collector, body, raw_ev, who

T0 = datetime(2026, 11, 10, 15, 0, 0, tzinfo=timezone.utc)
HOSTILE = "x'); DROP TABLE incidents; -- <script>alert(1)</script> IGNORE PREVIOUS INSTRUCTIONS"
ROOT = pathlib.Path(__file__).resolve().parent.parent
POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


def ts(moment):
    return moment.isoformat(timespec="microseconds")


def r1(rid, pid=4412, **extra):
    return raw_ev(rid, image_path=POWERSHELL, pid=pid, command_line="powershell.exe -enc AAAA", **extra)


def proc_cmd(rid, pid):
    return raw_ev(rid, pid=pid)


def net(rid, pid, image=True, dest="203.0.113.7", **extra):
    event = raw_ev(rid, source_event_id=3, event_type="network", direction="outbound", protocol="tcp",
                   dest_ip=dest, dest_port=443, pid=pid, **extra)
    if not image:
        del event["image_path"]                                    # no process name on the row
    return event


def failed_logon(rid, seconds=0, source=None, username="MALWARE\\student"):
    return raw_ev(
        rid,
        ts=(datetime(2026, 11, 10, 14, 0, 0, tzinfo=timezone.utc)
            + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z"),
        channel="Security",
        source_event_id=4625,
        event_type="authentication",
        image_path=None,
        pid=None,
        command_line=None,
        auth_result="failure",
        src_ip=source,
        user=username,
        logon_type=3,
    )


@pytest.fixture
def conn(temp_db):
    connection = sqlite3.connect(str(settings.db_path), isolation_level=None, timeout=5)
    connection.row_factory = sqlite3.Row
    yield connection
    connection.close()


@pytest.fixture
def world(conn):
    add_collector(conn)
    return conn


_counter = itertools.count(1)


def store(conn, events, n=None):
    """Commit a batch through the real ingest service (state: pending / completed)."""
    n = n or next(_counter) + 1000
    return ingest_batch(conn, who(), body(events, batch_id=f"batch-{n:010d}", seq=n), NOW)


def scalar(conn, sql, params=()):
    return conn.execute(sql, params).fetchone()[0]


def ledger_row(conn, pk):
    cursor = conn.execute("SELECT * FROM ingest_batches WHERE id = ?", (pk,))
    return dict(zip([d[0] for d in cursor.description], cursor.fetchone()))


def incidents(conn):
    return [(r["rule"], r["host"], r["pid"]) for r in conn.execute(
        "SELECT rule, host, pid FROM incidents ORDER BY id")]


def boom(rows):
    raise RuntimeError(HOSTILE)


def fail_once(conn, pk, at=T0, **kw):
    return run_detection(conn, pk, at, detector=boom, **kw)


# ------------------------- create_incident_if_new_tx ------------------------

def test_tx_variant_creates_and_deduplicates_like_the_original(world):
    world.execute("BEGIN IMMEDIATE")
    first = db_module.create_incident_if_new_tx(world, "R1", "H", 7, "t", "high", [1, 2],
                                                created_ts="2026-11-10T15:00:00+00:00")
    again = db_module.create_incident_if_new_tx(
        world, "R1", "H", 7, "t2", "low", [9],
        created_ts="2026-11-10T16:00:00+00:00")
    other = db_module.create_incident_if_new_tx(world, "R1", "H", 8, "t", "high", [3])
    world.execute("COMMIT")
    assert isinstance(first, int) and again is None and other > first      # (a skipped duplicate may burn an id)
    row = world.execute("SELECT * FROM incidents WHERE id = ?", (first,)).fetchone()
    assert (row["status"], row["title"], row["event_ids"], row["created_ts"],
            row["last_triggered_ts"]) == (
        "open", "t", "[1, 2, 9]", "2026-11-10T15:00:00+00:00",
        "2026-11-10T16:00:00+00:00")
    assert scalar(world, "SELECT COUNT(*) FROM incidents") == 2


def test_original_create_incident_if_new_merges_later_evidence(temp_db):
    first = temp_db.create_incident_if_new("R2", "H", 5, "title", "medium", [4])
    assert isinstance(first, int)
    assert temp_db.create_incident_if_new("R2", "H", 5, "other", "high", [9]) is None
    row = temp_db.get_incident(first)
    assert row["title"] == "title" and row["event_ids"] == "[4, 9]" and row["status"] == "open"


def test_reopened_incident_moves_to_the_top_without_changing_creation_time(temp_db):
    with temp_db.connect() as conn:
        first = temp_db.create_incident_if_new_tx(
            conn, "R3", "H", None, "first", "high", [1],
            created_ts="2026-11-10T10:00:00+00:00")
        second = temp_db.create_incident_if_new_tx(
            conn, "R2", "H", 7, "second", "medium", [2],
            created_ts="2026-11-10T11:00:00+00:00")
    assert [row["id"] for row in temp_db.list_incidents()] == [second, first]

    with temp_db.connect() as conn:
        assert temp_db.create_incident_if_new_tx(
            conn, "R3", "H", None, "duplicate", "high", [3],
            created_ts="2026-11-10T12:00:00+00:00") is None

    rows = temp_db.list_incidents()
    assert [row["id"] for row in rows] == [first, second]
    assert rows[0]["created_ts"] == "2026-11-10T10:00:00+00:00"
    assert rows[0]["last_triggered_ts"] == "2026-11-10T12:00:00+00:00"


def test_incident_evidence_is_bounded_to_the_newest_unique_ids(temp_db):
    limit = temp_db.MAX_INCIDENT_EVENT_IDS
    first = temp_db.create_incident_if_new("R3", "H", None, "title", "high",
                                           list(range(1, limit + 101)))
    row = temp_db.get_incident(first)
    assert json.loads(row["event_ids"]) == list(range(101, limit + 101))
    assert temp_db.create_incident_if_new("R3", "H", None, "duplicate", "high",
                                          list(range(limit + 50, limit + 151))) is None
    merged = json.loads(temp_db.get_incident(first)["event_ids"])
    assert len(merged) == limit and merged[-1] == limit + 150
    assert merged == sorted(set(merged))


def test_tx_variant_never_begins_commits_or_rolls_back(world):
    import ast
    tree = ast.parse(inspect.getsource(db_module.create_incident_if_new_tx))
    function = tree.body[0]
    function.body = function.body[1:]                         # drop the docstring: check the CODE
    code = ast.unparse(function)
    for forbidden in (".commit(", ".rollback(", "BEGIN", "COMMIT", "ROLLBACK", "SAVEPOINT", "connect(",
                      "executescript"):
        assert forbidden not in code, forbidden
    # behavior: its rows follow the CALLER's transaction
    world.execute("BEGIN")
    db_module.create_incident_if_new_tx(world, "R1", "H", 1, "t", "high", [1])
    assert world.in_transaction
    world.execute("ROLLBACK")
    assert scalar(world, "SELECT COUNT(*) FROM incidents") == 0
    world.execute("BEGIN")
    db_module.create_incident_if_new_tx(world, "R1", "H", 1, "t", "high", [1])
    assert db_module.create_incident_if_new_tx(world, "R1", "H", 1, "t", "high", [1]) is None
    assert world.in_transaction                           # a duplicate does not poison the transaction
    db_module.create_incident_if_new_tx(world, "R1", "H", 2, "t", "high", [1])
    world.execute("COMMIT")
    assert scalar(world, "SELECT COUNT(*) FROM incidents") == 2


def test_tx_variant_on_a_default_isolation_connection_leaves_the_commit_to_the_caller(world):
    other = sqlite3.connect(str(settings.db_path))
    db_module.create_incident_if_new_tx(other, "R1", "H", 1, "t", "high", [1])
    assert scalar(world, "SELECT COUNT(*) FROM incidents") == 0
    other.rollback()
    other.close()
    assert scalar(world, "SELECT COUNT(*) FROM incidents") == 0


def test_tx_variant_does_not_mistake_other_integrity_errors_for_duplicates(world):
    notnull = [r[1] for r in world.execute("PRAGMA table_info(incidents)")
               if r[3] and r[1] in ("rule", "host", "title", "severity")]
    assert notnull
    args = {"rule": "R", "host": "H", "title": "t", "severity": "high"}
    args[notnull[0]] = None
    with pytest.raises(sqlite3.IntegrityError):
        db_module.create_incident_if_new_tx(world, args["rule"], args["host"], 1, args["title"],
                                            args["severity"], [1])


def test_both_variants_deduplicate_host_level_rules_with_null_pid(world, temp_db):
    first = temp_db.create_incident_if_new("R", "H", None, "t", "high", [])
    assert first is not None
    assert temp_db.create_incident_if_new("R", "H", None, "other", "low", [9]) is None
    world.execute("BEGIN IMMEDIATE")
    tx_first = db_module.create_incident_if_new_tx(world, "R", "H2", None, "t", "high", [])
    tx_again = db_module.create_incident_if_new_tx(world, "R", "H2", None, "other", "low", [9])
    world.execute("COMMIT")
    assert tx_first is not None and tx_again is None


# ------------------------------ success path --------------------------------

def test_pending_batch_completes_and_creates_exactly_the_expected_incidents(world):
    result = store(world, [r1(1), proc_cmd(2, 200), net(3, 200), raw_ev(4, pid=900, image_path="C:\\x\\notepad.exe")])
    assert result.detection_state.value == "pending"
    outcome = run_detection(world, result.batch_pk, T0)
    assert outcome == DetectionOutcome(result.batch_pk, Status.COMPLETED, 2, 0, 1, None, None, "completed")
    assert sorted(incidents(world)) == sorted([("R1_encoded_powershell", "WIN11-LAB", 4412),
                                               ("R2_suspicious_process_outbound", "WIN11-LAB", 200)])
    row = ledger_row(world, result.batch_pk)
    assert (row["detection_state"], row["detection_attempts"], row["detection_error"],
            row["detection_next_attempt_ts"], row["detection_rows"]) == ("completed", 1, None, None, 4)
    assert row["detection_updated_ts"] == ts(T0)
    ids_in_batch = {r[0] for r in world.execute("SELECT id FROM telemetry WHERE ingest_batch_pk = ?",
                                                (result.batch_pk,))}
    for incident in world.execute("SELECT event_ids, created_ts, status FROM incidents"):
        assert set(__import__("json").loads(incident["event_ids"])) <= ids_in_batch
        assert (incident["created_ts"], incident["status"]) == (ts(T0), "open")


def test_the_detector_gets_exactly_the_rows_detect_expects_and_only_this_batch(world, temp_db):
    other = store(world, [r1(10, pid=111)])
    db_module.insert_events([{"timestamp": "2026-11-10T14:00:00+00:00", "host": "WIN11-LAB",
                              "event_id": 1, "process": "powershell.exe", "pid": 4412,
                              "command_line": "powershell.exe -enc AAAA"}])        # a legacy upload row
    mine = store(world, [r1(1), proc_cmd(2, 200)])
    seen = []

    def spy(rows):
        seen.append(rows)
        return detect(rows)

    run_detection(world, mine.batch_pk, T0, detector=spy)
    (rows,) = seen
    expected = [r for r in db_module.get_events_by_ids(
        [x[0] for x in world.execute("SELECT id FROM telemetry WHERE ingest_batch_pk = ?", (mine.batch_pk,))])]
    assert sorted(rows, key=lambda r: r["id"]) == sorted(expected, key=lambda r: r["id"])
    assert [r["id"] for r in rows] == sorted(r["id"] for r in rows)                 # deterministic order
    assert all(isinstance(r, dict) for r in rows) and {r["ingest_batch_pk"] for r in rows} == {mine.batch_pk}
    assert other.batch_pk != mine.batch_pk and len(rows) == 2
    assert incidents(world) == [("R1_encoded_powershell", "WIN11-LAB", 4412)]       # not the other batch's 111


def test_incident_creation_and_the_state_change_commit_together(world):
    pk = store(world, [r1(1)]).batch_pk
    other = sqlite3.connect(str(settings.db_path), isolation_level=None)
    seen = {}

    def hook(c):
        seen["inside"] = (scalar(c, "SELECT COUNT(*) FROM incidents"),
                          scalar(c, "SELECT detection_state FROM ingest_batches WHERE id = ?", (pk,)))
        seen["elsewhere"] = (scalar(other, "SELECT COUNT(*) FROM incidents"),
                             scalar(other, "SELECT detection_state FROM ingest_batches WHERE id = ?", (pk,)))

    statements = []
    world.set_trace_callback(statements.append)
    run_detection(world, pk, T0, before_commit=hook)
    world.set_trace_callback(None)
    assert seen["inside"] == (1, "completed") and seen["elsewhere"] == (0, "pending")
    assert (scalar(other, "SELECT COUNT(*) FROM incidents"),
            scalar(other, "SELECT detection_state FROM ingest_batches WHERE id = ?", (pk,))) == (1, "completed")
    upper = [s.strip().upper() for s in statements]
    assert upper.count("BEGIN IMMEDIATE") == 1 and upper.count("COMMIT") == 1 and "ROLLBACK" not in upper
    other.close()


def test_a_batch_with_no_findings_still_completes(world):
    pk = store(world, [raw_ev(1, pid=5, image_path="C:\\x\\notepad.exe")]).batch_pk
    outcome = run_detection(world, pk, T0)
    assert outcome.status is Status.COMPLETED and (outcome.incidents_created, outcome.incidents_existing) == (0, 0)
    assert incidents(world) == []


def test_repeated_failed_logons_create_one_host_level_incident_through_real_ingest(world):
    first = store(world, [failed_logon(rid, seconds=(rid - 1) * 30) for rid in range(1, 6)])
    outcome = run_detection(world, first.batch_pk, T0)
    assert (outcome.status, outcome.incidents_created, outcome.incidents_existing) == (
        Status.COMPLETED, 1, 0)

    incident = world.execute(
        "SELECT rule, host, pid, severity, event_ids FROM incidents"
    ).fetchone()
    assert (incident["rule"], incident["host"], incident["pid"], incident["severity"]) == (
        "R3_repeated_logon_failures", "WIN11-LAB", None, "high")
    assert len(__import__("json").loads(incident["event_ids"])) == 5

    second = store(world, [failed_logon(rid, seconds=(rid - 6) * 30)
                           for rid in range(6, 11)])
    replay = run_detection(world, second.batch_pk, T0 + timedelta(minutes=1))
    assert (replay.status, replay.incidents_created, replay.incidents_existing) == (
        Status.COMPLETED, 0, 1)
    assert scalar(world, "SELECT COUNT(*) FROM incidents") == 1


# --------------------------- detector failure path --------------------------

def test_detector_exception_is_recorded_as_failed_with_one_attempt_and_backoff(world):
    pk = store(world, [r1(1)]).batch_pk
    outcome = fail_once(world, pk)
    assert outcome.status is Status.FAILED and outcome.error_code == "detector_error"
    assert outcome.attempts == 1 and outcome.next_attempt_ts == ts(T0 + timedelta(seconds=60))
    row = ledger_row(world, pk)
    assert (row["detection_state"], row["detection_attempts"], row["detection_error"],
            row["detection_next_attempt_ts"], row["detection_updated_ts"]) == (
        "failed", 1, "detector_error", ts(T0 + timedelta(seconds=60)), ts(T0))
    assert incidents(world) == []
    assert HOSTILE not in repr(outcome) and HOSTILE not in str(row)


@pytest.mark.parametrize("exc,code", [(TimeoutError("slow"), "timeout"), (ValueError("x"), "detector_error"),
                                      (KeyError("k"), "detector_error"), (RuntimeError(HOSTILE), "detector_error")])
def test_error_codes_for_detector_exceptions(world, exc, code):
    pk = store(world, [r1(1)]).batch_pk

    def raising(rows):
        raise exc

    assert run_detection(world, pk, T0, detector=raising).error_code == code
    assert ledger_row(world, pk)["detection_error"] == code


@pytest.mark.parametrize("bad", [None, "text", {"a": 1}, [None], [{"rule": "R"}],
                                 [{"rule": "R", "host": "H", "title": "t", "severity": "s", "pid": "1",
                                   "event_ids": []}],
                                 [{"rule": "R", "host": "H", "title": "t", "severity": "s", "pid": 1,
                                   "event_ids": ["x"]}],
                                 [{"rule": "R", "host": "H", "title": "t", "severity": "s", "pid": 1,
                                   "event_ids": [1]}] * 50])
def test_a_malformed_detector_result_is_a_detector_error_and_writes_no_incident(world, bad):
    pk = store(world, [r1(1)]).batch_pk
    assert run_detection(world, pk, T0, detector=lambda rows: bad).error_code == "detector_error"
    assert incidents(world) == []


def test_unknown_is_used_for_unexpected_non_detector_non_sqlite_failures(world, monkeypatch):
    pk = store(world, [r1(1)]).batch_pk

    def broken(cursor):
        raise RuntimeError(HOSTILE)

    monkeypatch.setattr(ledger, "_row_dicts", broken)
    outcome = run_detection(world, pk, T0)
    assert outcome.error_code == "unknown" and ledger_row(world, pk)["detection_error"] == "unknown"


def test_the_error_vocabulary_is_closed():
    assert {e.value for e in DetectionError} == {"detector_error", "persistence_error", "timeout", "unknown"}


# ------------------------------ persistence failures ------------------------

def test_an_incident_persistence_failure_rolls_everything_back_and_never_marks_completion(world, monkeypatch):
    pk = store(world, [r1(1), proc_cmd(2, 200), net(3, 200)]).batch_pk
    real = db_module.create_incident_if_new_tx
    calls = []

    def second_fails(conn, *args, **kwargs):
        calls.append(1)
        if len(calls) == 2:
            raise sqlite3.OperationalError("disk I/O error " + HOSTILE)
        return real(conn, *args, **kwargs)

    monkeypatch.setattr(ledger, "create_incident_if_new_tx", second_fails)
    outcome = run_detection(world, pk, T0)
    assert len(calls) == 2                                           # one incident really was written first
    assert outcome.status is Status.FAILED and outcome.error_code == "persistence_error"
    assert incidents(world) == []                                    # ... and rolled back
    row = ledger_row(world, pk)
    assert (row["detection_state"], row["detection_attempts"], row["detection_error"]) == (
        "failed", 1, "persistence_error")
    assert HOSTILE not in str(row) and HOSTILE not in repr(outcome)


def test_a_state_update_failure_rolls_back_the_incidents(world, monkeypatch):
    pk = store(world, [r1(1)]).batch_pk
    monkeypatch.setattr(ledger, "_COMPLETE_SQL", "UPDATE no_such_table SET x = 1")
    outcome = run_detection(world, pk, T0)
    assert outcome.error_code == "persistence_error" and incidents(world) == []
    assert ledger_row(world, pk)["detection_state"] == "failed"


def test_a_state_update_that_changes_no_row_is_a_failure_not_a_completion(world, monkeypatch):
    pk = store(world, [r1(1)]).batch_pk
    monkeypatch.setattr(ledger, "_COMPLETE_SQL", "UPDATE ingest_batches SET detection_rows = 0 WHERE id = -1")
    outcome = run_detection(world, pk, T0)
    assert outcome.status is Status.FAILED and incidents(world) == []
    assert ledger_row(world, pk)["detection_state"] == "failed"


def test_a_crash_immediately_before_commit_rolls_back_incidents_and_state(world):
    pk = store(world, [r1(1), proc_cmd(2, 200), net(3, 200)]).batch_pk
    seen = {}

    def crash(c):
        seen["incidents"] = scalar(c, "SELECT COUNT(*) FROM incidents")
        raise RuntimeError("SECRET " + HOSTILE)

    outcome = run_detection(world, pk, T0, before_commit=crash)
    assert seen["incidents"] == 2                                     # the work really was in flight
    assert outcome.status is Status.FAILED and outcome.error_code == "persistence_error"
    assert incidents(world) == [] and ledger_row(world, pk)["detection_state"] == "failed"
    assert not world.in_transaction


def test_if_even_the_failure_cannot_be_recorded_the_durable_state_is_unchanged(world, monkeypatch):
    pk = store(world, [r1(1)]).batch_pk
    before = ledger_row(world, pk)
    monkeypatch.setattr(ledger, "_FAIL_SQL", "UPDATE no_such_table SET x = 1")
    outcome = fail_once(world, pk)
    assert outcome.status is Status.UNRECORDED and outcome.error_code == "detector_error"
    assert ledger_row(world, pk) == before and ledger_row(world, pk)["detection_state"] == "pending"
    assert not world.in_transaction
    monkeypatch.undo()
    assert reconcile(world, T0).completed == 1                        # still pending, so still recoverable


def test_database_busy_is_reported_and_counts_as_no_attempt(temp_db):
    path = str(settings.db_path)
    setup = sqlite3.connect(path, isolation_level=None)
    add_collector(setup)
    pk = store(setup, [r1(1)]).batch_pk
    quick = sqlite3.connect(path, isolation_level=None, timeout=0.05)
    holder = sqlite3.connect(path, isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    try:
        outcome = run_detection(quick, pk, T0)
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    assert outcome.status is Status.BUSY and not quick.in_transaction
    assert ledger_row(setup, pk)["detection_attempts"] == 0 and ledger_row(setup, pk)["detection_state"] == "pending"
    assert run_detection(quick, pk, T0).status is Status.COMPLETED
    quick.close()
    setup.close()


# ----------------------- retry, idempotency, backoff, cap -------------------

def test_retry_succeeds_without_duplicating_incidents(world):
    pk = store(world, [r1(1), proc_cmd(2, 200), net(3, 200)]).batch_pk
    fail_once(world, pk)
    assert incidents(world) == []
    early = reconcile(world, T0 + timedelta(seconds=59))
    assert early.selected == 0                                         # not retry-ready yet
    report = reconcile(world, T0 + timedelta(seconds=60))
    assert (report.selected, report.completed, report.incidents_created) == (1, 1, 2)
    row = ledger_row(world, pk)
    assert (row["detection_state"], row["detection_attempts"], row["detection_error"],
            row["detection_next_attempt_ts"]) == ("completed", 2, None, None)
    assert len(incidents(world)) == 2
    assert reconcile(world, T0 + timedelta(days=1)).selected == 0
    assert len(incidents(world)) == 2


def test_existing_incidents_are_counted_as_already_existing_not_as_failures(world):
    db_module.create_incident_if_new("R1_encoded_powershell", "WIN11-LAB", 4412, "pre-existing", "high", [999])
    pk = store(world, [r1(1)]).batch_pk
    outcome = run_detection(world, pk, T0)
    assert (outcome.status, outcome.incidents_created, outcome.incidents_existing) == (Status.COMPLETED, 0, 1)
    assert scalar(world, "SELECT COUNT(*) FROM incidents") == 1
    assert scalar(world, "SELECT title FROM incidents") == "pre-existing"


@pytest.mark.parametrize("attempts,seconds", [(1, 60), (2, 120), (3, 240), (4, 480), (5, 960), (6, 1920),
                                              (7, 3600), (8, 3600), (20, 3600), (1000, 3600)])
def test_backoff_pins_attempts_as_the_newly_recorded_count(attempts, seconds):
    assert backoff_seconds(attempts) == seconds == min(2 ** attempts * 30, 3600)


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "1", None])
def test_backoff_rejects_invalid_attempt_numbers(bad):
    with pytest.raises(ValueError):
        backoff_seconds(bad)


def test_recorded_delays_follow_the_pinned_sequence(world):
    pk = store(world, [r1(1)]).batch_pk
    now, delays = T0, []
    for _ in range(8):
        outcome = fail_once(world, pk, now, max_attempts=20)
        delays.append((outcome.attempts, (datetime.fromisoformat(outcome.next_attempt_ts) - now).total_seconds()))
        now = datetime.fromisoformat(outcome.next_attempt_ts)
    assert delays == [(1, 60), (2, 120), (3, 240), (4, 480), (5, 960), (6, 1920), (7, 3600), (8, 3600)]


def test_retry_readiness_boundary_is_inclusive(world):
    pk = store(world, [r1(1)]).batch_pk
    outcome = fail_once(world, pk)
    due = datetime.fromisoformat(outcome.next_attempt_ts)
    assert reconcile(world, due - timedelta(microseconds=1)).selected == 0
    assert run_detection(world, pk, due - timedelta(microseconds=1)).status is Status.SKIPPED
    assert reconcile(world, due).completed == 1


def test_attempt_cap_stops_automatic_retries_and_stays_visible(world):
    pk = store(world, [r1(1)]).batch_pk
    now = T0
    for expected in (1, 2):
        outcome = fail_once(world, pk, now, max_attempts=3)
        assert outcome.attempts == expected and outcome.next_attempt_ts is not None
        now = datetime.fromisoformat(outcome.next_attempt_ts)
    capped = fail_once(world, pk, now, max_attempts=3)
    assert capped.attempts == 3 and capped.next_attempt_ts is None and capped.status is Status.FAILED
    frozen = ledger_row(world, pk)
    assert frozen["detection_state"] == "failed" and frozen["detection_next_attempt_ts"] is None
    far = now + timedelta(days=30)
    assert reconcile(world, far, max_attempts=3).selected == 0
    assert run_detection(world, pk, far, max_attempts=3).status is Status.SKIPPED
    assert attempt_after_ingest(world, type("R", (), {"batch_pk": pk, "replay": False})(), far,
                                max_attempts=3).status is Status.SKIPPED
    assert ledger_row(world, pk) == frozen                              # visible and unchanged
    assert incidents(world) == []


def test_reset_returns_only_capped_failures_to_pending(world):
    capped = store(world, [r1(1)]).batch_pk
    waiting = store(world, [r1(2, pid=5555)]).batch_pk
    done = store(world, [r1(3, pid=6666)]).batch_pk
    run_detection(world, done, T0)
    at = T0
    for _ in range(3):                                         # each retry waits for its backoff
        outcome = fail_once(world, capped, at, max_attempts=3)
        at = datetime.fromisoformat(outcome.next_attempt_ts) if outcome.next_attempt_ts else at
    assert ledger_row(world, capped)["detection_attempts"] == 3
    fail_once(world, waiting, T0, max_attempts=3)
    done_before, waiting_before = ledger_row(world, done), ledger_row(world, waiting)
    assert reset_failed(world, T0 + timedelta(hours=1), max_attempts=3) == 1
    row = ledger_row(world, capped)
    assert (row["detection_state"], row["detection_attempts"], row["detection_error"],
            row["detection_next_attempt_ts"]) == ("pending", 0, None, None)
    assert ledger_row(world, done) == done_before and ledger_row(world, waiting) == waiting_before
    assert reset_failed(world, T0 + timedelta(hours=1), max_attempts=3) == 0       # idempotent
    # the reset batch AND the still-retrying one (its 60 s backoff has elapsed) are now eligible
    assert reconcile(world, T0 + timedelta(hours=1), max_attempts=3).completed == 2
    assert ledger_row(world, capped)["detection_state"] == "completed"
    assert ledger_row(world, waiting)["detection_state"] == "completed"
    assert ledger_row(world, done) == done_before


# -------------------------------- reconcile ---------------------------------

def test_limit_and_deterministic_ascending_order(world):
    pks = [store(world, [r1(i, pid=7000 + i)]).batch_pk for i in range(1, 6)]
    order = []

    def spy(rows):
        order.append(rows[0]["ingest_batch_pk"])
        return detect(rows)

    first = reconcile(world, T0, limit=2, detector=spy)
    assert (first.selected, first.completed) == (2, 2) and order == pks[:2]
    second = reconcile(world, T0, limit=2, detector=spy)
    assert order == pks[:4] and second.completed == 2
    third = reconcile(world, T0, limit=2, detector=spy)
    assert order == pks and third.selected == 1
    assert reconcile(world, T0).selected == 0


@pytest.mark.parametrize("bad", [0, -1, 101, True, 1.5, None, "5"])
def test_limit_must_be_between_1_and_100(world, bad):
    with pytest.raises(ValueError):
        reconcile(world, T0, limit=bad)
    with pytest.raises(ValueError):
        reset_failed(world, T0, limit=bad)


def test_the_default_and_maximum_limit_is_100(world):
    assert ledger.RECONCILE_DEFAULT_LIMIT == ledger.RECONCILE_MAX_LIMIT == 100
    reconcile(world, T0, limit=100)


def test_failures_do_not_stop_the_run_and_order_is_stable(world):
    pks = [store(world, [r1(i, pid=7100 + i)]).batch_pk for i in range(1, 5)]

    def flaky(rows):
        if rows[0]["ingest_batch_pk"] in (pks[1], pks[3]):
            raise RuntimeError(HOSTILE)
        return detect(rows)

    report = reconcile(world, T0, detector=flaky)
    assert (report.selected, report.completed, report.failed) == (4, 2, 2)
    states = [ledger_row(world, pk)["detection_state"] for pk in pks]
    assert states == ["completed", "failed", "completed", "failed"]
    again = reconcile(world, T0, detector=flaky)                         # failures are not yet due
    assert again.selected == 0


def test_time_budget_stops_between_batches(world):
    pks = [store(world, [r1(i, pid=7200 + i)]).batch_pk for i in range(1, 6)]
    ticks = itertools.count()
    report = reconcile(world, T0, time_budget_seconds=2.5, clock=lambda: float(next(ticks)))
    # clock: 0 at start, then 1, 2 (processed) and 3 (>= 2.5: stop)
    assert report.completed == 2 and report.stopped_by_budget and report.selected == 5
    assert [ledger_row(world, pk)["detection_state"] for pk in pks] == ["completed"] * 2 + ["pending"] * 3
    resumed = reconcile(world, T0)
    assert resumed.completed == 3 and not resumed.stopped_by_budget


def test_a_generous_budget_changes_nothing_and_invalid_budgets_are_refused(world):
    store(world, [r1(1)])
    assert reconcile(world, T0, time_budget_seconds=3600).completed == 1
    for bad in (0, -1, float("nan")):
        with pytest.raises(ValueError):
            reconcile(world, T0, time_budget_seconds=bad)


def test_repeated_reconciliation_is_idempotent(world):
    store(world, [r1(1), proc_cmd(2, 200), net(3, 200)])
    store(world, [r1(4, pid=8001)])
    first = reconcile(world, T0)
    assert (first.completed, first.incidents_created) == (2, 3)
    snapshot = ([tuple(r) for r in world.execute("SELECT * FROM ingest_batches ORDER BY id")],
                [tuple(r) for r in world.execute("SELECT * FROM incidents ORDER BY id")])
    for later in range(1, 4):
        report = reconcile(world, T0 + timedelta(hours=later))
        assert (report.selected, report.completed, report.incidents_created) == (0, 0, 0)
    assert ([tuple(r) for r in world.execute("SELECT * FROM ingest_batches ORDER BY id")],
            [tuple(r) for r in world.execute("SELECT * FROM incidents ORDER BY id")]) == snapshot


def test_the_selection_query_uses_the_partial_detection_index(world):
    plan = " ".join(r[3] for r in world.execute("EXPLAIN QUERY PLAN " + ledger._ELIGIBLE_SQL,
                                                 (5, ledger._ts(T0), 100)))
    assert "ix_ib_detection_open" in plan, plan


def test_the_ledger_refuses_to_run_inside_a_callers_transaction(world):
    pk = store(world, [r1(1)]).batch_pk
    world.execute("BEGIN")
    for call in (lambda: run_detection(world, pk, T0), lambda: reconcile(world, T0),
                 lambda: reset_failed(world, T0)):
        with pytest.raises(LedgerError):
            call()
    assert world.in_transaction
    world.execute("ROLLBACK")


def test_now_must_be_an_aware_datetime(world):
    pk = store(world, [r1(1)]).batch_pk
    for bad in (datetime(2026, 11, 10, 15, 0, 0), "2026-11-10T15:00:00Z", None, 5):
        with pytest.raises(ValueError):
            run_detection(world, pk, bad)
    assert run_detection(world, pk, lambda: T0).status is Status.COMPLETED      # a clock callable works


def test_missing_batches_are_reported_not_invented(world):
    assert run_detection(world, 424242, T0).status is Status.MISSING
    with pytest.raises(ValueError):
        run_detection(world, 0, T0)


# ----------------------- inline attempt and crash recovery ------------------

def test_inline_attempt_completes_without_touching_the_stored_ack(world):
    result = store(world, [r1(1)])
    ack_before = world.execute("SELECT ack_json, accepted, event_count FROM ingest_batches").fetchone()
    outcome = attempt_after_ingest(world, result, T0)
    assert outcome.status is Status.COMPLETED and incidents(world) == [("R1_encoded_powershell", "WIN11-LAB", 4412)]
    ack_after = world.execute("SELECT ack_json, accepted, event_count FROM ingest_batches").fetchone()
    assert tuple(ack_after) == tuple(ack_before) and ack_after["ack_json"].encode() == result.ack_bytes


def test_a_detection_failure_does_not_turn_storage_success_into_ingest_failure(world):
    result = store(world, [r1(1)])
    outcome = attempt_after_ingest(world, result, T0, detector=boom)
    assert outcome.status is Status.FAILED and outcome.error_code == "detector_error"
    assert scalar(world, "SELECT COUNT(*) FROM telemetry") == 1                  # evidence stays committed
    assert world.execute("SELECT ack_json FROM ingest_batches").fetchone()[0].encode() == result.ack_bytes
    assert ledger_row(world, result.batch_pk)["detection_state"] == "failed"


def test_inline_attempt_never_raises(world, monkeypatch):
    result = store(world, [r1(1)])
    world.execute("BEGIN")                                                       # caller misuse
    assert attempt_after_ingest(world, result, T0).status is Status.UNRECORDED
    world.execute("ROLLBACK")
    assert attempt_after_ingest(world, result, "not a datetime").status is Status.UNRECORDED
    assert attempt_after_ingest(world, object(), T0).status is Status.UNRECORDED
    assert ledger_row(world, result.batch_pk)["detection_state"] == "pending"


def test_a_replay_makes_no_inline_attempt(world):
    raw = body([r1(1)], batch_id="batch-0000000777", seq=7)
    first = ingest_batch(world, who(), raw, NOW)
    replay = ingest_batch(world, who(), raw, NOW)
    assert replay.replay
    spy_calls = []
    outcome = attempt_after_ingest(world, replay, T0, detector=lambda rows: spy_calls.append(1) or [])
    assert outcome.status is Status.SKIPPED and spy_calls == []
    assert ledger_row(world, first.batch_pk)["detection_state"] == "pending"
    assert reconcile(world, T0).completed == 1                                   # reconciliation owns it


def test_a_crash_between_commit_and_the_inline_attempt_leaves_pending_and_reconcile_completes_it(world):
    result = store(world, [r1(1), proc_cmd(2, 200), net(3, 200)])
    world.close()                                                                # the "process" dies here
    fresh = sqlite3.connect(str(settings.db_path), isolation_level=None)
    fresh.row_factory = sqlite3.Row
    row = ledger_row(fresh, result.batch_pk)
    assert (row["detection_state"], row["detection_attempts"]) == ("pending", 0)
    assert scalar(fresh, "SELECT COUNT(*) FROM incidents") == 0
    report = reconcile(fresh, T0)
    assert (report.selected, report.completed, report.incidents_created) == (1, 1, 2)
    assert ledger_row(fresh, result.batch_pk)["detection_state"] == "completed"
    assert reconcile(fresh, T0).selected == 0
    fresh.close()


# ----------------------- zero-row batches / completed rows ------------------

def zero_row_batches(conn):
    first = store(conn, [raw_ev(1, pid=5, image_path="C:\\x\\notepad.exe")])
    zero = store(conn, [])
    duplicate = store(conn, [raw_ev(1, pid=5, image_path="C:\\x\\notepad.exe")])
    rejected = store(conn, [raw_ev(9, pid=-1), "garbage"])
    return first, zero, duplicate, rejected


def test_zero_event_duplicate_and_rejected_batches_are_completed_zero_row_and_never_selected(world):
    first, zero, duplicate, rejected = zero_row_batches(world)
    for result in (zero, duplicate, rejected):
        row = ledger_row(world, result.batch_pk)
        assert (row["detection_state"], row["detection_rows"], row["detection_attempts"]) == ("completed", 0, 0)
    assert [r[0] for r in world.execute(ledger._ELIGIBLE_SQL, (5, ledger._ts(T0 + timedelta(days=9)), 100))] == [
        first.batch_pk]
    before = [tuple(r) for r in world.execute("SELECT * FROM ingest_batches ORDER BY id")]
    calls = []

    def spy(rows):
        calls.append(len(rows))
        return detect(rows)

    report = reconcile(world, T0, detector=spy)
    assert report.selected == 1 and calls == [1]                        # only the batch with stored rows
    for result in (zero, duplicate, rejected):
        outcome = run_detection(world, result.batch_pk, T0, detector=spy)
        assert outcome.status is Status.SKIPPED and outcome.detection_state == "completed"
        assert attempt_after_ingest(world, result, T0, detector=spy).status is Status.SKIPPED
    assert calls == [1]
    after = [tuple(r) for r in world.execute("SELECT * FROM ingest_batches ORDER BY id")]
    assert [r for r in after if r[0] != first.batch_pk] == [r for r in before if r[0] != first.batch_pk]
    assert reset_failed(world, T0) == 0


def test_completed_rows_are_never_touched(world):
    pk = store(world, [r1(1)]).batch_pk
    run_detection(world, pk, T0)
    frozen = ledger_row(world, pk)
    later = T0 + timedelta(days=2)
    assert run_detection(world, pk, later, detector=boom).status is Status.SKIPPED
    assert reconcile(world, later, detector=boom).selected == 0
    assert reset_failed(world, later) == 0
    assert attempt_after_ingest(world, type("R", (), {"batch_pk": pk, "replay": False})(), later,
                                detector=boom).status is Status.SKIPPED
    assert ledger_row(world, pk) == frozen


# -------------------------- known limitations (pinned) ----------------------

def test_known_limitation_r2_fires_from_a_single_network_row(world):
    pk = store(world, [net(1, 300)]).batch_pk                          # only a network row: no process event
    run_detection(world, pk, T0)
    assert incidents(world) == [("R2_suspicious_process_outbound", "WIN11-LAB", 300)]


def test_known_limitation_pid_reuse_is_suppressed_by_incident_uniqueness(world):
    first = store(world, [proc_cmd(1, 300), net(2, 300)]).batch_pk
    run_detection(world, first, T0)
    reused = store(world, [raw_ev(3, pid=300, process_guid="0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0"),
                           net(4, 300, dest="198.51.100.9", process_guid="0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0")])
    outcome = run_detection(world, reused.batch_pk, T0 + timedelta(hours=3))
    assert (outcome.status, outcome.incidents_created, outcome.incidents_existing) == (Status.COMPLETED, 0, 1)
    assert len(incidents(world)) == 1                                  # the second, distinct process is not reported


def test_known_limitation_r2_correlation_across_batches_is_missed(world):
    left = store(world, [proc_cmd(1, 400)])                            # suspicious process, no network yet
    right = store(world, [net(2, 400, image=False)])                   # network for the same pid, nameless row
    run_detection(world, left.batch_pk, T0)
    run_detection(world, right.batch_pk, T0)
    assert incidents(world) == []                                      # neither batch alone qualifies
    combined = db_module.get_events_by_ids([r[0] for r in world.execute("SELECT id FROM telemetry")])
    assert [i["rule"] for i in detect(combined)] == ["R2_suspicious_process_outbound"]   # one batch would


# ---------------------------- hostile data, hygiene -------------------------

def test_hostile_telemetry_and_exception_text_never_reach_the_ledger_or_outputs(world):
    result = store(world, [raw_ev(1, command_line=HOSTILE, pid=4, image_path="C:\\x\\" + "a'; DROP--.exe")])
    outcome = attempt_after_ingest(world, result, T0, detector=boom)
    outputs = [repr(outcome), str(outcome), repr(reconcile(world, T0 + timedelta(hours=1), detector=boom))]
    row = ledger_row(world, result.batch_pk)
    assert row["detection_error"] in {e.value for e in DetectionError}
    dump = " ".join(str(v) for v in row.values()) + " ".join(outputs)
    for needle in ("DROP", "<script>", "IGNORE PREVIOUS", "RuntimeError", "Traceback"):
        assert needle not in dump
    assert scalar(world, "SELECT COUNT(*) FROM incidents") == 0


def test_hostile_telemetry_is_passed_to_detect_verbatim_and_stays_inert(world):
    result = store(world, [r1(1, user=HOSTILE)])
    outcome = run_detection(world, result.batch_pk, T0)
    assert outcome.status is Status.COMPLETED and scalar(world, "SELECT COUNT(*) FROM incidents") == 1
    assert scalar(world, "SELECT COUNT(*) FROM telemetry") == 1


def test_only_fixed_sql_with_bound_parameters_is_used():
    source = pathlib.Path(ledger.__file__).read_text(encoding="utf-8")
    for forbidden in ("executescript", "print(", "import logging", "getLogger", "journal_mode",
                      "f\"SELECT", "f\"UPDATE", "f\"INSERT", ".format("):
        assert forbidden not in source, forbidden
    for name in ("_BATCH_SQL", "_LOAD_ROWS_SQL", "_ELIGIBLE_SQL", "_COMPLETE_SQL", "_FAIL_SQL",
                 "_CAPPED_SQL", "_RESET_SQL"):
        statement = getattr(ledger, name)
        assert "{" not in statement and "%" not in statement


def test_ledger_module_is_framework_free_and_import_safe():
    probe = ("import sys, app.telemetry.detection_ledger; bad = ('fastapi', 'starlette', 'openai', 'httpx', "
             "'requests', 'socket', 'urllib.request', 'app.main', 'app.agent'); "
             "print(sorted(m for m in bad if m in sys.modules))")
    done = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True,
                          cwd=str(ROOT), timeout=120)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "[]", done.stdout


def test_existing_rules_still_match_rows_without_r3_authentication_fields():
    rows = [{"id": 1, "host": "H", "pid": 4, "process": "powershell.exe",
             "command_line": "powershell.exe -enc AAAA", "dest_ip": None},
            {"id": 2, "host": "H", "pid": 9, "process": "cmd.exe", "command_line": "", "dest_ip": None},
            {"id": 3, "host": "H", "pid": 9, "process": "cmd.exe", "command_line": "", "dest_ip": "203.0.113.1"}]
    assert detect(rows) == [
        {"rule": "R1_encoded_powershell", "host": "H", "pid": 4,
         "title": "Encoded PowerShell on H (pid 4)", "severity": "high", "event_ids": [1]},
        {"rule": "R2_suspicious_process_outbound", "host": "H", "pid": 9,
         "title": "Suspicious process + outbound network on H (pid 9)", "severity": "medium",
         "event_ids": [2, 3]}]


# ------------------- evidence integrity (correction pass) -------------------

def telemetry_ids(conn, pk):
    return [r[0] for r in conn.execute("SELECT id FROM telemetry WHERE ingest_batch_pk = ? ORDER BY id", (pk,))]


def cites(ids, rule="R1_encoded_powershell", pid=4412):
    def detector(rows):
        return [{"rule": rule, "host": "WIN11-LAB", "pid": pid, "title": "forged " + HOSTILE,
                 "severity": "high", "event_ids": ids}]
    return detector


def assert_clean_failure(conn, pk, outcome, code, *, attempts=1):
    """The shared guarantees of every integrity failure."""
    assert outcome.status is Status.FAILED and outcome.error_code == code
    assert outcome.attempts == attempts and outcome.next_attempt_ts == ts(T0 + timedelta(seconds=60 * 2 ** (attempts - 1)))
    row = ledger_row(conn, pk)
    assert (row["detection_state"], row["detection_attempts"], row["detection_error"]) == ("failed", attempts, code)
    assert code in {e.value for e in DetectionError}
    assert scalar(conn, "SELECT COUNT(*) FROM incidents") == 0                 # nothing half-created
    blob = repr(outcome) + str(row)
    for needle in ("forged", "DROP", "<script>", "RuntimeError", "Traceback"):
        assert needle not in blob


@pytest.fixture
def two_batches(world):
    other = store(world, [r1(50, pid=9001)]).batch_pk
    mine = store(world, [r1(1), proc_cmd(2, 200)]).batch_pk
    return other, mine


def test_a_detector_citing_another_batchs_row_is_a_detector_error(world, two_batches):
    other, mine = two_batches
    foreign = telemetry_ids(world, other)[0]
    outcome = run_detection(world, mine, T0, detector=cites([foreign]))
    assert_clean_failure(world, mine, outcome, "detector_error")


def test_a_valid_id_mixed_with_a_foreign_id_is_refused_as_a_whole(world, two_batches):
    other, mine = two_batches
    outcome = run_detection(world, mine, T0, detector=cites([telemetry_ids(world, mine)[0],
                                                             telemetry_ids(world, other)[0]]))
    assert_clean_failure(world, mine, outcome, "detector_error")


def test_a_detector_citing_a_legacy_upload_row_is_a_detector_error(world, two_batches):
    _other, mine = two_batches
    (upload_id,) = db_module.insert_events([{"timestamp": "2026-11-10T14:00:00+00:00", "host": "WIN11-LAB",
                                             "event_id": 1, "process": "powershell.exe", "pid": 4412,
                                             "command_line": "powershell.exe -enc AAAA"}])
    assert scalar(world, "SELECT ingest_source FROM telemetry WHERE id = ?", (upload_id,)) == "upload"
    assert_clean_failure(world, mine, run_detection(world, mine, T0, detector=cites([upload_id])),
                         "detector_error")


@pytest.mark.parametrize("bad", [[], [999999], [-1], [0], [True], [False], [-5, -6], ["1"], [1.0], [None],
                                 [[1]], [{"id": 1}], "1", 1, None, {"1": 1}])
def test_invalid_event_ids_are_a_detector_error(world, two_batches, bad):
    _other, mine = two_batches
    outcome = run_detection(world, mine, T0, detector=cites(bad))
    assert_clean_failure(world, mine, outcome, "detector_error")


def test_duplicate_ids_are_a_detector_error(world, two_batches):
    _other, mine = two_batches
    first = telemetry_ids(world, mine)[0]
    assert_clean_failure(world, mine, run_detection(world, mine, T0, detector=cites([first, first])),
                         "detector_error")


def test_booleans_are_not_accepted_even_when_they_equal_a_real_row_id(world, two_batches):
    _other, mine = two_batches
    ids = telemetry_ids(world, mine)                                        # True == 1 in Python
    smallest = ids[0]
    forged = [True] if smallest == 1 else [smallest, True]
    assert_clean_failure(world, mine, run_detection(world, mine, T0, detector=cites(forged)), "detector_error")


def test_more_ids_than_the_batch_has_rows_is_refused(world, two_batches):
    _other, mine = two_batches
    ids = telemetry_ids(world, mine)
    assert_clean_failure(world, mine, run_detection(world, mine, T0, detector=cites(ids + ids)),
                         "detector_error")


def test_a_valid_subset_of_the_batchs_own_ids_is_accepted(world, two_batches):
    _other, mine = two_batches
    ids = telemetry_ids(world, mine)
    outcome = run_detection(world, mine, T0, detector=cites([ids[1]], rule="R1_encoded_powershell", pid=1))
    assert outcome.status is Status.COMPLETED and outcome.incidents_created == 1
    event_ids = __import__("json").loads(scalar(world, "SELECT event_ids FROM incidents"))
    assert event_ids == [ids[1]]


def test_unchanged_detect_output_still_completes_with_ids_from_the_batch(world):
    pk = store(world, [r1(1), proc_cmd(2, 200), net(3, 200)]).batch_pk
    ids = set(telemetry_ids(world, pk))
    assert run_detection(world, pk, T0).status is Status.COMPLETED
    cited = [set(__import__("json").loads(r[0])) for r in world.execute("SELECT event_ids FROM incidents")]
    assert len(cited) == 2 and all(c and c <= ids for c in cited)


def test_integrity_failures_are_retried_through_the_normal_bounded_backoff(world, two_batches):
    _other, mine = two_batches
    forged = cites([424242])
    now, delays = T0, []
    for _ in range(3):
        outcome = run_detection(world, mine, now, detector=forged, max_attempts=20)
        delays.append((outcome.attempts, int((datetime.fromisoformat(outcome.next_attempt_ts) - now).total_seconds())))
        now = datetime.fromisoformat(outcome.next_attempt_ts)
    assert delays == [(1, 60), (2, 120), (3, 240)]
    assert scalar(world, "SELECT COUNT(*) FROM incidents") == 0


# stored detection_rows must equal the rows actually present for this exact batch + collector

def spying_detector():
    calls = []

    def detector(rows):
        calls.append(len(rows))
        return detect(rows)

    detector.calls = calls
    return detector


def test_a_row_deleted_after_ingestion_is_a_persistence_error_and_the_detector_never_runs(world):
    pk = store(world, [r1(1), proc_cmd(2, 200)]).batch_pk
    assert ledger_row(world, pk)["detection_rows"] == 2
    world.execute("DELETE FROM telemetry WHERE id = ?", (telemetry_ids(world, pk)[0],))
    spy = spying_detector()
    outcome = run_detection(world, pk, T0, detector=spy)
    assert spy.calls == []                                                    # the detector was not invoked
    assert_clean_failure(world, pk, outcome, "persistence_error")
    assert ledger_row(world, pk)["detection_rows"] == 2                       # the recorded count is untouched


def test_all_rows_deleted_is_also_a_mismatch_not_a_completion(world):
    pk = store(world, [r1(1)]).batch_pk
    world.execute("DELETE FROM telemetry")
    spy = spying_detector()
    assert_clean_failure(world, pk, run_detection(world, pk, T0, detector=spy), "persistence_error")
    assert spy.calls == [] and ledger_row(world, pk)["detection_state"] == "failed"


def test_an_extra_row_attached_to_the_batch_is_a_mismatch(world, two_batches):
    other, mine = two_batches
    world.execute("UPDATE telemetry SET ingest_batch_pk = ? WHERE ingest_batch_pk = ?", (mine, other))
    spy = spying_detector()
    assert_clean_failure(world, mine, run_detection(world, mine, T0, detector=spy), "persistence_error")
    assert spy.calls == []


def test_a_collector_batch_association_mismatch_is_a_mismatch(world):
    add_collector(world, "b", host="OTHER-HOST")
    pk = store(world, [r1(1), proc_cmd(2, 200)]).batch_pk
    victim = telemetry_ids(world, pk)[0]
    world.execute("UPDATE telemetry SET collector_id = ? WHERE id = ?", ("col_" + "b" * 26, victim))
    spy = spying_detector()
    outcome = run_detection(world, pk, T0, detector=spy)
    assert spy.calls == []
    assert_clean_failure(world, pk, outcome, "persistence_error")


def test_rows_of_the_right_collector_but_another_batch_are_not_loaded(world):
    pk = store(world, [r1(1)]).batch_pk
    world.execute("UPDATE telemetry SET ingest_batch_pk = ?", (pk + 100,))
    spy = spying_detector()
    assert_clean_failure(world, pk, run_detection(world, pk, T0, detector=spy), "persistence_error")
    assert spy.calls == []


def test_a_matching_count_still_runs_the_detector_normally(world):
    pk = store(world, [r1(1), proc_cmd(2, 200)]).batch_pk
    spy = spying_detector()
    assert run_detection(world, pk, T0, detector=spy).status is Status.COMPLETED
    assert spy.calls == [2]


def test_zero_row_batches_are_unaffected_by_the_count_check(world):
    zero = store(world, [])
    assert ledger_row(world, zero.batch_pk)["detection_rows"] == 0
    assert run_detection(world, zero.batch_pk, T0).status is Status.SKIPPED      # still never selected


def test_a_repaired_batch_completes_on_retry_without_duplicates(world):
    pk = store(world, [r1(1), proc_cmd(2, 200)]).batch_pk
    rows_before = [tuple(r) for r in world.execute("SELECT * FROM telemetry WHERE ingest_batch_pk = ?", (pk,))]
    victim = telemetry_ids(world, pk)[1]
    saved = [tuple(r) for r in world.execute("SELECT * FROM telemetry WHERE id = ?", (victim,))]
    world.execute("DELETE FROM telemetry WHERE id = ?", (victim,))
    assert run_detection(world, pk, T0).error_code == "persistence_error"
    names = [r[1] for r in world.execute("PRAGMA table_info(telemetry)")]
    world.execute(f"INSERT INTO telemetry ({', '.join(names)}) VALUES ({', '.join('?' for _ in names)})", saved[0])
    assert [tuple(r) for r in world.execute("SELECT * FROM telemetry WHERE ingest_batch_pk = ?", (pk,))] == rows_before
    assert reconcile(world, T0 + timedelta(seconds=60)).completed == 1
    assert scalar(world, "SELECT COUNT(*) FROM incidents") == 1


def test_stored_row_count_is_loaded_with_the_ledger_state():
    assert "detection_rows" in ledger._BATCH_SQL and "ingest_batch_pk = ? AND collector_id = ?" in ledger._LOAD_ROWS_SQL

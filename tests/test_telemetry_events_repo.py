"""Event repository (PM1 Task 9): identity, de-duplication, conflicts, provenance.

Isolated temporary SQLite databases only (the ``temp_db`` fixture)."""
from __future__ import annotations

import dataclasses
import inspect
import pathlib
import sqlite3
import subprocess
import sys
import time

import pytest

import app.telemetry.events as events_module
from app import db as db_module
from app.config import settings
from app.detection import detect
from app.models import TelemetryEvent
from app.telemetry import schema as sc
from app.telemetry.events import (CollectorContext, EventStoreError, StoreOutcome, host_key_for,
                                  host_matches, store_events)
from app.telemetry.schema import ParsedEvent, parse_collector_event
from app.telemetry.vocab import Channel

SYSMON = Channel.SYSMON.value
SECURITY = Channel.SECURITY.value
POWERSHELL = Channel.POWERSHELL.value
RECEIVED = "2026-11-10T14:05:00Z"
TS = "2026-11-10T14:02:11.250000Z"
GUID_A = "b3d6c0aa-1c2e-4f5a-9d7e-0123456789ab"
GUID_B = "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0"
ROOT = pathlib.Path(__file__).resolve().parent.parent


def cid(letter="a"):
    return "col_" + letter * 26


def ev(record_id=1, *, ts=TS, host="WIN11-LAB", channel=SYSMON, event_type="process",
       source_event_id=1, **extra) -> ParsedEvent:
    raw = dict(ts=ts, host=host, source_event_id=source_event_id, event_type=event_type,
               channel=channel, source_record_id=record_id)
    raw.update(extra)
    return parse_collector_event(raw)


def proc(record_id=1, **extra):
    extra.setdefault("image_path", "C:\\Windows\\System32\\cmd.exe")
    extra.setdefault("pid", 100)
    extra.setdefault("process_guid", GUID_A)
    return ev(record_id, **extra)


def ctx(letter="a", batch=None, received=RECEIVED):
    return CollectorContext(cid(letter), received, batch)


@pytest.fixture
def conn(temp_db):
    connection = sqlite3.connect(str(settings.db_path), isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 5000")
    yield connection
    connection.close()


def add_collector(conn, letter="a", host="WIN11-LAB", status="active"):
    conn.execute("INSERT INTO collectors (collector_id, display_name, host_label, host_key, status, "
                 "created_ts) VALUES (?,?,?,?,?,?)",
                 (cid(letter), "c", host, host.translate(events_module._ASCII_LOWER), status,
                  "2026-11-10T14:00:00Z"))


@pytest.fixture
def world(conn):
    add_collector(conn)
    return conn


def store(conn, events, letter="a", **kw):
    """store_events inside one explicit transaction, as the Task 10 service will."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        out = store_events(conn, ctx(letter, **kw), events)
        conn.execute("COMMIT")
        return out
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def rows(conn, sql="SELECT * FROM telemetry WHERE ingest_source = 'collector' ORDER BY id", params=()):
    return [dict(r) for r in conn.execute(sql, params).fetchall()]


A, D, C = StoreOutcome.ACCEPTED, StoreOutcome.DUPLICATE, StoreOutcome.CONFLICT


# ------------------------------ accepted rows -------------------------------

def test_accepted_event_gets_every_server_owned_field(world):
    event = proc(7, command_line="cmd.exe /c whoami", user="LAB\\student")
    assert store(world, [event], batch=12) == [A]
    (row,) = rows(world)
    assert row["ingest_source"] == "collector" and row["collector_id"] == cid()
    assert row["ingest_batch_pk"] == 12 and row["received_ts"] == RECEIVED
    assert row["event_sha256"] == event.event_sha256 and len(row["event_sha256"]) == 64
    assert row["ts"] == "2026-11-10T14:02:11.250000+00:00"        # isoformat() form, UTC
    assert row["ts_epoch_us"] == event.ts_epoch_us and row["ts_zone"] == "aware"
    assert row["host"] == "WIN11-LAB" and row["event_id"] == 1 and row["event_type"] == "process"
    assert row["channel"] == SYSMON and row["source_record_id"] == 7
    assert row["process"] == "cmd.exe" and row["image_path"].endswith("cmd.exe")
    assert row["pid"] == 100 and row["process_guid"] == GUID_A
    assert row["command_line"] == "cmd.exe /c whoami" and row["username"] == "LAB\\student"


def test_hash_columns_use_their_renamed_columns(world):
    store(world, [proc(1, sha256="a" * 64, md5="b" * 32, imphash="c" * 32)])
    (row,) = rows(world)
    assert (row["hash_sha256"], row["hash_md5"], row["hash_imphash"]) == ("a" * 64, "b" * 32, "c" * 32)


def test_booleans_integers_and_enums_round_trip(world):
    text = "Write-Host hi"
    import hashlib
    sha = hashlib.sha256(text.encode()).hexdigest()
    event = ev(2, channel=POWERSHELL, event_type="powershell", source_event_id=4104,
               script_block_id=GUID_B, script_length=len(text), script_sha256=sha,
               script_text=text, script_text_truncated=False)
    store(world, [event])
    (row,) = rows(world)
    assert row["script_text"] == text and row["script_text_truncated"] == 0
    assert row["script_length"] == len(text) and row["channel"] == POWERSHELL


def test_a_null_batch_pk_is_allowed(world):
    store(world, [proc(1)])
    assert rows(world)[0]["ingest_batch_pk"] is None


def test_stored_host_is_the_enrolled_label_and_matching_is_case_insensitive(conn):
    add_collector(conn, "b", host="Win11-Lab")
    store(conn, [proc(1, host="WIN11-LAB"), proc(2, host="win11-lab")], letter="b")
    assert {r["host"] for r in rows(conn)} == {"Win11-Lab"}


# ----------------------------- duplicate / conflict -------------------------

def test_same_identity_and_hash_is_a_duplicate_and_writes_nothing(world):
    assert store(world, [proc(1)]) == [A]
    before = rows(world)
    assert store(world, [proc(1)]) == [D]
    assert rows(world) == before


def test_duplicates_inside_one_call_and_across_calls(world):
    assert store(world, [proc(1), proc(2), proc(1), proc(2), proc(3)]) == [A, A, D, D, A]
    assert len(rows(world)) == 3


def test_same_identity_different_hash_is_a_conflict_that_never_overwrites(world):
    store(world, [proc(1, command_line="original", pid=100)])
    before = rows(world)
    outcome = store(world, [proc(1, command_line="TAMPERED", pid=999)])
    assert outcome == [C]
    assert rows(world) == before                                   # every column untouched
    assert "TAMPERED" not in str(rows(world))


def test_conflict_inside_one_call(world):
    out = store(world, [proc(1, pid=1), proc(1, pid=2)])
    assert out == [A, C]
    assert rows(world)[0]["pid"] == 1 and len(rows(world)) == 1


def test_conflicts_write_one_bounded_audit_row_without_raw_telemetry(world):
    store(world, [proc(i, command_line=f"secret command {i}") for i in range(1, 6)])
    out = store(world, [proc(i, command_line="DIFFERENT SECRET TEXT") for i in range(1, 6)], batch=3)
    assert out == [C] * 5
    audit = [dict(r) for r in world.execute("SELECT * FROM collector_audit")]
    assert len(audit) == 1                                          # one row per call, not per event
    row = audit[0]
    assert (row["event"], row["actor"], row["collector_id"]) == ("event_conflict", "collector", cid())
    assert row["detail_code"] == "identity_hash_mismatch" and row["number"] == 5
    assert row["ts"] == RECEIVED
    assert "SECRET" not in str(row) and "secret" not in str(row)
    store(world, [proc(1, command_line="ONE MORE")])
    assert world.execute("SELECT COUNT(*) FROM collector_audit").fetchone()[0] == 2


def test_no_audit_row_without_conflicts(world):
    store(world, [proc(1)])
    store(world, [proc(1)])
    assert world.execute("SELECT COUNT(*) FROM collector_audit").fetchone()[0] == 0


# ---------------------------- record id reuse anomaly -----------------------

def test_reused_record_id_at_another_time_is_accepted_and_flagged(world):
    assert store(world, [proc(5, ts="2026-11-10T14:00:00Z")]) == [A]
    assert store(world, [proc(5, ts="2026-11-10T15:00:00Z")], ) == [A]
    assert len(rows(world)) == 2
    (anomaly,) = [dict(r) for r in world.execute("SELECT * FROM coverage_anomalies")]
    assert (anomaly["collector_id"], anomaly["kind"], anomaly["channel"]) == (cid(), "record_id_reuse", SYSMON)
    assert anomaly["occurrences"] == 1
    assert anomaly["first_ts"] == anomaly["last_ts"] == RECEIVED


def test_the_anomaly_is_one_bounded_row_that_accumulates(world):
    store(world, [proc(5, ts="2026-11-10T14:00:00Z")], )
    for n in range(1, 4):
        world.execute("BEGIN IMMEDIATE")
        store_events(world, CollectorContext(cid(), f"2026-11-10T16:0{n}:00Z"),
                     [proc(5, ts=f"2026-11-10T15:0{n}:00Z")])
        world.execute("COMMIT")
    (anomaly,) = [dict(r) for r in world.execute("SELECT * FROM coverage_anomalies")]
    assert anomaly["occurrences"] == 3
    assert anomaly["first_ts"] == "2026-11-10T16:01:00Z"             # when it was first seen
    assert anomaly["last_ts"] == "2026-11-10T16:03:00Z"
    assert len(rows(world)) == 4


def test_reuse_inside_one_call_counts_each_distinct_new_event(world):
    out = store(world, [proc(8, ts="2026-11-10T14:00:00Z"), proc(8, ts="2026-11-10T14:01:00Z"),
                        proc(8, ts="2026-11-10T14:02:00Z"), proc(8, ts="2026-11-10T14:01:00Z")])
    assert out == [A, A, A, D]
    (anomaly,) = [dict(r) for r in world.execute("SELECT * FROM coverage_anomalies")]
    assert anomaly["occurrences"] == 2


def test_reuse_is_tracked_per_channel(world):
    store(world, [proc(5, ts="2026-11-10T14:00:00Z", channel=SYSMON),
                  ev(5, ts="2026-11-10T14:00:00Z", channel=SECURITY, event_type="eventlog"),
                  proc(5, ts="2026-11-10T15:00:00Z", channel=SYSMON),
                  ev(5, ts="2026-11-10T15:00:00Z", channel=SECURITY, event_type="eventlog")])
    got = {r["channel"]: r["occurrences"] for r in world.execute("SELECT * FROM coverage_anomalies")}
    assert got == {SYSMON: 1, SECURITY: 1}


def test_no_anomaly_for_plain_duplicates_or_new_ids(world):
    store(world, [proc(1), proc(2), proc(3)])
    store(world, [proc(1), proc(2)])
    assert world.execute("SELECT COUNT(*) FROM coverage_anomalies").fetchone()[0] == 0


# --------------------------- ordering, scope, PID reuse ---------------------

def test_out_of_order_insertion_works(world):
    events = [proc(9, ts="2026-11-10T14:09:00Z"), proc(3, ts="2026-11-10T14:03:00Z"),
              proc(6, ts="2026-11-10T14:06:00Z"), proc(1, ts="2026-11-10T14:01:00Z")]
    assert store(world, events) == [A] * 4
    assert store(world, list(reversed(events))) == [D] * 4
    ordered = [r["source_record_id"] for r in rows(
        world, "SELECT * FROM telemetry ORDER BY ts_epoch_us")]
    assert ordered == [1, 3, 6, 9]
    assert world.execute("SELECT COUNT(*) FROM coverage_anomalies").fetchone()[0] == 0


def test_same_identity_on_different_collectors_is_distinct(conn):
    add_collector(conn, "a", "WIN11-LAB")
    add_collector(conn, "b", "OTHER-HOST")
    assert store(conn, [proc(1, host="WIN11-LAB")], "a") == [A]
    assert store(conn, [proc(1, host="OTHER-HOST")], "b") == [A]
    assert store(conn, [proc(1, host="WIN11-LAB")], "a") == [D]
    assert {r["collector_id"] for r in rows(conn)} == {cid("a"), cid("b")}


def test_same_record_id_and_time_on_different_channels_is_distinct(world):
    out = store(world, [proc(1, channel=SYSMON), ev(1, channel=SECURITY, event_type="eventlog")])
    assert out == [A, A] and len(rows(world)) == 2
    assert world.execute("SELECT COUNT(*) FROM coverage_anomalies").fetchone()[0] == 0


def test_pid_reuse_with_different_process_guids_keeps_both_events(world):
    first = proc(10, pid=4444, process_guid=GUID_A, ts="2026-11-10T14:00:00Z")
    second = proc(11, pid=4444, process_guid=GUID_B, ts="2026-11-10T14:30:00Z")
    assert store(world, [first, second]) == [A, A]
    got = rows(world, "SELECT pid, process_guid FROM telemetry WHERE pid = 4444 ORDER BY ts_epoch_us")
    assert [(r["pid"], r["process_guid"]) for r in got] == [(4444, GUID_A), (4444, GUID_B)]


def test_sub_second_events_at_different_microseconds_are_distinct_identities(world):
    out = store(world, [proc(4, ts="2026-11-10T14:00:00.000001Z"), proc(4, ts="2026-11-10T14:00:00.000002Z")])
    assert out == [A, A]


def test_equivalent_timestamp_spellings_are_the_same_identity(world):
    assert store(world, [proc(4, ts="2026-11-10T14:00:00Z")]) == [A]
    assert store(world, [proc(4, ts="2026-11-10T16:00:00+02:00")]) == [D]


def test_empty_input_returns_an_empty_list_without_touching_the_database(world):
    assert store_events(world, ctx(), []) == []
    assert rows(world) == []


# ------------------------- enforcement of provenance ------------------------

def test_event_data_cannot_choose_server_owned_fields(world):
    for key, value in (("collector_id", cid("z")), ("ingest_batch_pk", 99), ("received_ts", "x"),
                       ("ingest_source", "upload"), ("event_sha256", "a" * 64),
                       ("ts_epoch_us", 1), ("ts_zone", "naive"), ("batch_id", "b" * 16)):
        with pytest.raises(sc.EventRejected) as info:
            ev(1, **{key: value})
        assert info.value.code.value == "server_owned_field"


def test_a_host_mismatch_writes_nothing_and_leaks_nothing(world):
    with pytest.raises(EventStoreError) as info:
        store(world, [proc(1), proc(2, host="SOME-OTHER-HOST"), proc(3)])
    assert info.value.code == "host_mismatch" and "SOME-OTHER-HOST" not in str(info.value)
    assert rows(world) == [] and not world.in_transaction


def test_host_matching_rules():
    assert host_key_for("Win11-LAB") == "win11-lab"
    assert host_key_for("ÀB") == "Àb"                              # ASCII-only, like SQLite lower()
    assert host_matches("win11-lab", "WIN11-lab") and not host_matches("win11-lab", "win11-lab2")


def test_the_collector_identity_comes_from_the_trusted_context_only(conn):
    add_collector(conn, "a", "WIN11-LAB")
    add_collector(conn, "b", "WIN11-LAB-2")
    store(conn, [proc(1, host="WIN11-LAB")], "a")
    with pytest.raises(EventStoreError):                           # b's host label != event host
        store(conn, [proc(2, host="WIN11-LAB")], "b")
    assert {r["collector_id"] for r in rows(conn)} == {cid("a")}


def test_inconsistent_parsed_events_are_refused(world):
    good = proc(1)
    forged = [
        dataclasses.replace(good, event_sha256="0" * 64),
        dataclasses.replace(good, ts_epoch_us=good.ts_epoch_us + 1),
        dataclasses.replace(good, canonical_json=good.canonical_json.replace("100", "101")),
        dataclasses.replace(good, canonical_json="{}", event_sha256=sc.event_sha256_of("{}")),
        "not an event", {"ts": TS}, None, good.event,
    ]
    for bad in forged:
        with pytest.raises(EventStoreError) as info:
            store(world, [good, bad])
        assert info.value.code == "invalid_event"
    assert rows(world) == []


@pytest.mark.parametrize("make", [
    lambda: CollectorContext("col_short", RECEIVED),
    lambda: CollectorContext("COL_" + "a" * 26, RECEIVED),
    lambda: CollectorContext(cid() + "x", RECEIVED),
    lambda: CollectorContext(cid(), "yesterday"),
    lambda: CollectorContext(cid(), "2026-11-10T14:05:00"),
    lambda: CollectorContext(cid(), RECEIVED, 0),
    lambda: CollectorContext(cid(), RECEIVED, -3),
    lambda: CollectorContext(cid(), RECEIVED, True),
    lambda: CollectorContext(cid(), RECEIVED, "1"),
    lambda: CollectorContext(None, RECEIVED),
    lambda: {"collector_id": cid(), "received_ts": RECEIVED},
])
def test_invalid_contexts_are_refused(world, make):
    with pytest.raises(EventStoreError) as info:
        store_events(world, make(), [proc(1)])
    assert info.value.code == "invalid_context"
    assert rows(world) == []


def test_unknown_and_non_ingesting_collectors_are_refused(conn):
    with pytest.raises(EventStoreError) as info:
        store_events(conn, ctx(), [proc(1)])
    assert info.value.code == "unknown_collector"
    for letter, status in (("p", "pending"), ("d", "disabled"), ("r", "revoked")):
        add_collector(conn, letter, host=f"HOST-{letter}", status=status)
        with pytest.raises(EventStoreError) as info:
            store_events(conn, ctx(letter), [proc(1, host=f"HOST-{letter}")])
        assert info.value.code == "collector_not_ingesting"
    add_collector(conn, "u", host="HOST-u", status="enrolled_unconfirmed")
    assert store(conn, [proc(1, host="HOST-u")], "u") == [A]
    assert len(rows(conn)) == 1


def test_error_messages_are_fixed_text():
    for code, message in EventStoreError.MESSAGES.items():
        assert str(EventStoreError(code)) == message and "col_" not in message


# ---------------------------------- transactions ----------------------------

def test_store_events_neither_begins_commits_nor_rolls_back(world):
    source = inspect.getsource(events_module)
    for forbidden in (".commit(", ".rollback(", "BEGIN", "COMMIT", "ROLLBACK", "SAVEPOINT",
                      "isolation_level", "executescript"):
        assert forbidden not in source, forbidden
    assert not world.in_transaction
    world.execute("BEGIN")
    store_events(world, ctx(), [proc(1), proc(1, pid=2)])
    assert world.in_transaction                                    # still the caller's transaction
    world.execute("ROLLBACK")
    assert rows(world) == []
    assert world.execute("SELECT COUNT(*) FROM collector_audit").fetchone()[0] == 0


def test_everything_commits_or_rolls_back_with_the_callers_larger_transaction(world):
    store(world, [proc(1, ts="2026-11-10T14:00:00Z")])
    world.execute("BEGIN IMMEDIATE")
    store_events(world, ctx(), [proc(1, ts="2026-11-10T15:00:00Z"),      # accepted + reuse anomaly
                                proc(1, ts="2026-11-10T14:00:00Z", pid=7),  # conflict -> audit row
                                proc(2)])
    world.execute("UPDATE collectors SET display_name = 'changed'")
    world.execute("ROLLBACK")
    assert len(rows(world)) == 1
    assert world.execute("SELECT COUNT(*) FROM coverage_anomalies").fetchone()[0] == 0
    assert world.execute("SELECT COUNT(*) FROM collector_audit").fetchone()[0] == 0
    assert world.execute("SELECT display_name FROM collectors").fetchone()[0] == "c"


def test_a_default_isolation_connection_leaves_the_commit_to_the_caller(temp_db, world):
    other = sqlite3.connect(str(settings.db_path))                # python's implicit-transaction mode
    other.row_factory = sqlite3.Row
    store_events(other, ctx(), [proc(1)])
    assert world.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0] == 0   # nothing committed
    other.commit()
    assert world.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0] == 1
    other.close()


# ------------------------------ SQL hygiene / bounds ------------------------

HOSTILE = "x'); DROP TABLE telemetry; -- \" ; \x7f \u202e <script>alert(1)</script> %s {0}"


def test_hostile_text_is_stored_verbatim_and_never_executed(world):
    hostile = HOSTILE.replace("\x7f", "")
    store(world, [proc(1, command_line=hostile, user=hostile[:200], dns_query="a.example")])
    (row,) = rows(world)
    assert row["command_line"] == hostile
    assert world.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0] == 1
    for name in ("incidents", "collectors", "coverage_anomalies"):
        world.execute(f"SELECT COUNT(*) FROM {name}")


def test_statement_count_is_bounded_per_batch_not_per_event(world):
    seen = []
    world.set_trace_callback(seen.append)
    batch = [proc(i, ts="2026-11-10T14:00:00Z") for i in range(1, 1001)]
    store(world, batch)
    selects = [s for s in seen if s.lstrip().upper().startswith("SELECT")]
    inserts = [s for s in seen if s.lstrip().upper().startswith("INSERT")]
    assert len(inserts) == 1000
    assert len(selects) == 1 + 3                       # registry row + ceil(1000 / 400) chunks
    seen.clear()
    assert store(world, batch) == [D] * 1000           # a full replay: no inserts, same few SELECTs
    assert len([s for s in seen if s.lstrip().upper().startswith("INSERT")]) == 0
    assert len([s for s in seen if s.lstrip().upper().startswith("SELECT")]) == 1 + 3
    world.set_trace_callback(None)


def test_the_lookup_uses_the_identity_index(world):
    marks = ", ".join("?" for _ in range(5))
    plan = " ".join(r[3] for r in world.execute(
        "EXPLAIN QUERY PLAN SELECT source_record_id, ts_epoch_us, event_sha256 FROM telemetry "
        "WHERE collector_id = ? AND channel = ? AND source_record_id IS NOT NULL "
        f"AND source_record_id IN ({marks})", (cid(), SYSMON, 1, 2, 3, 4, 5)))
    assert "ux_tel_event_identity" in plan or "ix_tel_collector_record" in plan, plan


def test_legacy_rows_are_never_matched_as_collector_identities(world):
    db_module.insert_events([{"timestamp": "2026-11-10T14:02:11.250000+00:00", "host": "WIN11-LAB",
                              "event_id": 1, "event_type": "process"}])
    assert store(world, [proc(1)]) == [A]
    assert world.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0] == 2


# ------------------------ compatibility with detection ----------------------

def test_collector_rows_have_the_shape_detect_expects(world):
    store(world, [proc(1, image_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                       pid=4412, command_line="powershell.exe -enc AAAA"),
                  ev(2, event_type="network", source_event_id=3, direction="outbound", protocol="tcp",
                     dest_ip="203.0.113.42", dest_port=443, pid=4412,
                     image_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")])
    ids = [r["id"] for r in rows(world)]
    found = detect(db_module.get_events_by_ids(ids))
    assert {i["rule"] for i in found} >= {"R1_encoded_powershell"}


# ------------------------------ legacy upload path --------------------------

def test_upload_events_gain_epoch_zone_and_source(temp_db):
    aware = TelemetryEvent.model_validate({"timestamp": "2026-11-10T16:02:11.250000+02:00",
                                           "host": "UP", "event_id": 1})
    naive = TelemetryEvent.model_validate({"timestamp": "2026-11-10T14:02:11", "host": "UP", "event_id": 2})
    ids = db_module.insert_events([aware.model_dump(), naive.model_dump()])
    by_id = {r["id"]: r for r in db_module.get_events_by_ids(ids)}      # rows come back ordered by ts
    first, second = by_id[ids[0]], by_id[ids[1]]
    assert first["ts"] == "2026-11-10T16:02:11.250000+02:00"          # stored text unchanged
    assert first["ts_epoch_us"] == 1_794_319_331_250_000              # 14:02:11.25 UTC, exact
    assert first["ts_zone"] == "aware" and first["ingest_source"] == "upload"
    assert second["ts"] == "2026-11-10T14:02:11" and second["ts_epoch_us"] is None
    assert second["ts_zone"] == "naive" and second["ingest_source"] == "upload"
    assert first["collector_id"] is None and first["event_sha256"] is None


def test_upload_epoch_is_exact_integer_microseconds(temp_db):
    from datetime import datetime, timezone
    event = TelemetryEvent.model_validate({"timestamp": "2999-12-31T23:59:59.999999+00:00",
                                           "host": "UP", "event_id": 1})
    (stored,) = db_module.get_events_by_ids(db_module.insert_events([event.model_dump()]))
    delta = datetime(2999, 12, 31, 23, 59, 59, 999999, tzinfo=timezone.utc) - datetime(
        1970, 1, 1, tzinfo=timezone.utc)
    assert stored["ts_epoch_us"] == (delta.days * 86_400 + delta.seconds) * 10 ** 6 + 999_999


def test_upload_behavior_is_otherwise_unchanged(temp_db):
    raw = {"timestamp": "2026-11-10T14:02:11Z", "host": "UP", "event_id": 4688, "process": "a.exe",
           "pid": 5, "command_line": "a.exe /x", "user": "u", "dest_ip": "203.0.113.9", "dest_port": 80}
    event = TelemetryEvent.model_validate(raw)
    (row,) = db_module.get_events_by_ids(db_module.insert_events([event.model_dump()]))
    assert (row["host"], row["event_id"], row["process"], row["pid"], row["command_line"],
            row["username"], row["dest_ip"], row["dest_port"]) == (
        "UP", 4688, "a.exe", 5, "a.exe /x", "u", "203.0.113.9", 80)
    assert row["channel"] is None and row["source_record_id"] is None


# ---------------------------------- hygiene ---------------------------------

def test_events_module_is_framework_free_and_import_safe():
    probe = ("import sys, app.telemetry.events; bad = ('fastapi', 'starlette', 'openai', 'httpx', "
             "'requests', 'socket', 'urllib.request', 'app.main', 'app.db'); "
             "print(sorted(m for m in bad if m in sys.modules))")
    done = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True,
                          cwd=str(ROOT), timeout=120)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "[]", done.stdout


def test_the_insert_statement_is_fixed_text_with_placeholders_only():
    assert events_module._INSERT_SQL.count("?") == len(events_module._COLUMNS)
    assert "ON CONFLICT (collector_id, channel, source_record_id, ts_epoch_us)" in events_module._INSERT_SQL
    assert "DO NOTHING" in events_module._INSERT_SQL and "REPLACE" not in events_module._INSERT_SQL.upper()
    assert "DO UPDATE" not in events_module._INSERT_SQL


# ------------------------------- recorded timing ----------------------------

def test_thousand_event_insertion_timing_is_recorded(world, record_property):
    batch = [proc(i, ts=f"2026-11-10T14:{(i // 60) % 60:02d}:{i % 60:02d}Z",
                  command_line=f"cmd.exe /c step {i}", pid=1000 + i % 500) for i in range(1, 1001)]
    started = time.perf_counter()
    world.execute("BEGIN IMMEDIATE")
    outcomes = store_events(world, ctx(batch=1), batch)
    world.execute("COMMIT")
    elapsed = time.perf_counter() - started
    assert outcomes == [A] * 1000                                   # correctness only: no time threshold
    record_property("store_events_1000_seconds", f"{elapsed:.4f}")
    print(f"\nRECORDED: store_events 1000 events in one transaction = {elapsed:.4f} s "
          f"(SQLite {sqlite3.sqlite_version}, Python {sys.version.split()[0]}, 8 telemetry indexes)")
    assert world.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0] == 1000

"""Atomic persistence of typed investigation outcomes.

Isolated temporary SQLite databases only; no network and no model client.
"""
from __future__ import annotations

import json
import socket
import sqlite3
import threading
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

import app.agent as agent
import app.db as db
from app.config import settings
from app.db import (FailureRecordResult, IncidentNotFoundError, PersistenceConflictError,
                    PersistenceError, StoredFailureCorruptError,
                    latest_failure, record_investigation_failure,
                    record_investigation_success)
from app.model_client import ModelAttempt, ModelResponse, OpaqueState
from app.models import InvestigationReport
from app.report_validation import (FailureCategory, FailureDetail,
                                   InvestigationFailure, InvestigationSuccess,
                                   new_failure)
from tests.scripted_client import (ScriptedClient, respond_text, respond_tools,
                                   tool_call)

HOST = "WIN11-LAB"


def ts(h, m=0, s=0):
    return datetime(2026, 11, 10, h, m, s, tzinfo=timezone.utc)


def sql(statement, params=(), *, write=False):
    conn = sqlite3.connect(str(settings.db_path))
    try:
        cursor = conn.execute(statement, params)
        rows = cursor.fetchall()
        if write:
            conn.commit()
        return rows
    finally:
        conn.close()


def count(table):
    return sql(f"SELECT COUNT(*) FROM {table}")[0][0]


def status_of(incident_id):
    return sql("SELECT status FROM incidents WHERE id = ?", (incident_id,))[0][0]


def success_outcome(*ids, summary="s"):
    ids = ids or (1,)
    report = InvestigationReport.model_validate({
        "summary": summary, "severity": "high", "confidence": 0.5,
        "observations": ["o"], "interpretations": ["i"],
        "timeline": [{"ts": "2026-11-10T14:02:11Z", "event": "e"}],
        "evidence": [{"telemetry_id": i, "why": "w"} for i in ids],
        "recommended_next_steps": ["n"], "uncertainty_note": "u"})
    return InvestigationSuccess(report, tuple(sorted(set(ids))))


def failure(**kwargs):
    kwargs.setdefault("category", FailureCategory.SCHEMA_INVALID)
    kwargs.setdefault("reason", "schema_violation")
    return new_failure(kwargs.pop("category"), kwargs.pop("reason"), **kwargs)


@pytest.fixture
def inc(temp_db):
    first = temp_db.create_incident_if_new("R1", HOST, 1, "first", "high", [1])
    second = temp_db.create_incident_if_new("R2", HOST, 2, "second", "medium", [2])
    return SimpleNamespace(db=temp_db, a=first, b=second)


def add_trigger(name, timing_event_table, message="forced failure"):
    sql(f"CREATE TRIGGER {name} BEFORE {timing_event_table} "
        f"BEGIN SELECT RAISE(ABORT, '{message}'); END", write=True)


# ================================== success ==================================

def test_success_stores_only_the_json_mode_report_and_marks_investigated(inc):
    outcome = success_outcome(1, 2)
    assert record_investigation_success(inc.a, outcome, model="gemini-3.8-flash") is None
    assert status_of(inc.a) == "investigated"
    rows = sql("SELECT incident_id, model, report_json FROM assessments")
    assert len(rows) == 1 and rows[0][0] == inc.a and rows[0][1] == "gemini-3.8-flash"
    stored = json.loads(rows[0][2])
    assert stored == outcome.report.model_dump(mode="json")
    assert stored["timeline"][0]["ts"] == "2026-11-10T14:02:11Z"      # not str(datetime)
    assert "NaN" not in rows[0][2]
    assert inc.db.latest_assessment(inc.a)["report"] == stored


def test_success_atomically_records_sanitized_primary_and_fallback_attempts(inc):
    attempts = (
        ModelAttempt("primary", "failure", "provider", 503),
        ModelAttempt("fallback", "success"),
    )
    record_investigation_success(
        inc.a, success_outcome(), model="fallback", attempts=attempts)
    assert sql("SELECT model, outcome, category, status_code FROM model_attempts ORDER BY id") == [
        ("primary", "failure", "provider", 503),
        ("fallback", "success", None, None),
    ]
    assert sql("SELECT model FROM assessments") == [("fallback",)]


def test_attempt_insert_failure_rolls_back_success_and_status(inc):
    add_trigger("fail_model_attempt", "INSERT ON model_attempts")
    with pytest.raises(PersistenceError):
        record_investigation_success(
            inc.a, success_outcome(), model="fallback",
            attempts=(ModelAttempt("fallback", "success"),))
    assert status_of(inc.a) == "open"
    assert count("assessments") == 0 and count("model_attempts") == 0


def test_success_does_not_touch_other_incidents_or_failure_storage(inc):
    record_investigation_success(inc.a, success_outcome(), model="m")
    assert status_of(inc.b) == "open" and count("investigation_failures") == 0


def test_success_with_a_missing_incident_commits_nothing(inc):
    with pytest.raises(IncidentNotFoundError):
        record_investigation_success(999, success_outcome(), model="m")
    assert count("assessments") == 0


def test_forced_assessment_insert_failure_rolls_back_the_status_change(inc):
    add_trigger("fail_assessment_insert", "INSERT ON assessments")
    with pytest.raises(PersistenceError) as info:
        record_investigation_success(inc.a, success_outcome(), model="m")
    assert status_of(inc.a) == "open"                    # the UPDATE ran first, then rolled back
    assert count("assessments") == 0
    assert "forced failure" not in str(info.value)        # sanitized message


def test_forced_status_update_failure_commits_no_assessment(inc):
    add_trigger("fail_status_update", "UPDATE ON incidents")
    with pytest.raises(PersistenceError):
        record_investigation_success(inc.a, success_outcome(), model="m")
    assert status_of(inc.a) == "open" and count("assessments") == 0


def test_a_locked_database_fails_cleanly_with_nothing_written(inc, monkeypatch):
    monkeypatch.setattr(db, "BUSY_TIMEOUT_SECONDS", 0.2)
    blocker = sqlite3.connect(str(settings.db_path), isolation_level=None)
    blocker.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(PersistenceError) as info:
            record_investigation_success(inc.a, success_outcome(), model="m")
        with pytest.raises(PersistenceError):
            record_investigation_failure(inc.a, failure(), model="m")
        assert "OperationalError" in str(info.value)
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()
    assert status_of(inc.a) == "open"
    assert count("assessments") == 0 and count("investigation_failures") == 0


def test_oversized_report_is_rejected_not_truncated(inc, monkeypatch):
    monkeypatch.setattr(db, "MAX_REPORT_JSON_BYTES", 100)
    with pytest.raises(PersistenceError) as info:
        record_investigation_success(inc.a, success_outcome(), model="m")
    assert "report_too_large" in str(info.value)
    assert status_of(inc.a) == "open" and count("assessments") == 0


def test_repeated_successes_append_history_and_latest_is_the_newest(inc):
    record_investigation_success(inc.a, success_outcome(summary="first"), model="m")
    record_investigation_success(inc.a, success_outcome(summary="second"), model="m")
    assert count("assessments") == 2
    assert inc.db.latest_assessment(inc.a)["report"]["summary"] == "second"


def test_legacy_assessment_model_semantics_are_unchanged(inc):
    record_investigation_success(inc.a, success_outcome(), model="any string, as given")
    assert sql("SELECT model FROM assessments")[0][0] == "any string, as given"


# ================================== failure ==================================

def test_failure_stores_one_sanitized_row_and_marks_error(inc):
    outcome = failure(details=(FailureDetail("evidence", "invalid_citations", 3),),
                      retryable=True)
    assert record_investigation_failure(inc.a, outcome, model="gemini-3.8-flash") \
        is FailureRecordResult.RECORDED
    assert status_of(inc.a) == "error"
    rows = sql("SELECT incident_id, correlation_id, category, reason, retryable, "
               "details_json, model, created_ts FROM investigation_failures")
    assert len(rows) == 1
    (incident_id, correlation, category, reason, retryable, details_json,
     model, created) = rows[0]
    assert (incident_id, correlation, category, reason, retryable, model) == (
        inc.a, outcome.correlation_id, "schema_invalid", "schema_violation", 1,
        "gemini-3.8-flash")
    assert details_json == '[["evidence","invalid_citations",3]]'      # compact, deterministic
    assert datetime.fromisoformat(created).utcoffset().total_seconds() == 0
    assert count("assessments") == 0                                    # never mixed in


def test_failure_with_a_missing_incident_commits_nothing(inc):
    with pytest.raises(IncidentNotFoundError):
        record_investigation_failure(999, failure(), model="m")
    assert count("investigation_failures") == 0


def test_forced_status_update_failure_rolls_back_the_failure_row(inc):
    add_trigger("fail_status_update", "UPDATE ON incidents")
    with pytest.raises(PersistenceError):
        record_investigation_failure(inc.a, failure(), model="m")
    assert count("investigation_failures") == 0 and status_of(inc.a) == "open"


def test_forced_failure_row_insert_failure_leaves_status_unchanged(inc):
    add_trigger("fail_failure_insert", "INSERT ON investigation_failures")
    with pytest.raises(PersistenceError):
        record_investigation_failure(inc.a, failure(), model="m")
    assert count("investigation_failures") == 0 and status_of(inc.a) == "open"


def test_failure_never_enters_assessments_and_success_never_enters_failures(inc):
    record_investigation_failure(inc.a, failure(), model="m")
    record_investigation_success(inc.b, success_outcome(), model="m")
    assert count("assessments") == 1 and count("investigation_failures") == 1
    assert sql("SELECT incident_id FROM assessments") == [(inc.b,)]
    assert sql("SELECT incident_id FROM investigation_failures") == [(inc.a,)]


@pytest.mark.parametrize("model,expected", [
    ("gemini-3.8-flash", "gemini-3.8-flash"), ("a" * 128, "a" * 128),
    ("vendor/model:v1_2", "vendor/model:v1_2"),
    ("a" * 129, None), ("bad model!", None), ("", None), (None, None), (5, None),
    ("line\nbreak", None), ("sk-secret value", None),
])
def test_model_identifier_is_stored_only_if_safe_and_never_normalized(inc, model, expected):
    record_investigation_failure(inc.a, failure(), model=model)
    assert sql("SELECT model FROM investigation_failures")[0][0] == expected


# ----------------------------- history and latest ---------------------------

def test_distinct_attempts_are_preserved_as_append_only_history(inc):
    attempts = [failure(category=FailureCategory.INVALID_JSON, reason="syntax_error"),
                failure(category=FailureCategory.CITATION_INVALID, reason="citation_not_visible"),
                failure(category=FailureCategory.MODEL_CLIENT, reason="model_timeout", retryable=True)]
    for attempt in attempts:
        assert record_investigation_failure(inc.a, attempt, model="m") is FailureRecordResult.RECORDED
    assert count("investigation_failures") == 3
    assert [r[0] for r in sql("SELECT category FROM investigation_failures ORDER BY id")] == [
        "invalid_json", "citation_invalid", "model_client"]
    assert latest_failure(inc.a).failure == attempts[-1]


def test_latest_failure_is_selected_by_descending_row_id_not_timestamp(inc):
    first, second = failure(), failure(reason="other_reason")
    record_investigation_failure(inc.a, first, model="m")
    record_investigation_failure(inc.a, second, model="m")
    sql("UPDATE investigation_failures SET created_ts = '2099-01-01T00:00:00+00:00' "
        "WHERE correlation_id = ?", (first.correlation_id,), write=True)
    latest = latest_failure(inc.a)
    assert latest.failure.correlation_id == second.correlation_id


def test_latest_failure_is_per_incident_and_none_when_absent(inc):
    assert latest_failure(inc.a) is None
    only_b = failure()
    record_investigation_failure(inc.b, only_b, model="m")
    assert latest_failure(inc.a) is None
    assert latest_failure(inc.b).failure == only_b


def test_a_later_success_does_not_erase_failure_history(inc):
    failed = failure()
    record_investigation_failure(inc.a, failed, model="m")
    record_investigation_success(inc.a, success_outcome(), model="m")
    assert status_of(inc.a) == "investigated"
    assert latest_failure(inc.a).failure == failed


# ----------------------------- duplicates / conflicts -----------------------

def test_exact_duplicate_is_an_idempotent_no_op_without_a_status_change(inc):
    outcome = failure(details=(FailureDetail("evidence", "invalid_citations", 2),))
    assert record_investigation_failure(inc.a, outcome, model="m") is FailureRecordResult.RECORDED
    # A later success moves the incident on; replaying the old failure must not undo it.
    record_investigation_success(inc.a, success_outcome(), model="m")
    assert record_investigation_failure(inc.a, outcome, model="m") is FailureRecordResult.DUPLICATE
    assert count("investigation_failures") == 1
    assert status_of(inc.a) == "investigated"


def test_duplicate_of_a_failure_for_an_incident_still_in_error_changes_nothing(inc):
    outcome = failure()
    record_investigation_failure(inc.a, outcome, model="m")
    before = sql("SELECT * FROM investigation_failures")
    assert record_investigation_failure(inc.a, outcome, model="m") is FailureRecordResult.DUPLICATE
    assert sql("SELECT * FROM investigation_failures") == before
    assert status_of(inc.a) == "error"


def _conflicting(base, **changes):
    fields = dict(category=base.category, reason=base.reason, retryable=base.retryable,
                  details=base.details, correlation_id=base.correlation_id)
    fields.update(changes)
    return InvestigationFailure(**fields)


@pytest.mark.parametrize("changes", [
    {"reason": "different_reason"},
    {"category": FailureCategory.INVALID_JSON},
    {"retryable": True},
    {"details": (FailureDetail("evidence", "invalid_citations", 9),)},
])
def test_correlation_conflict_within_one_incident_raises_and_changes_nothing(inc, changes):
    original = failure(details=(FailureDetail("summary", "string_too_long"),))
    record_investigation_failure(inc.a, original, model="m")
    sql("UPDATE incidents SET status = 'open' WHERE id = ?", (inc.a,), write=True)
    before = sql("SELECT * FROM investigation_failures")
    with pytest.raises(PersistenceConflictError):
        record_investigation_failure(inc.a, _conflicting(original, **changes), model="m")
    assert sql("SELECT * FROM investigation_failures") == before
    assert status_of(inc.a) == "open"


def test_correlation_conflict_on_a_different_model_value_raises(inc):
    original = failure()
    record_investigation_failure(inc.a, original, model="model-a")
    with pytest.raises(PersistenceConflictError):
        record_investigation_failure(inc.a, original, model="model-b")
    assert count("investigation_failures") == 1


def test_correlation_conflict_across_incidents_raises_and_changes_nothing(inc):
    original = failure()
    record_investigation_failure(inc.a, original, model="m")
    with pytest.raises(PersistenceConflictError) as info:
        record_investigation_failure(inc.b, original, model="m")
    assert "correlation_id_conflict" in str(info.value)
    assert status_of(inc.b) == "open" and count("investigation_failures") == 1


def test_concurrent_identical_failures_produce_exactly_one_row(inc):
    outcome = failure()
    results, errors, barrier = [], [], threading.Barrier(5)

    def worker():
        try:
            barrier.wait(timeout=10)
            results.append(record_investigation_failure(inc.a, outcome, model="m"))
        except BaseException as exc:             # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert errors == []
    assert results.count(FailureRecordResult.RECORDED) == 1
    assert results.count(FailureRecordResult.DUPLICATE) == 4
    assert count("investigation_failures") == 1


def test_concurrent_distinct_failures_are_all_recorded(inc):
    errors, barrier = [], threading.Barrier(5)

    def worker():
        try:
            barrier.wait(timeout=10)
            record_investigation_failure(inc.a, failure(), model="m")
        except BaseException as exc:             # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert errors == [] and count("investigation_failures") == 5


# ------------------------- serialization, bounds, decode --------------------

def max_details():
    return tuple(FailureDetail(("evidence." + "p" * 111), "c" * 64, 999) for _ in range(20))


def test_safe_details_round_trip_exactly(inc):
    details = (FailureDetail("summary", "string_too_long"),
               FailureDetail("evidence[0].telemetry_id", "missing"),
               FailureDetail("evidence", "invalid_citations", 7),
               FailureDetail("model", "http_status", 503))
    original = failure(category=FailureCategory.MODEL_CLIENT, reason="model_timeout",
                       retryable=True, details=details)
    record_investigation_failure(inc.a, original, model="gemini-3.8-flash")
    stored = latest_failure(inc.a)
    assert stored.failure == original and stored.failure.details == details
    assert stored.failure.details[0].number is None
    assert stored.incident_id == inc.a and stored.model == "gemini-3.8-flash"
    assert isinstance(stored.id, int) and stored.created_ts.endswith("+00:00")


def test_maximum_boundary_diagnostics_fit_in_4096_utf8_bytes(inc):
    original = failure(details=max_details())
    assert len(original.details) == 20
    record_investigation_failure(inc.a, original, model="m")
    stored_json = sql("SELECT details_json FROM investigation_failures")[0][0]
    assert len(stored_json.encode("utf-8")) <= 4096
    assert len(stored_json.encode("utf-8")) == 3921                  # the worst case
    assert latest_failure(inc.a).failure == original


def test_details_are_rejected_not_truncated_when_over_the_byte_limit(inc, monkeypatch):
    original = failure(details=max_details())
    size = 3921
    monkeypatch.setattr(db, "MAX_DETAILS_JSON_BYTES", size)
    assert record_investigation_failure(inc.a, original, model="m") is FailureRecordResult.RECORDED
    other = failure(details=max_details())
    monkeypatch.setattr(db, "MAX_DETAILS_JSON_BYTES", size - 1)
    with pytest.raises(PersistenceError) as info:
        record_investigation_failure(inc.b, other, model="m")
    assert "details_too_large" in str(info.value)
    assert count("investigation_failures") == 1 and status_of(inc.b) == "open"


_INSERT_FAILURE_SQL = (
    "INSERT INTO investigation_failures (incident_id, correlation_id, category, "
    "reason, retryable, details_json, model, created_ts) VALUES (?,?,?,?,?,?,?,?)")
_COLUMNS = ("incident_id", "correlation_id", "category", "reason", "retryable",
            "details_json", "model", "created_ts")


def _raw_failure_row(incident_id, **overrides):
    row = {"incident_id": incident_id, "correlation_id": "abcdef012345",
           "category": "schema_invalid", "reason": "schema_violation", "retryable": 0,
           "details_json": "[]", "model": None, "created_ts": "2026-11-10T14:00:00+00:00"}
    row.update(overrides)
    return tuple(row[c] for c in _COLUMNS)


def test_sql_constraints_are_defense_in_depth(inc):
    sql(_INSERT_FAILURE_SQL, _raw_failure_row(inc.a), write=True)     # a valid row is accepted
    bad_rows = {
        "uppercase_correlation": {"correlation_id": "ABCDEF012346"},
        "short_correlation": {"correlation_id": "abc"},
        "non_hex_correlation": {"correlation_id": "zzzzzzzzzzzz"},
        "unknown_category": {"correlation_id": "000000000001", "category": "free_text"},
        "uppercase_reason": {"correlation_id": "000000000002", "reason": "BadReason"},
        "empty_reason": {"correlation_id": "000000000003", "reason": ""},
        "bad_retryable": {"correlation_id": "000000000004", "retryable": 2},
        "oversized_details": {"correlation_id": "000000000005",
                              "details_json": "[" + "0," * 2100 + "0]"},
        "long_model": {"correlation_id": "000000000006", "model": "m" * 129},
        "bad_timestamp": {"correlation_id": "000000000007", "created_ts": "yesterday"},
        "duplicate_correlation": {},                                  # same id as the valid row
    }
    for name, overrides in bad_rows.items():
        with pytest.raises(sqlite3.IntegrityError):
            sql(_INSERT_FAILURE_SQL, _raw_failure_row(inc.a, **overrides), write=True)
    assert count("investigation_failures") == 1


@pytest.mark.parametrize("column,value", [
    ("details_json", "this is not json"),
    ("details_json", '{"a": 1}'),
    ("details_json", '[["only", "two"]]'),
    ("details_json", '[["bad path with spaces", "ok", null]]'),
    ("details_json", '[["path", "Bad-Code", null]]'),
    ("details_json", '[["path", "code", 1000]]'),
    ("details_json", '[["path", "code", true]]'),
    ("details_json", json.dumps([["p", "c", None]] * 21)),
    ("model", "bad model!"),
])
def test_corrupted_stored_rows_are_detected_without_leaking_content(inc, column, value):
    record_investigation_failure(inc.a, failure(), model="m")
    row_id = sql("SELECT id FROM investigation_failures")[0][0]
    sql(f"UPDATE investigation_failures SET {column} = ? WHERE id = ?", (value, row_id), write=True)
    with pytest.raises(StoredFailureCorruptError) as info:
        latest_failure(inc.a)
    assert str(info.value) == f"stored failure record {row_id} is corrupt"


def test_an_intact_record_is_not_flagged(inc):
    record_investigation_failure(inc.a, failure(), model="m")
    assert latest_failure(inc.a) is not None


# ------------------------------- strict inputs ------------------------------

@pytest.mark.parametrize("bad", [None, {"summary": "x"}, "failure", 5, [],
                                 InvestigationFailure, success_outcome()])
def test_failure_writer_accepts_only_typed_failures(inc, bad):
    with pytest.raises(TypeError):
        record_investigation_failure(inc.a, bad, model="m")
    assert count("investigation_failures") == 0 and status_of(inc.a) == "open"


@pytest.mark.parametrize("bad", [None, {"summary": "x"}, "success", 5, [],
                                 InvestigationSuccess, failure()])
def test_success_writer_accepts_only_typed_successes(inc, bad):
    with pytest.raises(TypeError):
        record_investigation_success(inc.a, bad, model="m")
    assert count("assessments") == 0 and status_of(inc.a) == "open"


@pytest.mark.parametrize("bad", [None, {"x": 1}, "s", failure().category])
def test_apply_outcome_still_rejects_untyped_outcomes(inc, bad):
    with pytest.raises(TypeError):
        agent.apply_outcome(inc.a, bad, model="m")
    assert count("assessments") == 0 and count("investigation_failures") == 0


def test_apply_outcome_return_contract_is_unchanged(inc):
    assert agent.apply_outcome(inc.a, success_outcome(), model="m") is None
    typed_failure = failure()
    assert agent.apply_outcome(inc.b, typed_failure, model="m") is typed_failure
    # A replayed failure is still handed back (the writer reports DUPLICATE).
    assert agent.apply_outcome(inc.b, typed_failure, model="m") is typed_failure
    assert count("investigation_failures") == 1


# ------------------------ sensitive data never persists ---------------------

RAW_MODEL = "RAW-MODEL-SENTINEL-71"
TELEMETRY = "TELEMETRY-SENTINEL-72"
STATE = "OPAQUE-STATE-SENTINEL-73"
KEY_NAME = "KEY-NAME-SENTINEL-74"
PROVIDER = "PROVIDER-ERROR-SENTINEL-75"
FABRICATED_ID = 918273645


def storage_dump():
    return json.dumps({t: sql(f"SELECT * FROM {t}") for t in
                       ("investigation_failures", "assessments")}, default=str)


@pytest.fixture
def run_ctx(temp_db, seed_events, make_event):
    ids = seed_events([make_event(timestamp=ts(14), host=HOST, event_id=4104, process="a.exe",
                                  pid=1, command_line=TELEMETRY)])
    incident_id = temp_db.create_incident_if_new("R9", HOST, 1, "t", "high", ids)
    return SimpleNamespace(db=temp_db, id=incident_id, ids=ids,
                           incident=temp_db.get_incident(incident_id),
                           events=temp_db.get_events_for_incident(incident_id))


def report_text(*ids, **extra):
    data = {"summary": RAW_MODEL, "severity": "high", "confidence": 0.5,
            "observations": [RAW_MODEL], "interpretations": [], "timeline": [],
            "evidence": [{"telemetry_id": i, "why": RAW_MODEL} for i in ids],
            "recommended_next_steps": [], "uncertainty_note": "u"}
    data.update(extra)
    return json.dumps(data)


@pytest.mark.parametrize("final_text", [
    RAW_MODEL + " this is not json " + TELEMETRY,
    report_text(918273645, 1),                                  # fabricated citation
    report_text(1, **{KEY_NAME: RAW_MODEL}),                    # model-chosen key name
    report_text(severity=RAW_MODEL),                            # schema violation with text
    "[" + RAW_MODEL + "]",
    "",
])
def test_no_sensitive_text_enters_failure_storage(run_ctx, final_text):
    state = OpaqueState(object(), {"role": "assistant", "secret": STATE})
    client = ScriptedClient([respond_text("done"), ModelResponse(text=final_text, state=state)])
    outcome = agent.investigate(run_ctx.incident, run_ctx.events, client=client)
    assert isinstance(outcome, InvestigationFailure)
    agent.apply_outcome(run_ctx.id, outcome, model="gemini-3.8-flash")
    dump = storage_dump()
    for sentinel in (RAW_MODEL, TELEMETRY, STATE, KEY_NAME, str(FABRICATED_ID),
                     "Traceback", "Authorization", "Bearer", "system prompt",
                     "SECURITY RULES", "<telemetry>"):
        assert sentinel not in dump, sentinel
    assert count("assessments") == 0 and count("investigation_failures") == 1


def test_no_provider_error_text_or_credentials_enter_failure_storage(run_ctx):
    from app.model_client import ModelClientError  # noqa: F401
    from app.openai_adapter import OpenAICompatibleClient, SdkBindings

    class StatusError(Exception):
        def __init__(self, status_code, message):
            super().__init__(message)
            self.status_code = status_code

    class Other(Exception):
        pass

    def create(**kwargs):
        raise StatusError(503, PROVIDER + " Authorization: Bearer sk-live-SECRET-76 " + TELEMETRY)

    bindings = SdkBindings(
        client=SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create))),
        timeout_error=Other, rate_limit_error=Other, auth_errors=(Other,),
        status_error=StatusError, connection_error=Other)
    adapter = OpenAICompatibleClient(model="m", timeout_seconds=30, bindings=bindings)
    outcome = agent.investigate(run_ctx.incident, run_ctx.events, client=adapter)
    assert outcome.category is FailureCategory.MODEL_CLIENT
    agent.apply_outcome(run_ctx.id, outcome, model="m")
    dump = storage_dump()
    for sentinel in (PROVIDER, "sk-live-SECRET-76", "Bearer", "Authorization", TELEMETRY):
        assert sentinel not in dump
    stored = latest_failure(run_ctx.id)
    assert stored.failure.reason == "model_provider" and stored.failure.retryable is True
    assert stored.failure.details == (FailureDetail("model", "http_status"),
                                      FailureDetail("model", "http_status", 503))


def test_successful_reports_still_land_only_in_assessments(run_ctx):
    client = ScriptedClient([respond_text("done"), respond_text(report_text(run_ctx.ids[0]))])
    outcome = agent.investigate(run_ctx.incident, run_ctx.events, client=client)
    assert outcome.ok
    assert agent.apply_outcome(run_ctx.id, outcome, model="m") is None
    assert count("assessments") == 1 and count("investigation_failures") == 0
    assert status_of(run_ctx.id) == "investigated"


# ---------------------------- no model client / network ---------------------

def test_persistence_uses_no_model_client_and_no_network(inc):
    with pytest.raises(AssertionError, match="default model client"):
        agent._default_client()                       # the conftest guard is active
    with pytest.raises(AssertionError):               # and so is the network block
        socket.getaddrinfo("example.invalid", 80)
    record_investigation_failure(inc.a, failure(), model="m")
    record_investigation_success(inc.b, success_outcome(), model="m")
    from pathlib import Path
    source = Path(db.__file__).read_text(encoding="utf-8")
    assert "openai" not in source and "import socket" not in source

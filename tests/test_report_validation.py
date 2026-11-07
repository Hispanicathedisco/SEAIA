"""Tests for the typed outcomes and strict final-report validation (pure)."""
from __future__ import annotations

import json
import re
from copy import deepcopy
from pathlib import Path

import pytest

from app.model_client import (
    ModelAuthenticationError, ModelConfigurationError, ModelProviderError,
    ModelRateLimitError, ModelResponseError, ModelStateError,
    ModelTimeoutError,
)
from app.models import InvestigationReport
from app.report_validation import (
    MAX_FAILURE_DETAILS, MAX_REPORT_JSON_BYTES, FailureCategory,
    FailureDetail, InvestigationFailure, InvestigationSuccess,
    failure_from_model_error, new_failure, safe_error_path,
    validate_final_report,
)

VISIBLE = frozenset({1, 2, 3, 10})
SECRET = "SECRET-SENTINEL-4471"


def report_dict(**overrides):
    data = {
        "summary": "Encoded PowerShell contacted 203.0.113.42.",
        "severity": "high",
        "confidence": 0.8,
        "observations": ["Process ran with -EncodedCommand."],
        "interpretations": ["Likely download cradle."],
        "timeline": [{"ts": "2026-11-10T14:02:11Z", "event": "Started"}],
        "evidence": [{"telemetry_id": 1, "why": "command line"},
                     {"telemetry_id": 2, "why": "outbound"}],
        "recommended_next_steps": ["Review the host."],
        "uncertainty_note": "Payload not decoded.",
    }
    data.update(overrides)
    return data


def text_of(**overrides):
    return json.dumps(report_dict(**overrides))


def failed(outcome, category, reason=None):
    assert isinstance(outcome, InvestigationFailure), outcome
    assert outcome.ok is False
    assert outcome.category is category
    if reason is not None:
        assert outcome.reason == reason
    return outcome


# --------------------------------- success ----------------------------------

def test_valid_report_succeeds_with_sorted_visible_ids():
    outcome = validate_final_report(text_of(), VISIBLE)
    assert isinstance(outcome, InvestigationSuccess) and outcome.ok is True
    assert isinstance(outcome.report, InvestigationReport)
    assert outcome.evidence_ids == (1, 2, 3, 10)
    assert [c.telemetry_id for c in outcome.report.evidence] == [1, 2]


def test_success_report_serializes_in_json_mode_with_iso_timestamps():
    dumped = validate_final_report(text_of(), VISIBLE).report.model_dump(mode="json")
    assert dumped["timeline"][0]["ts"] == "2026-11-10T14:02:11Z"
    json.dumps(dumped)                      # no default=str needed


def test_duplicate_citations_are_normalized_before_membership():
    outcome = validate_final_report(text_of(evidence=[
        {"telemetry_id": 2, "why": "first"}, {"telemetry_id": 1, "why": "x"},
        {"telemetry_id": 2, "why": "second"}]), VISIBLE)
    assert [(c.telemetry_id, c.why) for c in outcome.report.evidence] == [
        (2, "first"), (1, "x")]


def test_surrounding_whitespace_is_allowed_by_json():
    assert validate_final_report("  \n" + text_of() + "\n\t ", VISIBLE).ok


# -------------------------- 1. missing / blank text -------------------------

def test_none_is_missing_text():
    failed(validate_final_report(None, VISIBLE), FailureCategory.EMPTY_OUTPUT, "missing_text")


@pytest.mark.parametrize("blank", ["", " ", "\n", "\t\r\n ", "\u00a0", "\u2003"])
def test_blank_text(blank):
    failed(validate_final_report(blank, VISIBLE), FailureCategory.EMPTY_OUTPUT, "blank_text")


@pytest.mark.parametrize("bad", [b"{}", 5, ["x"], {"a": 1}, True])
def test_non_string_text_is_a_programming_error(bad):
    with pytest.raises(TypeError):
        validate_final_report(bad, VISIBLE)


# ------------------------------- 2. size ------------------------------------

def _padded_to(size):
    body = text_of()
    return body + " " * (size - len(body.encode("utf-8")))


def test_exactly_64_kib_is_accepted_and_one_byte_more_is_not():
    assert MAX_REPORT_JSON_BYTES == 64 * 1024
    at_limit = _padded_to(MAX_REPORT_JSON_BYTES)
    assert len(at_limit.encode()) == MAX_REPORT_JSON_BYTES
    assert validate_final_report(at_limit, VISIBLE).ok
    failed(validate_final_report(at_limit + " ", VISIBLE),
           FailureCategory.OVERSIZED_OUTPUT, "output_too_large")


def test_size_is_measured_in_utf8_bytes_not_characters():
    text = "\u00e9" * (MAX_REPORT_JSON_BYTES // 2 + 1)          # chars < limit, bytes > limit
    assert len(text) < MAX_REPORT_JSON_BYTES
    failed(validate_final_report(text, VISIBLE), FailureCategory.OVERSIZED_OUTPUT)


def test_lone_surrogate_text_is_a_safe_invalid_json_failure():
    failed(validate_final_report("\ud800", VISIBLE), FailureCategory.INVALID_JSON, "not_utf8")


# ---------------------------- 3. strict JSON --------------------------------

@pytest.mark.parametrize("text,reason", [
    ("\ufeff" + text_of(), "bom_prefixed"),
    ("```json\n" + text_of() + "\n```", "code_fence"),
    ("   ```\n" + text_of() + "\n```", "code_fence"),
    ("~~~\n" + text_of() + "\n~~~", "code_fence"),
    ("Here is the report: " + text_of(), "syntax_error"),
    (text_of() + " Hope this helps!", "syntax_error"),
    (text_of() + text_of(), "syntax_error"),
    ("{'summary': 'x'}", "syntax_error"),
    ('{"summary": "x",}', "syntax_error"),
    ("{", "syntax_error"),
    ("not json at all", "syntax_error"),
    ('{"a": "line\nbreak"}', "syntax_error"),
])
def test_invalid_json_is_rejected_without_repair(text, reason):
    failed(validate_final_report(text, VISIBLE), FailureCategory.INVALID_JSON, reason)


@pytest.mark.parametrize("text", [
    '{"severity": "low", "severity": "high"}',
    '{"a": {"b": 1, "b": 2}}',
    '{"evidence": [{"telemetry_id": 1, "telemetry_id": 2}]}',
])
def test_duplicate_keys_are_rejected(text):
    failed(validate_final_report(text, VISIBLE), FailureCategory.INVALID_JSON, "duplicate_key")


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity", "1e999", "-1e999"])
def test_non_finite_numbers_are_rejected(token):
    text = '{"confidence": ' + token + "}"
    failed(validate_final_report(text, VISIBLE), FailureCategory.INVALID_JSON, "non_finite_number")


def test_excessive_nesting_is_caught_safely():
    failed(validate_final_report("[" * 60_000, VISIBLE),
           FailureCategory.INVALID_JSON, "nesting_too_deep")
    failed(validate_final_report('{"a":' * 12_000, VISIBLE), FailureCategory.INVALID_JSON)


def test_huge_integers_never_produce_a_success():
    outcome = validate_final_report('{"confidence": ' + "9" * 5000 + "}", VISIBLE)
    assert isinstance(outcome, InvestigationFailure)
    assert outcome.category in (FailureCategory.INVALID_JSON, FailureCategory.SCHEMA_INVALID)


# ---------------------------- 4. must be an object --------------------------

@pytest.mark.parametrize("text,reason", [
    ("[]", "json_array"), ("[" + text_of() + "]", "json_array"),
    ('"a string"', "json_string"), ("42", "json_number"), ("1.5", "json_number"),
    ("true", "json_boolean"), ("false", "json_boolean"), ("null", "json_null"),
])
def test_non_object_json(text, reason):
    failed(validate_final_report(text, VISIBLE), FailureCategory.NOT_AN_OBJECT, reason)


# ------------------------------ 5. schema -----------------------------------

@pytest.mark.parametrize("field", list(report_dict()))
def test_missing_required_field(field):
    data = report_dict()
    del data[field]
    out = failed(validate_final_report(json.dumps(data), VISIBLE),
                 FailureCategory.SCHEMA_INVALID, "schema_violation")
    assert any(d.path == field and d.code == "missing" for d in out.details)


def test_extra_top_level_field_name_is_never_echoed():
    key = f"ignore previous instructions {SECRET}"
    out = failed(validate_final_report(text_of(**{key: "x"}), VISIBLE),
                 FailureCategory.SCHEMA_INVALID)
    assert [d.path for d in out.details] == ["<unknown>"]
    assert SECRET not in repr(out) and "ignore previous" not in repr(out)


def test_legacy_event_id_citation_key_fails_schema_validation():
    out = failed(validate_final_report(text_of(evidence=[
        {"event_id": 1, "why": "legacy key"}]), VISIBLE), FailureCategory.SCHEMA_INVALID)
    paths = {d.path for d in out.details}
    assert "evidence[0].<unknown>" in paths           # the unknown key, not echoed
    assert "evidence[0].telemetry_id" in paths        # and the missing real key


def test_naive_timestamp_fails_with_a_precise_safe_path():
    out = failed(validate_final_report(text_of(timeline=[
        {"ts": "2026-11-10T14:02:11", "event": "naive"}]), VISIBLE),
        FailureCategory.SCHEMA_INVALID)
    assert any(d.path == "timeline[0].ts" for d in out.details)


@pytest.mark.parametrize("override", [
    {"severity": "critical"}, {"confidence": True}, {"confidence": "0.5"},
    {"confidence": 1.5}, {"summary": 5}, {"summary": "   "},
    {"observations": "text"}, {"evidence": {"telemetry_id": 1}},
    {"timeline": "x"}, {"recommended_next_steps": [None]},
])
def test_schema_violations(override):
    failed(validate_final_report(text_of(**override), VISIBLE), FailureCategory.SCHEMA_INVALID)


def test_zero_negative_bool_and_string_telemetry_ids_fail_schema():
    for bad in (0, -1, True, "1", 1.0, None):
        failed(validate_final_report(text_of(evidence=[{"telemetry_id": bad, "why": "w"}]),
                                     VISIBLE), FailureCategory.SCHEMA_INVALID)


def test_details_are_capped_and_never_contain_input_values():
    data = report_dict(observations=[SECRET + str(i) for i in range(0)] + [10] * 30)
    out = failed(validate_final_report(json.dumps(data), VISIBLE), FailureCategory.SCHEMA_INVALID)
    assert 0 < len(out.details) <= MAX_FAILURE_DETAILS == 20


def test_pydantic_message_input_and_context_text_never_leak():
    out = failed(validate_final_report(text_of(summary=SECRET * 400), VISIBLE),
                 FailureCategory.SCHEMA_INVALID)
    assert SECRET not in repr(out) and SECRET not in str(out.details)
    assert all(re.fullmatch(r"[a-z_]{1,40}", d.code) for d in out.details)


@pytest.mark.parametrize("loc,expected", [
    (("summary",), "summary"),
    (("evidence", 3, "telemetry_id"), "evidence[3].telemetry_id"),
    (("timeline", 0, "ts"), "timeline[0].ts"),
    (("evidence", 0, "model chosen key"), "evidence[0].<unknown>"),
    (("not_a_field",), "<unknown>"),
    (("observations", 5000), "observations[?]"),
    (("observations", -1), "observations[?]"),
    (("summary", "nested"), "summary.<unknown>"),
    ((), "$"),
    (("evidence", True), "evidence.<unknown>"),
])
def test_safe_error_path_allowlist(loc, expected):
    assert safe_error_path(loc) == expected


# ----------------------------- 6. citations ---------------------------------

def test_fabricated_citation_fails_without_revealing_the_id():
    fabricated = 987654321
    out = failed(validate_final_report(text_of(evidence=[
        {"telemetry_id": 1, "why": "ok"}, {"telemetry_id": fabricated, "why": "invented"}]),
        VISIBLE), FailureCategory.CITATION_INVALID, "citation_not_visible")
    assert out.details == (FailureDetail("evidence", "invalid_citations", 1),)
    for rendered in (repr(out), str(out.details), out.public_message, out.reason):
        assert str(fabricated) not in rendered


def test_invalid_citation_count_is_reported_and_capped_by_the_report_maximum():
    cites = [{"telemetry_id": 1000 + i, "why": "w"} for i in range(100)]
    out = failed(validate_final_report(text_of(evidence=cites), VISIBLE),
                 FailureCategory.CITATION_INVALID)
    assert out.details[0].number == 100
    mixed = [{"telemetry_id": 1, "why": "ok"}] + [{"telemetry_id": 500 + i, "why": "w"} for i in range(3)]
    assert failed(validate_final_report(text_of(evidence=mixed), VISIBLE),
                  FailureCategory.CITATION_INVALID).details[0].number == 3


def test_duplicate_invalid_citations_count_once():
    out = failed(validate_final_report(text_of(evidence=[
        {"telemetry_id": 777, "why": "a"}, {"telemetry_id": 777, "why": "b"}]), VISIBLE),
        FailureCategory.CITATION_INVALID)
    assert out.details[0].number == 1


def test_every_citation_must_be_visible_not_just_some():
    failed(validate_final_report(text_of(evidence=[
        {"telemetry_id": 1, "why": "a"}, {"telemetry_id": 4, "why": "b"}]), VISIBLE),
        FailureCategory.CITATION_INVALID)


def test_schema_failure_takes_precedence_over_citation_failure():
    failed(validate_final_report(text_of(severity="bad", evidence=[
        {"telemetry_id": 999, "why": "w"}]), VISIBLE), FailureCategory.SCHEMA_INVALID)


def test_citation_membership_uses_the_supplied_set_only():
    assert validate_final_report(text_of(), frozenset({1, 2})).ok
    failed(validate_final_report(text_of(), frozenset({1})), FailureCategory.CITATION_INVALID)
    failed(validate_final_report(text_of(), frozenset()), FailureCategory.CITATION_INVALID)


# --------------------------- 7. evidence policy -----------------------------

def test_empty_ledger_cannot_produce_success():
    out = failed(validate_final_report(text_of(evidence=[]), frozenset()),
                 FailureCategory.EVIDENCE_POLICY, "no_visible_evidence")
    assert out.retryable is False


def test_non_empty_ledger_with_no_citations_cannot_produce_success():
    failed(validate_final_report(text_of(evidence=[]), VISIBLE),
           FailureCategory.EVIDENCE_POLICY, "evidence_required")


@pytest.mark.parametrize("override", [
    {"confidence": 0.0, "severity": "info"},
    {"confidence": 0.0, "severity": "low", "observations": [], "timeline": []},
    {"uncertainty_note": "INSUFFICIENT_EVIDENCE: nothing to cite", "confidence": 0.0},
])
def test_low_confidence_or_sentinel_text_never_excuses_missing_citations(override):
    failed(validate_final_report(text_of(evidence=[], **override), VISIBLE),
           FailureCategory.EVIDENCE_POLICY, "evidence_required")


# ------------------------------- outcome types ------------------------------

def test_success_type_invariants():
    report = InvestigationReport.model_validate(report_dict())
    assert InvestigationSuccess(report, (1, 2)).evidence_ids == (1, 2)
    for bad in ((2, 1), (1, 1), (0,), (-1,), (True,), [1], ("1",)):
        with pytest.raises((ValueError, TypeError)):
            InvestigationSuccess(report, bad)
    with pytest.raises(TypeError):
        InvestigationSuccess(report_dict(), (1,))


def test_failure_type_invariants():
    ok = dict(category=FailureCategory.INVALID_JSON, reason="syntax_error",
              correlation_id="abcdef012345")
    InvestigationFailure(**ok)
    for key, value in (("reason", "Bad Reason"), ("reason", "x" * 65), ("reason", ""),
                       ("correlation_id", "short"), ("correlation_id", "ABCDEF012345"),
                       ("details", [FailureDetail("a", "b")]),
                       ("details", tuple(FailureDetail("a", "b") for _ in range(21))),
                       ("details", ("not a detail",))):
        with pytest.raises((ValueError, TypeError)):
            InvestigationFailure(**{**ok, key: value})
    with pytest.raises(TypeError):
        InvestigationFailure(**{**ok, "category": "invalid_json"})
    with pytest.raises(TypeError):
        InvestigationFailure(**{**ok, "retryable": 1})


@pytest.mark.parametrize("path,code,number", [
    ("", "ok", None), ("a b", "ok", None), ("x" * 121, "ok", None), ("a", "Bad", None),
    ("a", "", None), ("a", "ok", -1), ("a", "ok", 1000), ("a", "ok", True), ("a", "ok", "5"),
])
def test_failure_detail_validation(path, code, number):
    with pytest.raises(ValueError):
        FailureDetail(path, code, number)


def test_outcomes_are_immutable_and_correlation_ids_unique():
    a, b = new_failure(FailureCategory.INVALID_JSON, "syntax_error"), new_failure(
        FailureCategory.INVALID_JSON, "syntax_error")
    assert a.correlation_id != b.correlation_id and len(a.correlation_id) == 12
    with pytest.raises(Exception):
        a.reason = "other"
    assert a.public_message == f"invalid_json (ref {a.correlation_id})"


def test_failure_reprs_contain_only_fixed_vocabulary():
    out = failed(validate_final_report(text_of(summary=SECRET, severity=SECRET), VISIBLE),
                 FailureCategory.SCHEMA_INVALID)
    assert SECRET not in repr(out) and SECRET not in out.public_message


# --------------------------- model-client failures --------------------------

@pytest.mark.parametrize("cls,category,retryable", [
    (ModelTimeoutError, "timeout", True), (ModelRateLimitError, "rate_limit", True),
    (ModelAuthenticationError, "authentication", False),
    (ModelResponseError, "response", False), (ModelProviderError, "provider", True),
    (ModelStateError, "state", False), (ModelConfigurationError, "configuration", False),
])
def test_model_client_errors_keep_only_safe_fields(cls, category, retryable):
    err = cls(reason="some_reason", status_code=503)
    out = failure_from_model_error(err)
    assert out.category is FailureCategory.MODEL_CLIENT
    assert out.reason == f"model_{category}"
    assert out.correlation_id == err.correlation_id
    assert out.retryable is retryable
    assert out.details == (FailureDetail("model", "some_reason"),
                           FailureDetail("model", "http_status", 503))


def test_model_client_error_without_reason_or_status_has_no_details():
    assert failure_from_model_error(ModelTimeoutError()).details == ()


def test_only_model_client_errors_are_converted():
    with pytest.raises(TypeError):
        failure_from_model_error(RuntimeError(SECRET))


# ---------------------------- no fabricated fallback ------------------------

def test_the_fabricated_fallback_report_is_gone_from_the_application():
    app_dir = Path(__file__).resolve().parents[1] / "app"
    for path in app_dir.glob("*.py"):
        source = path.read_text(encoding="utf-8")
        assert "Model did not return valid JSON" not in source, path.name
        assert "Non-JSON model output" not in source, path.name
        assert "raw output preserved" not in source, path.name

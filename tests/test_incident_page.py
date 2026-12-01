"""Presentation-layer tests: view models, stored-report validation, and direct
Jinja rendering with autoescape. No FastAPI, no model client, no network."""
from __future__ import annotations

import dataclasses
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import markupsafe
import pytest
from jinja2 import Environment, FileSystemLoader, meta, select_autoescape

import app.db as db
import app.incident_page as ip
from app.config import settings
from app.db import StoredFailure
from app.incident_page import (
    CATEGORY_MESSAGES, FailureView, IncidentPageView, ReportView,
    build_failure_view, build_incident_page, build_index_rows,
    build_report_view, load_incident_page,
)
from app.report_validation import (FailureCategory, FailureDetail,
                                   InvestigationFailure, new_failure)

TEMPLATE_DIR = Path(__file__).resolve().parents[1] / "app" / "templates"
HOST = "WIN11-LAB"
HOSTILE = '<script>alert(1)</script><img src=x onerror=alert(1)>"\'&'
REFERENCE = "abcdef012345"
LEGACY = "LEGACY-SENTINEL-4471"
MODEL_ID = "secret-model-identifier-9"
REASON = "fixed_reason_code_sentinel"
DETAIL_PATH = "detail.path.sentinel"
DETAIL_CODE = "detail_code_sentinel"

ALLOWED_CLASS_TOKENS = {
    "sev-high", "sev-medium", "sev-low", "sev-info", "sev-unknown", "badge",
    "status-open", "status-investigated", "status-error", "status-other",
    "panel", "panel-error", "panel-current", "panel-warning",
    "panel-historical", "hint",
    # Literal layout classes introduced by the UI modernization (app/static/seaia.css).
    # They appear only as literals in the templates, never from data.
    "skip-link", "shell", "sidebar", "brand", "brand-mark", "brand-text", "brand-name",
    "brand-sub", "nav", "nav-link", "signed-in", "content", "page-header", "page-lead",
    "back-link", "card", "action-card", "action-note", "meta-grid", "meta-item",
    "meta-label", "meta-value", "visually-hidden", "table-scroll", "data-table",
    "data-table-wide", "cell-nowrap", "cell-title", "cell-rule", "cell-host", "rule-label", "button",
    "button-primary", "button-secondary", "button-compact", "system-health",
    "health-updated", "model-grid", "model-card",
    "report-summary", "report-meta", "report-list", "uncertainty", "panel-tag",
    "empty-state", "field-label", "field-help", "code-sample", "form-actions", "notice",
    "notice-warning",
    "investigation-overlay", "investigation-dialog", "investigation-spinner",
    "investigation-dots", "investigation-progress",
}


def jinja_env():
    return Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)),
                       autoescape=select_autoescape(["html"]))


def render_incident(page, user="analyst"):
    return jinja_env().get_template("incident.html").render(user=user, page=page)


def class_tokens(html):
    tokens = set()
    for value in re.findall(r'class="([^"]*)"', html):
        tokens.update(value.split())
    return tokens


def escaped(text):
    return str(markupsafe.escape(text))


def valid_report(**overrides):
    data = {
        "summary": "Encoded PowerShell contacted an external host.",
        "severity": "high", "confidence": 0.7,
        "observations": ["Encoded command observed."],
        "interpretations": ["Possible download cradle."],
        "timeline": [{"ts": "2026-11-10T14:02:11Z", "event": "Started"}],
        "evidence": [{"telemetry_id": 1, "why": "command line"}],
        "recommended_next_steps": ["Review the host."],
        "uncertainty_note": "Payload not decoded.",
    }
    data.update(overrides)
    return data


def report_text(**overrides):
    return json.dumps(valid_report(**overrides))


def row(text, model="gemini-3.8-flash", ts="2026-11-10T14:04:00+00:00", id_=1):
    return {"id": id_, "model": model, "report_json": text, "ts": ts}


def stored(category=FailureCategory.SCHEMA_INVALID, retryable=False, **kwargs):
    failure = new_failure(
        category, REASON, retryable=retryable, correlation_id=REFERENCE,
        details=(FailureDetail(DETAIL_PATH, DETAIL_CODE, 3),))
    fields = dict(id=7, incident_id=1, failure=failure, model=MODEL_ID,
                  created_ts="2026-11-10T14:05:06+00:00")
    fields.update(kwargs)
    return StoredFailure(**fields)


def incident_dict(status="open", **overrides):
    data = {"id": 1, "rule": "R1", "host": HOST, "pid": 4412, "title": "Encoded PowerShell",
            "severity": "high", "status": status}
    data.update(overrides)
    return data


def walk(obj):
    yield obj
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        for f in dataclasses.fields(obj):
            yield from walk(getattr(obj, f.name))
    elif isinstance(obj, dict):
        for value in obj.values():
            yield from walk(value)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            yield from walk(item)


# ============================== FailureView ==================================

def test_failure_view_has_exactly_the_approved_fields_and_is_slotted_and_frozen():
    assert [f.name for f in dataclasses.fields(FailureView)] == [
        "message", "category", "reference", "retry_note", "occurred_at"]
    assert hasattr(FailureView, "__slots__")
    view = build_failure_view(stored())
    with pytest.raises(dataclasses.FrozenInstanceError):
        view.message = "changed"
    # A frozen+slotted dataclass refuses new attributes (CPython raises
    # TypeError from the generated __setattr__, AttributeError elsewhere).
    with pytest.raises((AttributeError, TypeError)):
        view.extra = "x"
    assert not hasattr(view, "__dict__")


def test_category_messages_are_exhaustive_fixed_and_distinct():
    assert len(FailureCategory) == 9
    assert set(CATEGORY_MESSAGES) == set(FailureCategory)
    texts = list(CATEGORY_MESSAGES.values())
    assert len(set(texts)) == 9 and all(t.strip() and "{" not in t for t in texts)


@pytest.mark.parametrize("category", list(FailureCategory))
@pytest.mark.parametrize("retryable", [True, False])
def test_every_category_and_retry_wording(category, retryable):
    view = build_failure_view(stored(category=category, retryable=retryable))
    assert view == FailureView(
        message=CATEGORY_MESSAGES[category], category=category.value,
        reference=REFERENCE,
        retry_note=ip.RETRY_MAY_HELP if retryable else ip.RETRY_UNLIKELY,
        occurred_at="2026-11-10 14:05:06 UTC")


def test_failure_view_exposes_no_reason_details_model_or_original_objects():
    view = build_failure_view(stored(category=FailureCategory.CITATION_INVALID))
    text = repr(view) + json.dumps(dataclasses.asdict(view))
    for secret in (REASON, DETAIL_PATH, DETAIL_CODE, MODEL_ID):
        assert secret not in text
    for item in walk(view):
        assert not isinstance(item, (StoredFailure, InvestigationFailure, FailureDetail))


@pytest.mark.parametrize("bad", [None, "failure", {"failure": 1}, 5, new_failure(
    FailureCategory.INVALID_JSON, "syntax_error"), SimpleNamespace(failure=None)])
def test_only_a_real_stored_failure_can_become_a_failure_view(bad):
    assert build_failure_view(bad) is None


def test_tampered_reference_or_category_is_never_accepted():
    for attribute, value in (("correlation_id", "<script>alert(1)</script>"),
                             ("correlation_id", "ABCDEF012345"),
                             ("correlation_id", "short"),
                             ("category", "made_up_category"),
                             ("category", "schema_invalid"),         # a plain string, not the enum
                             ("retryable", "yes")):
        item = stored()
        object.__setattr__(item.failure, attribute, value)
        assert build_failure_view(item) is None, (attribute, value)


@pytest.mark.parametrize("value,expected", [
    ("2026-11-10T14:05:06+00:00", "2026-11-10 14:05:06 UTC"),
    ("2026-11-10T09:05:06-05:00", "2026-11-10 14:05:06 UTC"),
    ("2026-11-10T14:05:06", None),                 # naive
    ("not a time", None), ("", None), (None, None), (5, None), ("x" * 41, None),
])
def test_utc_formatting(value, expected):
    assert ip.format_utc(value) == expected


def test_unparseable_stored_time_only_drops_the_time_never_the_panel():
    view = build_failure_view(stored(created_ts="garbage"))
    assert view is not None and view.occurred_at is None


# ============================ stored-report validation =======================

def test_valid_stored_report_becomes_a_json_mode_report_view():
    view = build_report_view(row(report_text()))
    assert isinstance(view, ReportView)
    assert view.report == InvestigationReportRoundTrip.dump(valid_report())
    assert view.report["timeline"][0]["ts"] == "2026-11-10T14:02:11Z"
    assert view.model_label == "gemini-3.8-flash"
    assert view.recorded_at == "2026-11-10 14:04:00 UTC"


class InvestigationReportRoundTrip:
    @staticmethod
    def dump(data):
        from app.models import InvestigationReport
        return InvestigationReport.model_validate(data).model_dump(mode="json")


@pytest.mark.parametrize("model,label", [
    ("gemini-3.8-flash", "gemini-3.8-flash"), ("vendor/model:v1_2", "vendor/model:v1_2"),
    ("a" * 129, None), ("bad model!", None), (HOSTILE, None), ("", None), (None, None), (5, None),
])
def test_model_label_is_bounded_and_safe(model, label):
    assert build_report_view(row(report_text(), model=model)).model_label == label


MALFORMED = {
    "invalid_json": "{not json",
    "empty_text": "",
    "nan": '{"confidence": NaN}',
    "infinity": '{"confidence": Infinity}',
    "negative_infinity": '{"confidence": -Infinity}',
    "overflow_float": '{"confidence": 1e999}',
    "array_root": "[]", "string_root": '"x"', "number_root": "5",
    "boolean_root": "true", "null_root": "null",
    "duplicate_keys": '{"summary": "' + LEGACY + '", "summary": "b"}',
    "missing_field": json.dumps({k: v for k, v in valid_report(summary=LEGACY).items()
                                 if k != "uncertainty_note"}),
    "legacy_event_id": json.dumps(valid_report(summary=LEGACY, evidence=[
        {"event_id": 1, "why": "legacy"}])),
    "wrong_types": json.dumps(valid_report(summary=LEGACY, confidence="high")),
    "wrong_list_type": json.dumps(valid_report(summary=LEGACY, observations="text")),
    "extra_field": json.dumps(valid_report(summary=LEGACY, extra="x")),
    "naive_timestamp": json.dumps(valid_report(summary=LEGACY, timeline=[
        {"ts": "2026-11-10T14:00:00", "event": "e"}])),
    "blank_text": json.dumps(valid_report(summary="   ")),
    "oversized": json.dumps(valid_report(summary=LEGACY + "x" * (db.MAX_REPORT_JSON_BYTES + 10))),
    "deep_nesting": "[" * 50_000,
    "bom": "\ufeff" + report_text(summary=LEGACY),
}


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_malformed_or_legacy_report_is_never_shown(name):
    assert build_report_view(row(MALFORMED[name])) is None


@pytest.mark.parametrize("bad_row", [None, "x", 5, [], {}, {"report_json": None},
                                     {"report_json": b"{}"}, {"report_json": 5},
                                     {"report_json": ["a"]}])
def test_non_mapping_or_non_text_rows_are_unavailable(bad_row):
    assert build_report_view(bad_row) is None


def test_validation_errors_are_never_exposed():
    # build_report_view returns only a view or None: no error text can leak.
    for text in MALFORMED.values():
        outcome = build_report_view(row(text))
        assert outcome is None or isinstance(outcome, ReportView)


# =========================== page assembly (pure) =============================

def failure_view():
    return build_failure_view(stored())


def page_for(status, *, failure=None, rows=(), **incident_overrides):
    return build_incident_page(incident_dict(status, **incident_overrides), [], [],
                               failure, list(rows))


def test_error_with_a_typed_failure_shows_the_typed_panel():
    page = page_for("error", failure=failure_view(), rows=[row(report_text())])
    assert page.failure == failure_view() and page.failure_is_generic is False
    assert page.current_report is None                    # never the current result
    assert page.previous_report is not None and page.previous_report_note == ip.NOTE_AFTER_FAILURE


def test_error_without_a_usable_failure_is_generic_and_invents_nothing():
    page = page_for("error", failure=None)
    assert page.failure is None and page.failure_is_generic is True
    assert "reference" not in render_incident(page).lower()


def test_error_unrecorded_is_always_generic_even_if_a_failure_is_supplied():
    page = page_for("error_unrecorded", failure=failure_view(), rows=[row(report_text())])
    assert page.failure is None and page.failure_is_generic is True
    assert page.current_report is None and page.previous_report is not None
    assert REFERENCE not in render_incident(page)


@pytest.mark.parametrize("status", ["open", "investigated", "weird", "", None, 5])
def test_a_supplied_failure_is_ignored_unless_the_status_is_error(status):
    page = page_for(status, failure=failure_view())
    assert page.failure is None
    assert REFERENCE not in render_incident(page)


def test_investigated_newest_valid_report_is_current():
    page = page_for("investigated", rows=[row(report_text(summary="newest"), id_=2),
                                          row(report_text(summary="older"), id_=1)])
    assert page.current_report.report["summary"] == "newest"
    assert page.current_report_unavailable is False and page.previous_report is None
    html = render_incident(page)
    assert "Agent report" in html and "Previous successful report" not in html


def test_investigated_newest_malformed_is_never_promoted_from_an_older_row():
    page = page_for("investigated", rows=[row(MALFORMED["legacy_event_id"], id_=2),
                                          row(report_text(summary="older valid"), id_=1)])
    assert page.current_report is None and page.current_report_unavailable is True
    assert page.previous_report.report["summary"] == "older valid"
    assert page.previous_report_note == ip.NOTE_CURRENT_UNAVAILABLE
    html = render_incident(page)
    assert "Stored report unavailable" in html and "Previous successful report" in html
    assert "Agent report" not in html and LEGACY not in html


def test_investigated_without_any_row_is_unavailable():
    page = page_for("investigated", rows=[])
    assert page.current_report is None and page.current_report_unavailable is True
    assert page.previous_report is None
    assert "Stored report unavailable" in render_incident(page)


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_investigated_with_a_malformed_report_shows_only_the_fixed_message(name):
    page = page_for("investigated", rows=[row(MALFORMED[name])])
    html = render_incident(page)
    assert page.current_report is None and page.current_report_unavailable is True
    assert "Stored report unavailable" in html and "The stored report cannot be displayed." in html
    assert LEGACY not in html and "Agent report" not in html
    for leak in ("Traceback", "ValidationError", "JSONDecodeError", "pydantic", "Expecting"):
        assert leak not in html


@pytest.mark.parametrize("status", ["error", "error_unrecorded"])
def test_older_report_after_a_failed_attempt_is_only_historical(status):
    page = page_for(status, failure=failure_view() if status == "error" else None,
                    rows=[row(report_text(summary="the old one"))])
    html = render_incident(page)
    assert page.current_report is None
    assert "the old one" in html and "Previous successful report" in html
    assert "Historical" in html and "not the current result" in html
    assert "Agent report" not in html
    assert html.index("Investigation failed") < html.index("Previous successful report")


def test_open_incident_with_an_old_report_is_historical_not_completed():
    page = page_for("open", rows=[row(report_text(summary="old"))])
    html = render_incident(page)
    assert page.current_report is None and page.previous_report_note == ip.NOTE_NOT_REINVESTIGATED
    assert "Agent report" not in html and "Previous successful report" in html
    assert "has not been investigated since this report was saved" in html
    assert "Investigation failed" not in html


def test_open_without_reports_says_there_is_no_completed_investigation():
    page = page_for("open")
    assert "No completed investigation yet." in render_incident(page)
    assert page.previous_report is None and page.previous_report_note == ""


def test_unknown_status_is_treated_as_having_no_current_result():
    page = page_for("quarantined", rows=[row(report_text())])
    assert page.header.status_kind == ip.KIND_OTHER and page.current_report is None
    assert page.header.status_class == "status-other"


def test_scan_is_bounded_to_the_newest_five_rows():
    malformed = lambda i: row(MALFORMED["invalid_json"], id_=100 - i)
    within = [malformed(i) for i in range(4)] + [row(report_text(summary="fifth"), id_=1)]
    beyond = [malformed(i) for i in range(5)] + [row(report_text(summary="sixth"), id_=1)]
    assert page_for("error", rows=within).previous_report.report["summary"] == "fifth"
    assert page_for("error", rows=beyond).previous_report is None


def test_template_context_variables_are_exactly_the_narrow_set():
    # Names each template itself reads from its context. incident.html reads
    # only `page`; dashboard templates read their narrowly scoped view data;
    # `user` is read by base.html.
    env = jinja_env()
    for name, expected in (("incident.html", {"page", "chat", "investigation_csrf"}),
                           ("index.html", {"incidents", "summary", "status_filter",
                                           "severity_filter", "query"}),
                           ("base.html", {"user", "system_health"}),
                           ("collectors.html", {"collectors", "summary"}),
                           ("ai_service.html", {"ai_service"}),
                           ("upload.html", {"csrf_token"})):
        source, _, _ = env.loader.get_source(env, name)
        assert meta.find_undeclared_variables(env.parse(source)) == expected, name


def test_page_object_never_contains_complete_failure_objects():
    page = page_for("error", failure=failure_view())
    for item in walk(page):
        assert not isinstance(item, (StoredFailure, InvestigationFailure, FailureDetail))


def test_missing_optional_data_does_not_crash_rendering():
    page = build_incident_page({"id": 1}, [{}], [{}], None, [])
    html = render_incident(page)
    assert "Incident #1" in html
    assert page.header.severity_class == "sev-unknown" and page.header.status_kind == ip.KIND_OTHER
    sparse = build_incident_page(incident_dict("investigated", pid=None, title=None), [], [], None,
                                 [row(report_text(observations=[], interpretations=[], timeline=[],
                                                  evidence=[], recommended_next_steps=[]))])
    assert render_incident(sparse)


def test_tool_audit_previews_are_capped_plain_text():
    long = "x" * 1000
    page = build_incident_page(incident_dict(), [], [{
        "id": 3, "tool_name": "get_x", "args": long, "result": long, "error": long, "ts": "t"}],
        None, [])
    audit = page.tool_calls[0]
    assert len(audit.args) == len(audit.result) == len(audit.error) == 400


# ================================ DB-backed pages =============================

@pytest.fixture
def world(temp_db, seed_events, make_event):
    ids = seed_events([make_event(timestamp=datetime(2026, 11, 10, 14, 2, 11, tzinfo=timezone.utc),
                                  host=HOST, event_id=4104, process="powershell.exe", pid=4412,
                                  command_line="powershell.exe -enc AAAA")])
    incident_id = temp_db.create_incident_if_new("R1", HOST, 4412, "Encoded PowerShell",
                                                 "high", ids)

    def add_assessment(text, *, model="gemini-3.8-flash", ts="2026-11-10T14:04:00+00:00"):
        conn = sqlite3.connect(str(settings.db_path))
        conn.execute("INSERT INTO assessments (incident_id, model, report_json, ts) VALUES (?,?,?,?)",
                     (incident_id, model, text, ts))
        conn.commit()
        conn.close()

    return SimpleNamespace(db=temp_db, id=incident_id, ids=ids, add_assessment=add_assessment)


def test_missing_incident_has_no_page(world):
    assert load_incident_page(99999) is None


@pytest.mark.parametrize("category", list(FailureCategory))
def test_error_status_shows_the_stored_typed_failure_for_each_category(world, category):
    failure = new_failure(category, REASON, retryable=True, correlation_id=REFERENCE,
                          details=(FailureDetail(DETAIL_PATH, DETAIL_CODE, 3),))
    db.record_investigation_failure(world.id, failure, model=MODEL_ID)
    page = load_incident_page(world.id)
    html = render_incident(page)
    assert page.header.status_kind == ip.KIND_ERROR
    assert escaped(CATEGORY_MESSAGES[category]) in html           # apostrophes are escaped
    assert f"<code>{category.value}</code>" in html
    assert f"<code>{REFERENCE}</code>" in html and ip.RETRY_MAY_HELP in html
    assert re.search(r"Recorded:</strong> \d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC", html)
    assert "Most recent recorded failure" in html
    for hidden in (REASON, DETAIL_PATH, DETAIL_CODE, MODEL_ID, "invalid_citations"):
        assert hidden not in html


def test_non_retryable_wording_is_shown(world):
    db.record_investigation_failure(
        world.id, new_failure(FailureCategory.INVALID_JSON, "syntax_error", retryable=False),
        model="m")
    assert ip.RETRY_UNLIKELY in render_incident(load_incident_page(world.id))


def test_error_status_with_no_stored_failure_is_generic(world):
    world.db.set_incident_status(world.id, "error")
    page = load_incident_page(world.id)
    html = render_incident(page)
    assert page.failure is None and page.failure_is_generic
    assert "No further diagnostic is available." in html
    assert "Reference:" not in html and "Category:" not in html


def test_corrupt_stored_failure_row_becomes_the_generic_panel(world):
    failure = new_failure(FailureCategory.INVALID_JSON, "syntax_error", correlation_id=REFERENCE)
    db.record_investigation_failure(world.id, failure, model="m")
    conn = sqlite3.connect(str(settings.db_path))
    conn.execute("UPDATE investigation_failures SET details_json = 'this is not json'")
    conn.commit()
    conn.close()
    page = load_incident_page(world.id)
    assert page.failure is None and page.failure_is_generic
    assert REFERENCE not in render_incident(page)


def test_error_unrecorded_never_reads_or_shows_an_older_stored_failure(world, monkeypatch):
    failure = new_failure(FailureCategory.INVALID_JSON, "syntax_error", correlation_id=REFERENCE)
    db.record_investigation_failure(world.id, failure, model="m")      # status -> error
    world.db.set_incident_status(world.id, "error_unrecorded")          # a newer unexpected error

    def forbidden(*args, **kwargs):
        pytest.fail("the stored failure must not even be read for error_unrecorded")
    monkeypatch.setattr(db, "latest_failure", forbidden)
    page = load_incident_page(world.id)
    html = render_incident(page)
    assert page.failure is None and page.failure_is_generic
    assert REFERENCE not in html and "Reference:" not in html
    assert "No further diagnostic is available." in html
    assert page.header.status_class == "status-error"


def test_only_status_error_reads_the_stored_failure(world, monkeypatch):
    calls = []
    original = db.latest_failure
    monkeypatch.setattr(db, "latest_failure", lambda i: calls.append(i) or original(i))
    for status in ("open", "investigated", "error_unrecorded", "weird"):
        world.db.set_incident_status(world.id, status)
        load_incident_page(world.id)
    assert calls == []
    world.db.set_incident_status(world.id, "error")
    load_incident_page(world.id)
    assert calls == [world.id]


def test_current_successful_report_end_to_end(world):
    from app.models import InvestigationReport
    from app.report_validation import InvestigationSuccess
    outcome = InvestigationSuccess(InvestigationReport.model_validate(valid_report()), (1,))
    db.record_investigation_success(world.id, outcome, model="gemini-3.8-flash")
    page = load_incident_page(world.id)
    html = render_incident(page)
    assert page.current_report is not None and page.header.status_kind == ip.KIND_INVESTIGATED
    assert "Agent report (gemini-3.8-flash)" in html and "Encoded command observed." in html
    assert "Previous successful report" not in html and "Investigation failed" not in html


def test_older_report_after_a_later_typed_failure_is_historical_only(world):
    world.add_assessment(report_text(summary="from the earlier success"))
    world.db.set_incident_status(world.id, "investigated")
    db.record_investigation_failure(
        world.id, new_failure(FailureCategory.CITATION_INVALID, "citation_not_visible",
                              correlation_id=REFERENCE), model="m")
    page = load_incident_page(world.id)
    html = render_incident(page)
    assert page.current_report is None and page.previous_report is not None
    assert "from the earlier success" in html and "Agent report" not in html
    assert html.index("Investigation failed") < html.index("Previous successful report")
    assert "not the result of that attempt" in html


def test_older_report_after_an_unexpected_error_is_historical_only(world):
    world.add_assessment(report_text(summary="the older report"))
    world.db.set_incident_status(world.id, "error_unrecorded")
    page = load_incident_page(world.id)
    html = render_incident(page)
    assert page.current_report is None and page.previous_report is not None
    assert "the older report" in html and "Agent report" not in html
    assert "No further diagnostic is available." in html


def test_open_incident_with_a_historical_report(world):
    world.add_assessment(report_text(summary="historic"))
    page = load_incident_page(world.id)
    assert page.header.status_kind == ip.KIND_OPEN and page.current_report is None
    assert "historic" in render_incident(page)


def test_newest_malformed_row_never_becomes_current(world):
    world.add_assessment(report_text(summary="older valid"))
    world.add_assessment(MALFORMED["legacy_event_id"])
    world.db.set_incident_status(world.id, "investigated")
    page = load_incident_page(world.id)
    assert page.current_report is None and page.current_report_unavailable
    assert page.previous_report.report["summary"] == "older valid"


def test_bounded_scan_end_to_end(world):
    world.add_assessment(report_text(summary="seventh and oldest"))
    for _ in range(5):
        world.add_assessment("{broken")
    world.db.set_incident_status(world.id, "error_unrecorded")
    assert load_incident_page(world.id).previous_report is None       # beyond the newest 5
    world.add_assessment(report_text(summary="within the window"))
    assert load_incident_page(world.id).previous_report.report["summary"] == "within the window"


def test_stored_rows_are_never_modified_by_rendering(world):
    world.add_assessment(MALFORMED["legacy_event_id"])
    world.add_assessment("{broken")
    world.db.set_incident_status(world.id, "investigated")
    before = sqlite3.connect(str(settings.db_path)).execute(
        "SELECT * FROM assessments ORDER BY id").fetchall()
    render_incident(load_incident_page(world.id))
    after = sqlite3.connect(str(settings.db_path)).execute(
        "SELECT * FROM assessments ORDER BY id").fetchall()
    assert before == after


# ======================= recent_assessment_rows (database) ====================

def test_recent_assessment_rows_are_newest_first_bounded_and_unparsed(world):
    for i in range(8):
        world.add_assessment(f"{{broken {i}", model=f"m{i}")
    rows = db.recent_assessment_rows(world.id)
    assert [r["report_json"] for r in rows] == [f"{{broken {i}" for i in (7, 6, 5, 4, 3)]
    assert rows[0]["id"] > rows[-1]["id"] and set(rows[0]) == {"id", "model", "report_json", "ts"}
    assert len(db.recent_assessment_rows(world.id, 2)) == 2
    assert len(db.recent_assessment_rows(world.id, 500)) == 5          # hard cap
    assert db.MAX_RECENT_ASSESSMENTS == 5


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "3", None])
def test_recent_assessment_rows_rejects_bad_limits(world, bad):
    with pytest.raises(ValueError):
        db.recent_assessment_rows(world.id, bad)


def test_recent_assessment_rows_is_scoped_parameterized_and_read_only(world):
    world.add_assessment("{}")
    other = world.db.create_incident_if_new("R9", HOST, 1, "other", "low", [])
    assert db.recent_assessment_rows(other) == []
    assert db.recent_assessment_rows("1 OR 1=1") == []                # parameterized
    before = sqlite3.connect(str(settings.db_path)).execute("SELECT * FROM assessments").fetchall()
    db.recent_assessment_rows(world.id)
    assert sqlite3.connect(str(settings.db_path)).execute("SELECT * FROM assessments").fetchall() == before


# ================================ template safety =============================

AREAS = ("title", "rule", "host", "severity", "status", "user", "process", "cmd", "tool",
         "targs", "tresult", "terror", "summary", "observation", "interpretation", "event",
         "why", "step", "uncertainty")


def marker(name):
    return f"<b>AREA-{name}</b>"


def test_hostile_text_in_every_displayed_area_is_escaped(world, make_event, seed_events):
    ids = seed_events([make_event(timestamp=datetime(2026, 11, 10, 14, 3, tzinfo=timezone.utc),
                                  host=marker("host"), event_id=1, process=marker("process"),
                                  pid=1, command_line=marker("cmd"))])
    incident_id = world.db.create_incident_if_new(
        marker("rule"), marker("host"), 1, marker("title"), marker("severity"), ids)
    world.db.set_incident_status(incident_id, marker("status"))
    world.db.log_tool_call(incident_id, marker("tool"), {"a": marker("targs")},
                           result={"r": marker("tresult")}, error=marker("terror"))
    conn = sqlite3.connect(str(settings.db_path))
    conn.execute("INSERT INTO assessments (incident_id, model, report_json, ts) VALUES (?,?,?,?)",
                 (incident_id, HOSTILE, report_text(
                     summary=marker("summary"), observations=[marker("observation")],
                     interpretations=[marker("interpretation")],
                     timeline=[{"ts": "2026-11-10T14:02:11Z", "event": marker("event")}],
                     evidence=[{"telemetry_id": ids[0], "why": marker("why")}],
                     recommended_next_steps=[marker("step")],
                     uncertainty_note=marker("uncertainty")), "2026-11-10T14:04:00+00:00"))
    conn.commit()
    conn.close()
    page = load_incident_page(incident_id)
    html = render_incident(page, user=marker("user"))
    for name in AREAS:
        assert escaped(marker(name)) in html, f"{name} not rendered as escaped text"
        assert marker(name) not in html, f"{name} reached the page unescaped"
    for dangerous in ("<script>alert", "<img", "<b>"):
        assert dangerous not in html
    assert HOSTILE not in html and "&lt;script&gt;" not in html          # model label was dropped
    assert page.previous_report.model_label is None


def test_hostile_severity_and_status_never_enter_class_attributes():
    hostile = 'high" onmouseover="alert(1)'
    page = build_incident_page(incident_dict(hostile, severity=hostile), [], [], None, [])
    html = render_incident(page)
    assert class_tokens(html) <= ALLOWED_CLASS_TOKENS
    assert page.header.severity_class == "sev-unknown" and page.header.status_class == "status-other"
    assert escaped(hostile) in html and "onmouseover=\"alert" not in html


@pytest.mark.parametrize("status", ["open", "investigated", "error", "error_unrecorded", "x"])
def test_every_status_renders_with_only_known_class_tokens(status):
    page = page_for(status, failure=failure_view() if status == "error" else None,
                    rows=[row(report_text())])
    assert class_tokens(render_incident(page)) <= ALLOWED_CLASS_TOKENS


def test_correlation_reference_is_plain_text_inside_code():
    html = render_incident(page_for("error", failure=failure_view()))
    assert f"<code>{REFERENCE}</code>" in html


def test_index_page_escapes_and_uses_fixed_classes():
    rows = build_index_rows([
        {"id": 1, "rule": marker("rule"), "host": marker("host"), "pid": None,
         "severity": 'x" onclick="y', "status": marker("status"), "title": marker("title")},
        {"id": 2, "severity": "high", "status": "error_unrecorded"}, {}])
    html = jinja_env().get_template("index.html").render(user=marker("user"), incidents=rows)
    assert class_tokens(html) <= ALLOWED_CLASS_TOKENS
    for name in ("rule", "host", "status", "title", "user"):
        assert escaped(marker(name)) in html and marker(name) not in html
    assert rows[0].severity_class == "sev-unknown" and rows[1].severity_class == "sev-high"
    assert rows[1].status_class == "status-error" and 'onclick="y' not in html


def test_jinja_autoescape_is_on_for_every_template_and_actually_escapes():
    env = jinja_env()
    for name in ("base.html", "incident.html", "index.html", "upload.html", "collectors.html",
                 "ai_service.html"):
        assert env.autoescape(name) is True
    assert env.from_string("{{ x }}").render(x="<b>") == "&lt;b&gt;"


def test_templates_contain_no_unsafe_constructs():
    for path in sorted(TEMPLATE_DIR.glob("*.html")):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"\|\s*safe\b", text), path.name
        assert "Markup" not in text and "markupsafe" not in text, path.name
        assert "innerHTML" not in text and "outerHTML" not in text, path.name
        scripts = re.findall(r'<script\s+src="([^"]+)"\s+defer></script>', text,
                             re.IGNORECASE)
        assert scripts == (["/static/investigation.js"] if path.name == "incident.html" else []), path.name
        without_allowed_script = re.sub(
            r'<script\s+src="/static/investigation\.js"\s+defer></script>', "", text,
            flags=re.IGNORECASE)
        assert "<script" not in without_allowed_script.lower(), path.name
        assert "javascript:" not in text.lower(), path.name
        assert not re.search(r"\bon[a-z]+\s*=", text), path.name          # no inline handlers
        assert not re.search(r"\{%-?\s*(end)?autoescape\b", text), path.name
        assert not re.search(r'class="[^"]*\{\{[^"]*(severity|status|title|host|rule)\b'
                             r'(?!_class)', text), path.name


def test_template_classes_come_only_from_fixed_fields_or_literals():
    text = (TEMPLATE_DIR / "incident.html").read_text(encoding="utf-8")
    for expression in re.findall(r'class="[^"]*\{\{([^}]*)\}\}', text):
        assert expression.strip() in {"h.severity_class", "h.status_class"}, expression
    index = (TEMPLATE_DIR / "index.html").read_text(encoding="utf-8")
    for expression in re.findall(r'class="[^"]*\{\{([^}]*)\}\}', index):
        assert expression.strip() in {"i.severity_class", "i.status_class"}, expression


def test_generic_failure_text_in_the_template_matches_the_server_constant():
    text = (TEMPLATE_DIR / "incident.html").read_text(encoding="utf-8")
    assert ip.GENERIC_FAILURE_TEXT in " ".join(text.split())


# ============================== module hygiene ================================

def test_presentation_module_has_no_framework_network_or_model_client_imports():
    source = Path(ip.__file__).read_text(encoding="utf-8")
    for forbidden in ("fastapi", "starlette", "openai", "import socket", "urllib",
                      "requests", "httpx", "subprocess"):
        assert forbidden not in source, forbidden

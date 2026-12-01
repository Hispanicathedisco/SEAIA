"""Tests for the framework-independent investigation service and for the route
integration in main.py (checked statically: FastAPI is not installed here).

REQUIRED GATE FOR LATER: the real FastAPI route behavior (303 redirects, 404,
generic 500 bodies, template rendering through Jinja2Templates) must be run
against the real framework once FastAPI is installed. Nothing here fakes it.
"""
from __future__ import annotations

import ast
import json
import re
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest
from jinja2 import Environment, FileSystemLoader, select_autoescape

import app.agent as agent
import app.db as db
import app.investigation_service as service
from app.config import settings
from app.db import IncidentNotFoundError, PersistenceError
from app.incident_page import load_incident_page
from app.investigation_service import ServiceResult, run_investigation
from app.model_client import ModelAttempt
from tests.scripted_client import ScriptedClient, respond_text

APP_DIR = Path(agent.__file__).parent
SENTINEL = "EXCEPTION-SENTINEL-5521"
SENTINEL_2 = "SECOND-EXCEPTION-SENTINEL-5522"
REFERENCE_PATTERN = r"[0-9a-f]{12}"


def report(*ids):
    return json.dumps({
        "summary": "s", "severity": "high", "confidence": 0.5, "observations": [],
        "interpretations": [], "timeline": [],
        "evidence": [{"telemetry_id": i, "why": "w"} for i in ids],
        "recommended_next_steps": [], "uncertainty_note": "u"})


def sql(statement, params=(), *, write=False):
    conn = sqlite3.connect(str(settings.db_path))
    try:
        rows = conn.execute(statement, params).fetchall()
        if write:
            conn.commit()
        return rows
    finally:
        conn.close()


def count(table):
    return sql(f"SELECT COUNT(*) FROM {table}")[0][0]


def status_of(incident_id):
    return sql("SELECT status FROM incidents WHERE id = ?", (incident_id,))[0][0]


def everything():
    return json.dumps({t: sql(f"SELECT * FROM {t}") for t in
                       ("incidents", "assessments", "investigation_failures", "tool_calls")},
                      default=str)


@pytest.fixture
def inc(temp_db, seed_events, make_event):
    ids = seed_events([make_event(host="WIN11-LAB", event_id=4104, process="powershell.exe",
                                  pid=4412, command_line="powershell.exe -enc AAAA")])
    incident_id = temp_db.create_incident_if_new("R1", "WIN11-LAB", 4412, "Encoded", "high", ids)
    return SimpleNamespace(db=temp_db, id=incident_id, ids=ids)


def good_client(*ids):
    return ScriptedClient([respond_text("done"), respond_text(report(*ids))])


class Broken:
    def generate(self, messages, **kwargs):
        raise RuntimeError(SENTINEL)


def add_trigger(name, event):
    sql(f"CREATE TRIGGER {name} BEFORE {event} BEGIN SELECT RAISE(ABORT, 'forced'); END",
        write=True)


# ============================== service results ==============================

def test_result_values_are_a_fixed_closed_set():
    assert {r.value for r in ServiceResult} == {
        "not_found", "completed", "failed_recorded", "unexpected_error",
        "persistence_failed", "busy"}


def test_missing_incident_is_not_found_and_writes_nothing(temp_db):
    assert run_investigation(424242, model="m") is ServiceResult.NOT_FOUND
    assert count("assessments") == 0 and count("investigation_failures") == 0


def test_parallel_investigation_for_one_incident_is_refused_before_model_call(inc):
    client = good_client(inc.ids[0])
    assert service.inflight.acquire(inc.id)
    try:
        assert run_investigation(inc.id, model="m", client=client) is ServiceResult.BUSY
    finally:
        service.inflight.release(inc.id)
    assert client.requests == []


def test_successful_investigation_is_completed_and_persisted(inc):
    result = run_investigation(inc.id, model="gemini-3.8-flash", client=good_client(inc.ids[0]))
    assert result is ServiceResult.COMPLETED
    assert status_of(inc.id) == db.STATUS_INVESTIGATED
    assert count("assessments") == 1 and count("investigation_failures") == 0


def test_service_persists_the_actual_fallback_model_and_attempt_audit(inc):
    client = good_client(inc.ids[0])
    client.last_successful_model = "fallback"
    client.attempts = (
        ModelAttempt("primary", "failure", "provider", 503),
        ModelAttempt("fallback", "success"),
    )
    result = run_investigation(inc.id, model="primary", client=client)
    assert result is ServiceResult.COMPLETED
    assert sql("SELECT model FROM assessments") == [("fallback",)]
    assert sql("SELECT model, outcome FROM model_attempts ORDER BY id") == [
        ("primary", "failure"), ("fallback", "success")]


def test_typed_failure_is_persisted_and_reported_as_failed_recorded(inc):
    client = ScriptedClient([respond_text("done"), respond_text("this is not json")])
    result = run_investigation(inc.id, model="gemini-3.8-flash", client=client)
    assert result is ServiceResult.FAILED_RECORDED
    assert status_of(inc.id) == db.STATUS_ERROR
    assert count("investigation_failures") == 1 and count("assessments") == 0
    page = load_incident_page(inc.id)
    assert page.failure is not None and page.failure.category == "invalid_json"


def test_unexpected_exception_sets_error_unrecorded_and_persists_nothing(inc):
    result = run_investigation(inc.id, model="m", client=Broken())
    assert result is ServiceResult.UNEXPECTED_ERROR
    assert status_of(inc.id) == db.STATUS_ERROR_UNRECORDED == "error_unrecorded"
    assert count("assessments") == 0 and count("investigation_failures") == 0
    assert SENTINEL not in everything() and "RuntimeError" not in everything()
    assert "Traceback" not in everything()


def test_unexpected_error_after_a_typed_failure_never_shows_the_older_failure(inc):
    first = run_investigation(inc.id, model="m", client=ScriptedClient(
        [respond_text("done"), respond_text("not json")]))
    assert first is ServiceResult.FAILED_RECORDED
    old_reference = sql("SELECT correlation_id FROM investigation_failures")[0][0]
    assert re.fullmatch(REFERENCE_PATTERN, old_reference)

    assert run_investigation(inc.id, model="m", client=Broken()) is ServiceResult.UNEXPECTED_ERROR
    assert status_of(inc.id) == "error_unrecorded"
    page = load_incident_page(inc.id)
    assert page.failure is None and page.failure_is_generic is True
    html = Environment(loader=FileSystemLoader(str(APP_DIR / "templates")),
                       autoescape=select_autoescape(["html"])
                       ).get_template("incident.html").render(user="u", page=page)
    assert old_reference not in html and "Reference:" not in html
    assert count("investigation_failures") == 1            # the history row is untouched


def test_failure_to_mark_error_unrecorded_neither_raises_nor_exposes_the_original(inc, monkeypatch):
    def failing(*args, **kwargs):
        raise RuntimeError(SENTINEL_2)
    monkeypatch.setattr(db, "set_incident_status", failing)
    result = run_investigation(inc.id, model="m", client=Broken())     # must not raise
    assert result is ServiceResult.UNEXPECTED_ERROR
    assert isinstance(result, ServiceResult)
    assert status_of(inc.id) == "open"                                # unchanged: marking failed
    assert SENTINEL not in everything() and SENTINEL_2 not in everything()


def test_forgetting_to_inject_a_client_is_an_unexpected_error_not_a_real_client(inc):
    # conftest disables the default client factory; the service treats the
    # resulting error as unexpected and persists nothing about it.
    assert run_investigation(inc.id, model="m") is ServiceResult.UNEXPECTED_ERROR
    assert status_of(inc.id) == "error_unrecorded"


def test_persistence_failure_of_a_report_is_a_fixed_safe_result(inc):
    add_trigger("fail_assessment_insert", "INSERT ON assessments")
    result = run_investigation(inc.id, model="m", client=good_client(inc.ids[0]))
    assert result is ServiceResult.PERSISTENCE_FAILED
    assert count("assessments") == 0
    assert status_of(inc.id) == "error_unrecorded"      # best effort; nothing half-committed
    assert "forced" not in everything()


def test_persistence_failure_of_a_typed_failure_is_a_fixed_safe_result(inc):
    add_trigger("fail_failure_insert", "INSERT ON investigation_failures")
    client = ScriptedClient([respond_text("done"), respond_text("not json")])
    assert run_investigation(inc.id, model="m", client=client) is ServiceResult.PERSISTENCE_FAILED
    assert count("investigation_failures") == 0
    assert status_of(inc.id) == "error_unrecorded"


def test_persistence_failure_when_even_the_best_effort_mark_fails(inc):
    add_trigger("fail_status_update", "UPDATE ON incidents")
    add_trigger("fail_assessment_insert", "INSERT ON assessments")
    result = run_investigation(inc.id, model="m", client=good_client(inc.ids[0]))
    assert result is ServiceResult.PERSISTENCE_FAILED
    assert status_of(inc.id) == "open" and count("assessments") == 0


def test_a_programming_error_while_saving_is_unexpected(inc, monkeypatch):
    def bad_apply(*args, **kwargs):
        raise TypeError(SENTINEL)
    monkeypatch.setattr(agent, "apply_outcome", bad_apply)
    result = run_investigation(inc.id, model="m", client=good_client(inc.ids[0]))
    assert result is ServiceResult.UNEXPECTED_ERROR
    assert status_of(inc.id) == "error_unrecorded" and SENTINEL not in everything()


def test_incident_vanishing_while_saving_is_a_persistence_failure(inc, monkeypatch):
    def gone(*args, **kwargs):
        raise IncidentNotFoundError("persistence failed: record_success (incident_not_found)")
    monkeypatch.setattr(agent, "apply_outcome", gone)
    assert run_investigation(inc.id, model="m", client=good_client(inc.ids[0])) \
        is ServiceResult.PERSISTENCE_FAILED


def test_second_attempt_after_a_failure_can_succeed_and_history_is_kept(inc):
    run_investigation(inc.id, model="m", client=ScriptedClient(
        [respond_text("done"), respond_text("not json")]))
    assert run_investigation(inc.id, model="m", client=good_client(inc.ids[0])) \
        is ServiceResult.COMPLETED
    assert status_of(inc.id) == "investigated" and count("investigation_failures") == 1
    page = load_incident_page(inc.id)
    assert page.current_report is not None and page.failure is None


# ============================ module and route checks ========================

def _source(name):
    return (APP_DIR / name).read_text(encoding="utf-8")


def test_service_module_has_no_framework_network_or_model_client_imports():
    tree = ast.parse(_source("investigation_service.py"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert not imported & {"fastapi", "starlette", "openai", "socket", "urllib",
                           "requests", "httpx", "subprocess", "traceback"}


def test_service_never_returns_or_stores_exception_information():
    source = _source("investigation_service.py")
    tree = ast.parse(source)
    run = next(n for n in ast.walk(tree)
               if isinstance(n, ast.FunctionDef) and n.name == "run_investigation")
    for node in ast.walk(run):
        if isinstance(node, ast.ExceptHandler):
            assert node.name is None, "handlers must not bind the exception"
        if isinstance(node, ast.Return) and node.value is not None:
            # Only fixed ServiceResult members (optionally chosen by the
            # `failure is None` test); never an exception or its text.
            names = {n.id for n in ast.walk(node.value) if isinstance(n, ast.Name)}
            assert names <= {"ServiceResult", "failure"}, names
            assert any(isinstance(n, ast.Attribute) for n in ast.walk(node.value))
    assert "type(" not in source and "str(exc" not in source


def _main_tree():
    return ast.parse(_source("main.py"))


def _function(tree, name):
    return next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name)


def _constants(tree):
    return {t.id: n.value.value for n in tree.body if isinstance(n, ast.Assign)
            for t in n.targets if isinstance(n.value, ast.Constant)}


def _result_attrs(node):
    return {n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)
            and isinstance(n.value, ast.Name) and n.value.id == "ServiceResult"}


def test_route_maps_each_service_result_to_the_approved_http_behavior():
    tree = _main_tree()
    constants = _constants(tree)
    fn = _function(tree, "investigate")
    behavior = {}
    for statement in fn.body:
        if not isinstance(statement, ast.If):
            continue
        attrs = _result_attrs(statement.test)
        first = statement.body[0]
        if isinstance(first, ast.Raise):
            call = first.exc
            assert call.func.id == "HTTPException"
            detail = call.args[1]
            detail = constants[detail.id] if isinstance(detail, ast.Name) else detail.value
            outcome = ("raise", call.args[0].value, detail)
        else:
            assert isinstance(first, ast.Return) and first.value.func.id == "RedirectResponse"
            keywords = {k.arg: k.value for k in first.value.keywords}
            assert isinstance(keywords["status_code"], ast.Constant)
            outcome = ("redirect", keywords["status_code"].value, None)
        for attr in attrs:
            behavior[attr] = outcome
    assert behavior["NOT_FOUND"] == ("raise", 404, "Incident not found")
    assert behavior["COMPLETED"] == ("redirect", 303, None)
    assert behavior["FAILED_RECORDED"] == ("redirect", 303, None)       # NOT a 500
    assert behavior["UNEXPECTED_ERROR"] == ("raise", 500, constants["INVESTIGATION_ERROR_TEXT"])
    assert behavior["PERSISTENCE_FAILED"] == ("raise", 500, constants["INVESTIGATION_SAVE_ERROR_TEXT"])
    # Unknown results fail closed with the generic 500.
    last = fn.body[-1]
    assert isinstance(last, ast.Raise) and last.exc.args[0].value == 500
    assert constants["INVESTIGATION_ERROR_TEXT"] != constants["INVESTIGATION_SAVE_ERROR_TEXT"]


def test_route_responses_contain_no_exception_type_message_or_traceback():
    tree = _main_tree()
    fn = _function(tree, "investigate")
    source = _source("main.py")
    assert "import traceback" not in source and "traceback." not in source
    assert "__name__" not in ast.dump(fn)
    for node in ast.walk(fn):
        assert not isinstance(node, ast.ExceptHandler)          # no exception handling here at all
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {"type", "str", "repr", "format", "print"}
        if isinstance(node, ast.JoinedStr):                       # only the redirect URL is formatted
            assert any(isinstance(v, ast.Constant) and "/incident/" in str(v.value)
                       for v in node.values)
    for name in ("INVESTIGATION_ERROR_TEXT", "INVESTIGATION_SAVE_ERROR_TEXT"):
        text = _constants(tree)[name]
        assert isinstance(text, str) and "{" not in text and "Error" not in text


def test_route_detail_text_arguments_are_only_fixed_strings_or_fixed_constants():
    tree = _main_tree()
    fn = _function(tree, "investigate")
    constants = _constants(tree)
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "HTTPException":
            detail = node.args[1]
            assert isinstance(detail, ast.Constant) or detail.id in constants


def test_main_hands_templates_only_the_narrow_view_models():
    tree = _main_tree()
    for name, keys in (("incident_detail", {"user", "page", "chat", "investigation_csrf",
                                             "system_health"}),
                       ("index", {"incidents", "summary", "status_filter", "severity_filter",
                                  "query", "user", "system_health"})):
        fn = _function(tree, name)
        dicts = [n for n in ast.walk(fn) if isinstance(n, ast.Dict)]
        context_dicts = [item for item in dicts
                         if {k.value for k in item.keys if isinstance(k, ast.Constant)} == keys]
        assert len(context_dicts) == 1, name
    detail = _function(tree, "incident_detail")
    names = {n.id for n in ast.walk(detail) if isinstance(n, ast.Name)}
    assert "load_incident_page" in names
    assert not names & {"latest_assessment", "latest_failure", "get_incident",
                        "list_tool_calls", "StoredFailure", "InvestigationFailure"}
    assert any(isinstance(n, ast.Raise) for n in ast.walk(detail))          # 404 when missing
    assert 404 in [n.args[0].value for n in ast.walk(detail)
                   if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "HTTPException"]


def test_main_does_not_call_the_agent_or_persistence_directly():
    source = _source("main.py")
    tree = _main_tree()
    for forbidden in ("agent_module", "apply_outcome", "save_assessment", "set_incident_status",
                      "latest_assessment", "InvestigationFailure", "StoredFailure",
                      "|safe", "Markup", "innerHTML"):
        assert forbidden not in source, forbidden
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
    assert {"ServiceResult", "run_investigation", "load_incident_page", "build_index_rows"} <= imported
    assert _function(tree, "investigate").args.args[0].arg == "incident_id"


def test_no_model_client_or_network_is_used_by_the_service_tests(inc):
    import socket
    with pytest.raises(AssertionError):
        socket.getaddrinfo("example.invalid", 80)               # the network block is active
    with pytest.raises(AssertionError, match="default model client"):
        agent._default_client()
    assert run_investigation(inc.id, model="m", client=good_client(inc.ids[0])) \
        is ServiceResult.COMPLETED

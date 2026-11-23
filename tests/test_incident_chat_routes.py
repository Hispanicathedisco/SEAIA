"""Incident chat through the real FastAPI application (skipped when FastAPI is absent).

Covers authentication, CSRF (token and origin), incident binding of tokens,
generic responses, redirects, rendering and that the existing investigation
route is unchanged. The model is always a scripted client."""
from __future__ import annotations

import importlib
import json
import re
import sys
from datetime import datetime, timezone

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient            # noqa: E402

from app import db                                   # noqa: E402
from app.config import settings                      # noqa: E402
from app.model_client import ModelProviderError, ModelResponse   # noqa: E402
from tests.scripted_client import ScriptedClient     # noqa: E402

HOST = "WIN11-LAB"
SENTINEL = "SENTINEL-ROUTE-51c2"


def report(ids):
    return {"summary": "Encoded PowerShell.", "severity": "high", "confidence": 0.6, "observations": ["obs"],
            "interpretations": ["int"], "timeline": [{"ts": "2026-11-10T14:02:11Z", "event": "e"}],
            "evidence": [{"telemetry_id": i, "why": "w"} for i in ids], "recommended_next_steps": ["n"],
            "uncertainty_note": "u"}


@pytest.fixture
def app_world(tmp_path, monkeypatch, seed_events, make_event, temp_db):
    a_ids = seed_events([make_event(timestamp=datetime(2026, 11, 10, 14, 2, tzinfo=timezone.utc), host=HOST,
                                    pid=4412, command_line="powershell -enc AAAA")])
    b_ids = seed_events([make_event(host="OTHER", pid=7, command_line=SENTINEL)])
    a = temp_db.create_incident_if_new("R1", HOST, 4412, "A", "high", a_ids)
    b = temp_db.create_incident_if_new("R1", "OTHER", 7, "B", "high", b_ids)
    c = temp_db.create_incident_if_new("R2", HOST, 4412, "C (open)", "low", a_ids)
    for incident_id, ids in ((a, a_ids), (b, b_ids)):
        temp_db.save_assessment(incident_id, "m", report(ids))
        temp_db.set_incident_status(incident_id, db.STATUS_INVESTIGATED)
    monkeypatch.delitem(sys.modules, "app.main", raising=False)
    main = importlib.import_module("app.main")
    script = []
    monkeypatch.setattr(main.incident_chat.agent_module, "_default_client", lambda: ScriptedClient(script))
    client = TestClient(main.app)

    class W:
        pass

    w = W()
    w.main, w.client, w.a, w.b, w.c, w.script = main, client, a, b, c, script
    w.auth = (settings.seaia_user, settings.seaia_pass.reveal())
    yield w
    sys.modules.pop("app.main", None)


def token_from(html):
    """The CHAT form's token (the investigation form carries a different one)."""
    if "data-chat-form" not in html:
        return None
    match = re.search(r'name="csrf_token" value="([^"]+)"', html[html.index("data-chat-form"):])
    return match.group(1) if match else None


def test_the_two_forms_carry_different_purpose_bound_tokens(app_world):
    html = page(app_world, app_world.a).text
    assert token_from(html) != investigation_token(app_world, app_world.a)


def page(w, incident_id, **params):
    return w.client.get(f"/incident/{incident_id}", auth=w.auth, params=params)


def post(w, incident_id, message="What happened?", token="auto", headers=None, auth="auto"):
    if token == "auto":
        token = token_from(page(w, incident_id).text)
    data = {"message": message}
    if token is not None:
        data["csrf_token"] = token
    return w.client.post(f"/incident/{incident_id}/chat", data=data, headers=headers or {},
                         auth=w.auth if auth == "auto" else auth, follow_redirects=False)


def chat_rows():
    import sqlite3
    with sqlite3.connect(str(settings.db_path)) as c:
        return c.execute("SELECT incident_id, role, content FROM chat_messages ORDER BY id").fetchall()


def test_the_panel_is_shown_only_for_an_incident_with_a_current_saved_report(app_world):
    html = page(app_world, app_world.a).text
    assert 'id="chat"' in html and "Experimental" in html and token_from(html)
    assert 'id="chat"' not in page(app_world, app_world.c).text


def test_a_question_is_answered_and_rendered_escaped(app_world):
    app_world.script.append(ModelResponse(text=json.dumps({"answer": "<b>It ran</b> encoded PowerShell.",
                                                            "citations": []})))
    response = post(app_world, app_world.a, "<script>alert(1)</script> what ran?")
    assert response.status_code == 303
    assert response.headers["location"] == f"/incident/{app_world.a}?chat=answered#chat"
    html = page(app_world, app_world.a, chat="answered").text
    assert "&lt;b&gt;It ran&lt;/b&gt;" in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)" not in html and "Answer added." in html
    assert [r[0] for r in chat_rows()] == [app_world.a, app_world.a]


def test_authentication_is_required(app_world):
    response = post(app_world, app_world.a, token="1.x", auth=None)
    assert response.status_code == 401 and chat_rows() == []
    assert post(app_world, app_world.a, token="1.x", auth=("seaia", "wrong")).status_code == 401


@pytest.mark.parametrize("case", ["missing", "garbage", "other_incident", "duplicated"])
def test_bad_csrf_tokens_are_refused_generically(app_world, case):
    good_b = token_from(page(app_world, app_world.b).text)
    token = {"missing": None, "garbage": "123.abc", "other_incident": good_b}.get(case, "auto")
    if case == "duplicated":
        good = token_from(page(app_world, app_world.a).text)
        response = app_world.client.post(f"/incident/{app_world.a}/chat", auth=app_world.auth,
                                         content=f"message=hi&csrf_token={good}&csrf_token={good}",
                                         headers={"content-type": "application/x-www-form-urlencoded"},
                                         follow_redirects=False)
    else:
        response = post(app_world, app_world.a, token=token)
    assert response.status_code == 403 and response.json() == {"detail": "The request could not be verified."}
    assert chat_rows() == []


@pytest.mark.parametrize("headers", [{"origin": "https://evil.example"}, {"origin": "null"},
                                     {"referer": "https://evil.example/page"}])
def test_cross_origin_posts_are_refused_even_with_a_valid_token(app_world, headers):
    response = post(app_world, app_world.a, headers=headers)
    assert response.status_code == 403 and chat_rows() == []


def test_a_same_origin_post_is_accepted(app_world):
    app_world.script.append(ModelResponse(text=json.dumps({"answer": "ok", "citations": []})))
    response = post(app_world, app_world.a, headers={"origin": "http://testserver"})
    assert response.status_code == 303


def test_explicit_same_origin_recovers_from_a_stale_token(app_world):
    app_world.script.append(ModelResponse(text=json.dumps({"answer": "ok", "citations": []})))
    response = post(app_world, app_world.a, token="123.invalid",
                    headers={"origin": "http://testserver"})
    assert response.status_code == 303


def test_browser_fetch_metadata_recovers_from_a_stale_token(app_world):
    app_world.script.append(ModelResponse(text=json.dumps({"answer": "ok", "citations": []})))
    response = post(app_world, app_world.a, token="123.invalid",
                    headers={"sec-fetch-site": "same-origin"})
    assert response.status_code == 303


def test_edge_origin_mismatch_needs_both_a_valid_token_and_same_origin_fetch_metadata(app_world):
    app_world.script.append(ModelResponse(text=json.dumps({"answer": "ok", "citations": []})))
    valid = token_from(page(app_world, app_world.a).text)
    accepted = post(app_world, app_world.a, token=valid,
                    headers={"origin": "null", "sec-fetch-site": "same-origin"})
    assert accepted.status_code == 303
    refused = post(app_world, app_world.a, token="123.invalid",
                   headers={"origin": "null", "sec-fetch-site": "same-origin"})
    assert refused.status_code == 403


def test_loopback_development_profile_does_not_bypass_csrf(
        app_world, monkeypatch):
    from types import SimpleNamespace
    app_world.script.append(ModelResponse(text=json.dumps({"answer": "ok", "citations": []})))
    monkeypatch.setattr(app_world.main.settings, "env", SimpleNamespace(value="development"))
    monkeypatch.setattr(app_world.main.settings, "tls_mode", SimpleNamespace(value="disabled"))
    monkeypatch.setattr(app_world.main.settings, "host", "127.0.0.1")
    response = app_world.client.post(
        f"/incident/{app_world.a}/chat", data={"message": "What happened?"},
        auth=app_world.auth, headers={"host": "127.0.0.1:8443"},
        follow_redirects=False)
    assert response.status_code == 403


def test_an_ineligible_or_unknown_incident_is_refused(app_world):
    from app import csrf
    assert token_from(page(app_world, app_world.c).text) is None           # no form, so no token is offered
    response = post(app_world, app_world.c, token=csrf.issue(f"chat:{app_world.c}", app_world.auth[0]))
    assert response.status_code == 303 and response.headers["location"].endswith("chat=not_eligible#chat")
    assert chat_rows() == []
    token = csrf.issue("chat:9999", app_world.auth[0])
    assert post(app_world, 9999, token=token).status_code == 404


def test_invalid_messages_redirect_with_a_fixed_code(app_world):
    for message in ("", "x" * 5000, "nul\x00"):
        response = post(app_world, app_world.a, message)
        assert response.headers["location"].endswith("chat=invalid_message#chat")
    assert chat_rows() == []


def test_a_model_failure_is_generic_with_only_a_reference(app_world):
    app_world.script.append(ModelProviderError(reason="upstream"))
    response = post(app_world, app_world.a)
    location = response.headers["location"]
    assert re.fullmatch(rf"/incident/{app_world.a}\?chat=failed&ref=[0-9a-f]{{12}}#chat", location)
    html = app_world.client.get(location.split("#")[0], auth=app_world.auth).text
    assert "The assistant could not answer." in html and "upstream" not in html and chat_rows() == []


def test_query_parameters_cannot_inject_notice_text(app_world):
    html = page(app_world, app_world.a, chat="<script>x</script>", ref="<b>").text
    assert "<script>x" not in html and "&lt;script&gt;x" not in html and "&lt;b&gt;" not in html


def test_cross_incident_data_never_appears_on_another_incidents_chat(app_world):
    app_world.script.append(ModelResponse(text=json.dumps({"answer": "fine", "citations": []})))
    post(app_world, app_world.a)
    assert SENTINEL not in page(app_world, app_world.a).text
    assert "fine" not in page(app_world, app_world.b).text


# ============================ investigation CSRF ==============================

def investigation_token(w, incident_id):
    html = page(w, incident_id).text
    form = html[html.index("data-investigation-form"):]
    return re.search(r'name="csrf_token" value="([^"]+)"', form).group(1)


@pytest.fixture
def spy_investigation(app_world, monkeypatch):
    from app.investigation_service import ServiceResult
    calls = []
    monkeypatch.setattr(app_world.main, "run_investigation",
                        lambda incident_id, **k: calls.append(incident_id) or ServiceResult.COMPLETED)
    return calls


def investigate(w, incident_id, body=None, headers=None, auth="auto"):
    return w.client.post(f"/incident/{incident_id}/investigate", content=body,
                         headers={"content-type": "application/x-www-form-urlencoded", **(headers or {})},
                         auth=w.auth if auth == "auto" else auth, follow_redirects=False)


def test_a_valid_investigation_token_runs_the_unchanged_investigation(app_world, spy_investigation):
    response = investigate(app_world, app_world.c, f"csrf_token={investigation_token(app_world, app_world.c)}")
    assert response.status_code == 303 and response.headers["location"] == f"/incident/{app_world.c}"
    assert spy_investigation == [app_world.c]


def test_investigation_still_requires_authentication_first(app_world, spy_investigation):
    assert investigate(app_world, app_world.c, "csrf_token=x", auth=None).status_code == 401
    assert spy_investigation == []


@pytest.mark.parametrize("case", ["missing", "empty", "garbage", "duplicate", "expired", "cross_incident",
                                  "chat_token", "other_user"])
def test_bad_investigation_tokens_are_refused_and_nothing_runs(app_world, spy_investigation, case):
    from app import csrf
    good = investigation_token(app_world, app_world.c)
    user = app_world.auth[0]
    body = {
        "missing": "",
        "empty": "csrf_token=",
        "garbage": "csrf_token=123.abc",
        "duplicate": f"csrf_token={good}&csrf_token={good}",
        "expired": "csrf_token=" + csrf.issue(f"investigate:{app_world.c}", user,
                                              now=lambda: __import__("time").time() - csrf.TOKEN_TTL_SECONDS - 5),
        "cross_incident": f"csrf_token={investigation_token(app_world, app_world.a)}",
        "chat_token": "csrf_token=" + csrf.issue(f"chat:{app_world.c}", user),
        "other_user": "csrf_token=" + csrf.issue(f"investigate:{app_world.c}", user + "-other"),
    }[case]
    response = investigate(app_world, app_world.c, body)
    assert response.status_code == 403 and response.json() == {"detail": "The request could not be verified."}
    assert spy_investigation == []


@pytest.mark.parametrize("headers", [{"origin": "https://evil.example"}, {"origin": "null"},
                                     {"referer": "https://evil.example/incident/1"}])
def test_cross_origin_investigations_are_refused_even_with_a_valid_token(app_world, spy_investigation, headers):
    body = f"csrf_token={investigation_token(app_world, app_world.c)}"
    assert investigate(app_world, app_world.c, body, headers=headers).status_code == 403
    assert spy_investigation == []
    assert investigate(app_world, app_world.c, body, headers={"origin": "http://testserver"}).status_code == 303


def test_same_origin_investigation_recovers_from_a_stale_token(app_world, spy_investigation):
    response = investigate(app_world, app_world.c, "csrf_token=123.invalid",
                           headers={"origin": "http://testserver"})
    assert response.status_code == 303
    assert spy_investigation == [app_world.c]


def test_investigation_result_mapping_is_unchanged(app_world, monkeypatch):
    from app.investigation_service import ServiceResult
    expected = {ServiceResult.NOT_FOUND: 404, ServiceResult.UNEXPECTED_ERROR: 500,
                ServiceResult.PERSISTENCE_FAILED: 500, ServiceResult.FAILED_RECORDED: 303,
                ServiceResult.COMPLETED: 303, ServiceResult.BUSY: 409}
    for result, status in expected.items():
        monkeypatch.setattr(app_world.main, "run_investigation", lambda *a, r=result, **k: r)
        body = f"csrf_token={investigation_token(app_world, app_world.c)}"
        assert investigate(app_world, app_world.c, body).status_code == status, result

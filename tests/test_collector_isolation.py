"""Collector wiring into app.main and authentication isolation (PM1 Task 18; design 6.1, 6.2, 12).

Part 1 (always runs): AST/text proofs about ``app/main.py``.
Part 2 (needs FastAPI + TestClient, the VM/venv gate): the real application object, imported fresh against
an isolated temporary SQLite database."""
from __future__ import annotations

import ast
import importlib
import importlib.util
import json
import pathlib
import sqlite3
import sys
from datetime import datetime, timezone

import pytest

from app.config import CollectorApi, settings

ROOT = pathlib.Path(__file__).resolve().parents[1]
MAIN = ROOT / "app" / "main.py"
SOURCE = MAIN.read_text(encoding="utf-8")
TREE = ast.parse(SOURCE)
PREFIX = "/api/collector/v1"
ANALYST_ROUTES = {("get", "/healthz"), ("get", "/"), ("get", "/upload"), ("post", "/upload"),
                  ("get", "/collectors"), ("get", "/ai-service"),
                  ("get", "/incident/{incident_id}"), ("post", "/incident/{incident_id}/investigate"),
                  ("post", "/incident/{incident_id}/chat")}
COLLECTOR_POSTS = ("/enroll", "/batches", "/heartbeat", "/rotate")
SENTINEL = "SENTINEL-ISOLATION-71ab"


# ======================= Part 1: static proofs about main.py ====================

def call_lines(name):
    lines = []
    for node in TREE.body:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                fn = sub.func
                called = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", None)
                if called == name:
                    lines.append(sub.lineno)
    return lines


def module_level_calls(name):
    return [n.lineno for n in TREE.body if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
            and getattr(n.value.func, "id", getattr(n.value.func, "attr", None)) == name]


def test_startup_order_is_validate_then_fastapi_then_init_db_then_reconcile_then_router():
    validate, fastapi_ = call_lines("validate_for_serving")[0], call_lines("FastAPI")[0]
    init = call_lines("init_db")[0]
    reconcile = module_level_calls("_startup_reconcile")
    create = call_lines("create_router")
    include = call_lines("include_router")
    assert len(reconcile) == 1 and len(create) == 1 and len(include) == 1
    assert validate < fastapi_ < init < reconcile[0] < create[0] <= include[0]
    assert call_lines("init_db") == [init], "init_db is called exactly once"


def test_exactly_one_router_is_included_and_it_is_the_collector_router():
    includes = [n for n in ast.walk(TREE) if isinstance(n, ast.Call)
                and getattr(n.func, "attr", "") == "include_router"]
    assert len(includes) == 1 and ast.unparse(includes[0].args[0]) == "collector_router"
    assign = [n for n in TREE.body if isinstance(n, ast.Assign) and n.targets[0].id == "collector_router"]
    assert len(assign) == 1 and ast.unparse(assign[0].value) == "collector_api.create_router()"
    assert not [n for n in ast.walk(TREE) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") in (
        "api_route", "add_api_route", "add_route", "websocket", "put", "delete", "patch", "head", "options")]


def test_the_analyst_route_set_has_only_the_approved_health_addition_and_requires_auth():
    routes = {}
    for node in TREE.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for deco in node.decorator_list:
                if (isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute)
                        and isinstance(deco.func.value, ast.Name) and deco.func.value.id == "app"):
                    routes[(deco.func.attr, deco.args[0].value)] = ast.get_source_segment(SOURCE, node)
    assert set(routes) == ANALYST_ROUTES
    for key, body in routes.items():
        if key != ("get", "/healthz"):
            assert "Depends(require_auth)" in body, key
    assert "credentials_match(" in SOURCE and "compare_digest" not in SOURCE


def test_the_analyst_auth_dependency_is_never_applied_to_the_collector_router():
    assert "dependencies=" not in SOURCE
    include = [n for n in ast.walk(TREE) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "include_router"][0]
    assert include.keywords == []
    assert "require_collector" not in SOURCE            # collector authentication lives only in the router


def middleware_class(name):
    return next(n for n in TREE.body if isinstance(n, ast.ClassDef) and n.name == name)


@pytest.mark.parametrize("name", ["BodySizeLimitMiddleware", "RateLimitMiddleware"])
def test_both_middlewares_hand_collector_paths_straight_through_before_any_analyst_control(name):
    dispatch = next(n for n in middleware_class(name).body if getattr(n, "name", "") == "dispatch")
    first = dispatch.body[0]
    assert isinstance(first, ast.If) and ast.unparse(first.test) == "is_collector_path(request)"
    assert ast.unparse(first.body[-1]) == "return await call_next(request)"
    # nothing of the analyst bucket is touched on that path
    assert "self.hits" not in ast.unparse(first) and "settings" not in ast.unparse(first)


def test_the_path_predicate_matches_only_the_collector_prefix():
    func = next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == "is_collector_path")
    text = ast.unparse(func)
    assert "request.scope.get('path'" in text and "collector_api.API_PREFIX" in text
    assert "path == prefix" in text and "path.startswith(prefix + '/')" in text


def test_the_middleware_stack_includes_security_headers():
    adds = [ast.unparse(n.value.args[0]) for n in TREE.body if isinstance(n, ast.Expr)
            and isinstance(n.value, ast.Call) and getattr(n.value.func, "attr", "") == "add_middleware"]
    assert adds == ["BodySizeLimitMiddleware", "RateLimitMiddleware", "SecurityHeadersMiddleware"]


def test_startup_reconcile_is_bounded_configured_and_never_blocks_startup():
    func = next(n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name == "_startup_reconcile")
    text = ast.unparse(func)
    assert "detection_ledger.reconcile(" in text
    assert "limit=STARTUP_RECONCILE_LIMIT" in text and "time_budget_seconds=STARTUP_RECONCILE_SECONDS" in text
    assert "max_attempts=settings.collector_detection_max_attempts" in text
    assert "except Exception" in text and "conn.close()" in text
    assert text.count("str(") == 1 and " as " not in text.split("except")[1] and "exc_info" not in text   # str() only for the db path
    assert "collector_api" not in text and "CollectorApi" not in text, "runs whether or not ingestion is enabled"
    from app.telemetry import detection_ledger
    assert 1 <= detection_ledger.RECONCILE_MAX_LIMIT <= 100


def test_main_imports_only_the_approved_telemetry_services():
    telemetry = [n for n in TREE.body if isinstance(n, ast.ImportFrom) and (n.module or "").startswith("telemetry")
                 or (isinstance(n, ast.ImportFrom) and n.module == "telemetry")]
    names = sorted((n.module, a.name) for n in telemetry for a in n.names)
    assert names == [("telemetry", "api"), ("telemetry", "detection_ledger"),
                     ("telemetry.health_page", "load_collectors_health")]


def test_main_does_not_duplicate_collector_logic():
    for forbidden in ("registry", "ingest", "heartbeat", "EnrollGate", "tokens", "Bearer", "bearer",
                      "authorization", "Authorization", "INSERT", "UPDATE ", "SELECT "):
        assert forbidden not in SOURCE, forbidden


# ============== Part 2: the real application through TestClient ===================

HAVE_FASTAPI = importlib.util.find_spec("fastapi") is not None
try:
    from fastapi.testclient import TestClient
    HAVE_CLIENT = HAVE_FASTAPI
except Exception:                                                  # pragma: no cover
    HAVE_CLIENT = False

needs_fastapi = pytest.mark.skipif(not HAVE_CLIENT, reason="FastAPI/TestClient is not installed (VM gate)")

NOW = datetime(2026, 11, 10, 14, 5, 0, tzinfo=timezone.utc)


def load_main(tmp_path, monkeypatch, enabled=True):
    monkeypatch.setattr(settings, "db_path", tmp_path / "main.db", raising=False)
    monkeypatch.setattr(settings, "collector_api", CollectorApi.ENABLED if enabled else CollectorApi.DISABLED,
                        raising=False)
    monkeypatch.delitem(sys.modules, "app.main", raising=False)
    module = importlib.import_module("app.main")
    return module


@pytest.fixture
def main(tmp_path, monkeypatch):
    module = load_main(tmp_path, monkeypatch)
    yield module
    sys.modules.pop("app.main", None)


@pytest.fixture
def client(main):
    return TestClient(main.app, client=("203.0.113.9", 5000))


def analyst_auth():
    return (settings.seaia_user, settings.seaia_pass.reveal())


def db():
    conn = sqlite3.connect(str(settings.db_path), isolation_level=None, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def make_token(host="WIN11-LAB"):
    from app.telemetry import registry
    conn = db()
    try:
        created = registry.create_collector(conn, "Lab", host, NOW)
        result = registry.enroll(conn, created.enrollment_code.reveal(), NOW)
        return created, result.token.reveal_bearer()
    finally:
        conn.close()


def bearer(token, **extra):
    return {"authorization": f"Bearer {token}", "content-type": "application/json", **extra}


def total_rows():
    conn = db()
    try:
        names = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        return {n: conn.execute(f'SELECT COUNT(*) FROM "{n}"').fetchone()[0] for n in names}
    finally:
        conn.close()


@needs_fastapi
def test_the_application_imports_with_the_collector_router_and_a_migrated_database(main):
    assert main.collector_router is not None
    conn = db()
    try:
        assert conn.execute("SELECT COUNT(*) FROM collectors").fetchone()[0] == 0
    finally:
        conn.close()


@needs_fastapi
def test_the_route_inventory_is_exactly_the_analyst_routes_the_collector_routes_and_the_sink(main):
    app = main.app
    paths = set()
    for route in app.routes:
        if hasattr(route, "path"):
            paths.add(route.path)
        elif hasattr(route, "original_router"):
            paths |= {r.path for r in route.original_router.routes}
    analyst = {path for _, path in ANALYST_ROUTES}
    framework = set()
    collector = {PREFIX + p for p in COLLECTOR_POSTS} | {PREFIX, PREFIX + "/{unmatched:path}"}
    assert paths == analyst | framework | collector | {"/static"}, sorted(paths ^ (analyst | framework | collector | {"/static"}))
    by_name = {}
    for route in main.collector_router.routes:
        by_name.setdefault(route.endpoint.__name__, []).append(set(route.methods))
    assert by_name == {"enroll": [{"POST"}], "batches": [{"POST"}], "heartbeat_endpoint": [{"POST"}],
                       "rotate": [{"POST"}],
                       "collector_not_found": [{"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"}] * 2}
    documented = set(app.openapi()["paths"])
    assert documented == analyst | {PREFIX + p for p in COLLECTOR_POSTS}


# ------------------------------- authentication isolation -------------------------

@needs_fastapi
@pytest.mark.parametrize("path", COLLECTOR_POSTS)
@pytest.mark.parametrize("creds", ["wrong", "right"])
def test_analyst_basic_credentials_on_collector_endpoints_get_the_collector_generic_401(client, path, creds):
    from app.telemetry import api as collector_api
    auth = analyst_auth() if creds == "right" else ("seaia", SENTINEL)
    before = total_rows()
    response = client.post(PREFIX + path, content=b"{}", auth=auth,
                           headers={"content-type": "application/json"})
    assert response.status_code == 401
    assert response.content == collector_api.UNAUTHORIZED_RESPONSE.body
    assert "www-authenticate" not in response.headers and response.headers["cache-control"] == "no-store"
    assert SENTINEL not in response.text and total_rows() == before


@needs_fastapi
@pytest.mark.parametrize("path", ["/batches", "/heartbeat", "/rotate"])
def test_valid_analyst_credentials_do_not_authenticate_a_collector_request(client, path):
    response = client.post(PREFIX + path, content=b"{}", auth=analyst_auth(),
                           headers={"content-type": "application/json"})
    assert response.status_code == 401 and response.json() == {"error": "unauthorized"}


ANALYST_REQUESTS = [("GET", "/"), ("GET", "/upload"), ("POST", "/upload"), ("GET", "/incident/1"),
                    ("POST", "/incident/1/investigate"), ("POST", "/incident/1/chat")]


@needs_fastapi
@pytest.mark.parametrize("method,path", ANALYST_REQUESTS)
def test_collector_tokens_get_the_analyst_401_on_every_analyst_route(client, method, path):
    from app.telemetry import api as collector_api
    created, token = make_token()
    before = total_rows()
    for header in (bearer(token), {"authorization": f"Bearer {SENTINEL}"}, {"authorization": f"Bearer {created.collector_id}"}):
        response = client.request(method, path, headers=header, content=b"payload=x" if method == "POST" else None)
        assert response.status_code == 401, (method, path)
        assert response.headers["www-authenticate"] == "Basic"
        assert response.content != collector_api.UNAUTHORIZED_RESPONSE.body
        assert token not in response.text and SENTINEL not in response.text
        assert response.headers["cache-control"] == "no-store"
    assert total_rows() == before


@needs_fastapi
def test_a_collector_token_cannot_read_incidents_or_start_an_investigation(client, main):
    created, token = make_token()
    from app import db as app_db
    incident_id = app_db.create_incident_if_new("R1", "WIN11-LAB", 1, "secret-title-xyz", "high", [])
    assert incident_id is not None
    page = client.get(f"/incident/{incident_id}", headers=bearer(token))
    index = client.get("/", headers=bearer(token))
    post = client.post(f"/incident/{incident_id}/investigate", headers=bearer(token))
    for response in (page, index, post):
        assert response.status_code == 401 and "secret-title-xyz" not in response.text
    ok = client.get(f"/incident/{incident_id}", auth=analyst_auth())
    assert ok.status_code == 200 and "secret-title-xyz" in ok.text                  # analyst behavior unchanged


@needs_fastapi
def test_static_assets_stay_public_by_design(client):
    created, token = make_token()
    assert client.get("/static/seaia.css").status_code == 200
    assert client.get("/static/seaia.css", headers=bearer(token)).status_code == 200
    assert client.get("/healthz").json() == {"status": "ok"}


@needs_fastapi
def test_framework_documentation_is_not_exposed(client):
    for path in ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"):
        assert client.get(path).status_code == 404


@needs_fastapi
def test_security_headers_protect_authenticated_pages(client):
    response = client.get("/", auth=analyst_auth())
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


@needs_fastapi
def test_upload_requires_csrf_and_malformed_events_are_safe_400s(client):
    from app import csrf
    auth = analyst_auth()
    token = csrf.issue("upload:0", auth[0])
    payloads = ('{"events":5}', '[{"x":1}]')
    assert client.post("/upload", auth=auth, data={"payload": "[]"}).status_code == 403
    assert client.post("/upload", auth=auth, data={"csrf_token": token, "payload": "[]"},
                       headers={"origin": "https://evil.example"}).status_code == 403
    # Browser-origin evidence keeps a form usable after an application restart
    # invalidates the token rendered into an already-open page.
    assert client.post("/upload", auth=auth,
                       data={"csrf_token": "123.invalid", "payload": '{"events":5}'},
                       headers={"origin": "http://testserver"}).status_code == 400
    assert client.post("/upload", auth=auth,
                       data={"csrf_token": "123.invalid", "payload": '{"events":5}'},
                       headers={"sec-fetch-site": "same-origin"}).status_code == 400
    assert client.post("/upload", auth=auth,
                       data={"csrf_token": token, "payload": '{"events":5}'},
                       headers={"origin": "null",
                                "sec-fetch-site": "same-origin"}).status_code == 400
    assert client.post("/upload", auth=auth,
                       data={"csrf_token": "123.invalid", "payload": "[]"},
                       headers={"origin": "null",
                                "sec-fetch-site": "same-origin"}).status_code == 403
    assert client.post("/upload", auth=auth, data={"payload": "[]"},
                       headers={"sec-fetch-site": "cross-site"}).status_code == 403
    for payload in payloads:
        response = client.post("/upload", auth=auth,
                               data={"csrf_token": token, "payload": payload})
        assert response.status_code == 400 and "Traceback" not in response.text


@needs_fastapi
def test_analyst_authentication_behavior_is_unchanged(client):
    assert client.get("/").status_code == 401
    assert client.get("/").headers["www-authenticate"] == "Basic"
    assert client.get("/", auth=("seaia", SENTINEL)).status_code == 401
    assert client.get("/", auth=analyst_auth()).status_code == 200
    assert client.get("/upload", auth=analyst_auth()).status_code == 200


@needs_fastapi
def test_the_collector_prefix_has_no_analyst_challenge_even_without_any_credentials(client):
    for method, path in (("GET", PREFIX + "/enroll"), ("GET", PREFIX + "/nothing"), ("POST", PREFIX + "/nothing"),
                         ("DELETE", PREFIX + "/batches")):
        response = client.request(method, path)
        assert response.status_code == 404 and "www-authenticate" not in response.headers


@needs_fastapi
def test_a_disabled_collector_api_is_a_404_for_the_whole_prefix_through_the_real_app(tmp_path, monkeypatch):
    module = load_main(tmp_path, monkeypatch, enabled=False)
    try:
        client = TestClient(module.app, client=("203.0.113.9", 5000))
        for path in COLLECTOR_POSTS + ("/x",):
            for method in ("POST", "GET"):
                response = client.request(method, PREFIX + path, content=b"{}", auth=analyst_auth())
                assert response.status_code == 404 and response.content == b'{"detail":"Not Found"}'
        assert client.get("/", auth=analyst_auth()).status_code == 200
    finally:
        sys.modules.pop("app.main", None)


# ------------------------------- middleware path-awareness --------------------------

@needs_fastapi
def test_collector_requests_neither_consume_nor_hit_the_analyst_rate_limit_bucket(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "rate_limit_per_minute", 5, raising=False)
    module = load_main(tmp_path, monkeypatch)
    try:
        client = TestClient(module.app, client=("203.0.113.9", 5000))
        for _ in range(40):                                      # far above the analyst limit of 5
            response = client.get(PREFIX + "/anything")
            assert response.status_code == 404 and response.content == b'{"detail":"Not Found"}'
        for _ in range(5):                                       # the analyst bucket is still completely fresh
            assert client.get("/healthz").status_code == 200
        assert client.get("/healthz").status_code == 429          # and it still limits analysts exactly as before
        assert client.get("/healthz").content == b"Rate limit exceeded"
    finally:
        sys.modules.pop("app.main", None)


@needs_fastapi
def test_an_exhausted_analyst_bucket_does_not_throttle_collectors(tmp_path, monkeypatch):
    from app.telemetry import api as collector_api
    monkeypatch.setattr(settings, "rate_limit_per_minute", 3, raising=False)
    module = load_main(tmp_path, monkeypatch)
    try:
        client = TestClient(module.app, client=("203.0.113.9", 5000))
        statuses = [client.get("/healthz").status_code for _ in range(6)]
        assert statuses == [200, 200, 200, 429, 429, 429]
        created, token = make_token()
        sent = client.post(PREFIX + "/heartbeat", headers=bearer(token), content=json.dumps({
            "schema_version": 1, "sent_ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "collector_version": "1.2.3", "queue": {"state": "empty", "depth_bucket": 0, "oldest_age_bucket": 0},
            "sources": [], "counters": {}}).encode())
        assert sent.status_code in (200, 422)                    # reached the collector service, not the analyst 429
        assert sent.content != b"Rate limit exceeded"
        bad = client.post(PREFIX + "/heartbeat", headers=bearer("col_" + "q" * 26 + "." + "A" * 43), content=b"{}")
        assert (bad.status_code, bad.content) == (401, collector_api.UNAUTHORIZED_RESPONSE.body)
    finally:
        sys.modules.pop("app.main", None)


@needs_fastapi
def test_the_analyst_body_cap_is_unchanged_and_collectors_use_their_own_caps(tmp_path, monkeypatch):
    from app.telemetry import limits
    monkeypatch.setattr(settings, "max_body_bytes", 1500, raising=False)
    monkeypatch.setattr(settings, "collector_max_batch_bytes", 1024, raising=False)   # keeps the serving invariant
    module = load_main(tmp_path, monkeypatch)
    try:
        client = TestClient(module.app, client=("203.0.113.9", 5000))
        analyst = client.post("/upload", auth=analyst_auth(), content=b"x" * 2000)
        assert (analyst.status_code, analyst.content) == (413, b"Request too large")
        created, token = make_token()
        collector = client.post(PREFIX + "/rotate", headers=bearer(token), content=b"x" * 2000)
        assert (collector.status_code, collector.content) == (413, limits.TOO_LARGE_BODY)
        small = client.post(PREFIX + "/rotate", headers=bearer(token), content=b"{")
        assert small.status_code == 400 and small.content != b"Request too large"
    finally:
        sys.modules.pop("app.main", None)


def batch_body(record_ids=(1,), now=None):
    from datetime import timedelta
    from app.telemetry.vocab import Channel
    now = now or datetime.now(timezone.utc)
    event_ts = (now - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    sent_ts = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    events = [{"ts": event_ts, "host": "WIN11-LAB", "source_event_id": 1, "event_type": "process",
               "channel": Channel.SYSMON.value, "source_record_id": rid,
               "image_path": "C:\\Windows\\System32\\cmd.exe", "pid": 100, "command_line": f"cmd.exe /c step {rid}"}
              for rid in record_ids]
    return json.dumps({"schema_version": 1, "batch_id": "batch-0000000001", "batch_seq": 1,
                       "sent_ts": sent_ts, "collector_version": "1.0.0", "events": events}).encode()


@needs_fastapi
def test_the_full_enrollment_and_rotation_flow_works_through_the_real_middleware_stack(client):
    from app.telemetry import registry
    conn = db()
    created = registry.create_collector(conn, "Lab", "WIN11-LAB", datetime.now(timezone.utc))
    conn.close()
    body = json.dumps({"schema_version": 1, "enrollment_code": created.enrollment_code.reveal(),
                       "collector_version": "1.0.0"}).encode()
    enrolled = client.post(PREFIX + "/enroll", content=body, headers={"content-type": "application/json"})
    assert enrolled.status_code == 200 and enrolled.headers["cache-control"] == "no-store"
    token = enrolled.json()["token"]
    rotated = client.post(PREFIX + "/rotate", headers=bearer(token), content=json.dumps(
        {"schema_version": 1, "collector_version": "1.0.0"}).encode())
    assert rotated.status_code == 200 and rotated.json()["token"] != token
    again = client.post(PREFIX + "/enroll", content=body, headers={"content-type": "application/json"})
    assert again.status_code == 401


@needs_fastapi
def test_a_batch_reaches_the_ingest_service_through_the_real_middleware_stack(client):
    created, token = make_token()
    response = client.post(PREFIX + "/batches", headers=bearer(token), content=batch_body())
    assert response.status_code == 200 and set(response.json()) == {"ack", "detection"}
    assert response.json()["ack"]["accepted"] == 1 and total_rows()["telemetry"] == 1


@needs_fastapi
def test_streamed_collector_bodies_survive_the_middleware(client):
    created, token = make_token()
    chunks = iter([batch_body()[:100], batch_body()[100:]])
    response = client.post(PREFIX + "/batches", headers=bearer(token), content=chunks)
    assert response.status_code == 200


@needs_fastapi
def test_invalid_bearer_requests_still_never_read_the_body_through_the_real_stack(client, monkeypatch):
    import starlette.requests as sr
    calls = []
    original = sr.Request.stream

    def spy(self):
        calls.append(self.url.path)
        return original(self)

    monkeypatch.setattr(sr.Request, "stream", spy)
    response = client.post(PREFIX + "/batches", headers={"authorization": f"Bearer {SENTINEL}",
                                                        "content-type": "application/json"}, content=b"x" * 500)
    assert response.status_code == 401
    assert calls == [], "neither the middleware stack nor the router may read an unauthenticated body"


# ------------------------------- startup reconciliation ----------------------------

def seed_pending_batch(tmp_path, monkeypatch):
    """Create the database, a collector and one stored-but-undetected batch BEFORE the app is imported."""
    from app import db as app_db
    from app.telemetry import registry
    from app.telemetry.ingest import AuthenticatedCollector, ingest_batch
    monkeypatch.setattr(settings, "db_path", tmp_path / "main.db", raising=False)
    app_db.init_db()
    conn = db()
    try:
        created = registry.create_collector(conn, "Lab", "WIN11-LAB", NOW)
        registry.enroll(conn, created.enrollment_code.reveal(), NOW)
        result = ingest_batch(conn, AuthenticatedCollector(created.collector_id), batch_body(now=NOW), NOW)
        assert result.detection_state.value == "pending"
    finally:
        conn.close()


def detection_states():
    conn = db()
    try:
        return [r[0] for r in conn.execute("SELECT detection_state FROM ingest_batches ORDER BY id")]
    finally:
        conn.close()


@needs_fastapi
def test_startup_completes_a_pending_batch_when_the_collector_api_is_enabled(tmp_path, monkeypatch):
    seed_pending_batch(tmp_path, monkeypatch)
    assert detection_states() == ["pending"]
    load_main(tmp_path, monkeypatch, enabled=True)
    try:
        assert detection_states() == ["completed"]
    finally:
        sys.modules.pop("app.main", None)


@needs_fastapi
def test_startup_completes_a_pending_batch_even_when_the_collector_api_is_disabled(tmp_path, monkeypatch):
    seed_pending_batch(tmp_path, monkeypatch)
    assert detection_states() == ["pending"]
    module = load_main(tmp_path, monkeypatch, enabled=False)
    try:
        assert detection_states() == ["completed"]                    # stored work is reconciled regardless
        client = TestClient(module.app, client=("203.0.113.9", 5000))
        for path in COLLECTOR_POSTS + ("/x",):                          # ... while the API itself stays absent
            for method in ("POST", "GET"):
                response = client.request(method, PREFIX + path, content=b"{}")
                assert response.status_code == 404 and response.content == b'{"detail":"Not Found"}'
        assert total_rows()["ingest_batches"] == 1                      # and no new ingestion happened
    finally:
        sys.modules.pop("app.main", None)


@needs_fastapi
def test_startup_reconciliation_uses_the_bounded_configured_limits(tmp_path, monkeypatch):
    from app.telemetry import detection_ledger
    seen = {}
    real = detection_ledger.reconcile

    def spy(conn, now, **kwargs):
        seen.update(kwargs)
        seen["init_done"] = conn.execute("SELECT COUNT(*) FROM collectors").fetchone()[0] >= 0
        return real(conn, now, **kwargs)

    monkeypatch.setattr(settings, "collector_detection_max_attempts", 7, raising=False)
    monkeypatch.setattr(detection_ledger, "reconcile", spy)
    load_main(tmp_path, monkeypatch)
    try:
        assert seen["max_attempts"] == 7 and seen["init_done"]
        assert 1 <= seen["limit"] <= 100 and 0 < seen["time_budget_seconds"] <= 60
    finally:
        sys.modules.pop("app.main", None)


@needs_fastapi
def test_a_reconciliation_failure_never_stops_startup_and_leaks_nothing(tmp_path, monkeypatch, caplog):
    from app.telemetry import detection_ledger

    def explode(*args, **kwargs):
        raise RuntimeError(SENTINEL)

    monkeypatch.setattr(detection_ledger, "reconcile", explode)
    module = load_main(tmp_path, monkeypatch)
    try:
        assert TestClient(module.app).get("/healthz").status_code == 200
        assert SENTINEL not in caplog.text
    finally:
        sys.modules.pop("app.main", None)

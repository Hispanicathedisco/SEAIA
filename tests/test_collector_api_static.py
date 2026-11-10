"""Static architecture tests for the collector router (PM1 Task 17). Pure AST/text analysis of
``app/telemetry/api.py``: no FastAPI import is needed, so this suite runs everywhere."""
from __future__ import annotations

import ast
import json
import pathlib
import re

import pytest

from app.telemetry import heartbeat, ingest, schema

ROOT = pathlib.Path(__file__).resolve().parents[1]
API_PATH = ROOT / "app" / "telemetry" / "api.py"
SOURCE = API_PATH.read_text(encoding="utf-8")
TREE = ast.parse(SOURCE)

BEARER_HANDLERS = ("batches", "heartbeat_endpoint", "rotate")
HANDLERS = ("enroll",) + BEARER_HANDLERS
SINK = "collector_not_found"


def functions():
    return {node.name: node for node in ast.walk(TREE) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}


FUNCS = functions()


def calls_in(node):
    return [n for n in ast.walk(node) if isinstance(n, ast.Call)]


def direct(node):
    """Every descendant of a function, NOT descending into functions nested inside it."""
    stack = list(ast.iter_child_nodes(node))
    while stack:
        current = stack.pop()
        yield current
        if not isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            stack.extend(ast.iter_child_nodes(current))


def direct_calls(node):
    return [n for n in direct(node) if isinstance(n, ast.Call)]


def request_attrs(node):
    return {n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)
            and isinstance(n.value, ast.Name) and n.value.id == "request"}


def call_name(call):
    func = call.func
    parts = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
    return ".".join(reversed(parts))


def names_in(node):
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} | \
           {n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)}


def first_line(node, predicate):
    lines = [n.lineno for n in ast.walk(node) if predicate(n)]
    return min(lines) if lines else None


def decorators_of(name):
    return [d for d in FUNCS[name].decorator_list]


# ------------------------------- imports -------------------------------------

ALLOWED_ABSOLUTE = {"__future__", "logging", "sqlite3", "time", "dataclasses", "datetime", "typing",
                    "anyio.from_thread", "fastapi", "fastapi.routing"}
ALLOWED_RELATIVE = {("config", 2), ("", 1), ("jsonstrict", 1), ("limits", 1), ("schema", 1), ("vocab", 1)}
ALLOWED_SERVICES = {"detection_ledger", "heartbeat", "ingest", "registry", "schema", "tokens"}


def test_the_router_imports_only_allowed_modules():
    for node in ast.walk(TREE):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name in ALLOWED_ABSOLUTE, alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0:
                assert node.module in ALLOWED_ABSOLUTE, node.module
            else:
                assert (node.module or "", node.level) in ALLOWED_RELATIVE, (node.module, node.level)
                if node.module is None:
                    assert {a.name for a in node.names} <= ALLOWED_SERVICES, [a.name for a in node.names]


def test_the_router_does_not_import_analyst_or_unrelated_modules():
    imported = set()
    for node in ast.walk(TREE):
        if isinstance(node, ast.Import):
            imported |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add(("." * node.level) + (node.module or ""))
            imported |= {a.name for a in node.names}
    for forbidden in ("app.main", "app.auth", "app.db", "app.tools", "app.agent", "app.detection", "openai",
                      "requests", "httpx", "socket", "subprocess", "jinja2", "pydantic", "hashlib", "hmac",
                      "secrets", "json", "..auth", "..db", "..main", "..detection", "credentials_match", "events",
                      "sql", "migrations", "admin"):
        assert forbidden not in imported, forbidden
    assert "require_auth" not in SOURCE and "HTTPBasic" not in SOURCE


def test_the_router_module_itself_does_not_import_main():
    """Task 17 left main.py alone; Task 18 wires it (tests/test_collector_isolation.py). The router must
    still never import the application module, so the dependency points one way only."""
    for node in ast.walk(TREE):
        if isinstance(node, ast.Import):
            assert not [a for a in node.names if a.name.split(".")[-1] == "main"]
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[-1] != "main" and "main" not in [a.name for a in node.names]


# ------------------------------- route inventory ----------------------------------

def route_decorators():
    found = []
    for name, node in FUNCS.items():
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute) \
                    and isinstance(decorator.func.value, ast.Name) and decorator.func.value.id == "router":
                found.append((name, decorator.func.attr, decorator))
    return found


def test_exactly_four_post_endpoints_and_one_fixed_404_sink_exist():
    routes = route_decorators()
    posts = {(name, d.args[0].value) for name, verb, d in routes if verb == "post"}
    assert posts == {("enroll", "/enroll"), ("batches", "/batches"), ("heartbeat_endpoint", "/heartbeat"),
                     ("rotate", "/rotate")}
    others = [(name, verb) for name, verb, _ in routes if verb != "post"]
    assert others == [(SINK, "api_route"), (SINK, "api_route")]
    assert not [verb for _, verb, _ in routes if verb in ("get", "put", "patch", "delete", "head", "options")]


def test_the_sink_only_returns_the_fixed_404():
    sink = FUNCS[SINK]
    assert [call_name(c) for c in direct_calls(sink) if c.lineno >= sink.lineno] == ["_to_response"]
    returns = [n for n in direct(sink) if isinstance(n, ast.Return)]
    assert len(returns) == 1 and ast.unparse(returns[0].value) == "_to_response(DISABLED_RESPONSE)"
    assert request_attrs(sink) == set()


def test_no_handler_declares_a_body_parameter_or_response_model_with_data():
    for name in HANDLERS:
        args = FUNCS[name].args
        assert [a.arg for a in args.args] in (["request"], ["request", "collector"]), name
        assert not args.kwonlyargs and args.vararg is None and args.kwarg is None
    for forbidden in ("Body(", "Form(", "File(", "UploadFile", "Query(", "Cookie(", "Header(", "Path("):
        assert forbidden not in SOURCE, forbidden


def test_every_post_route_uses_response_class_response_and_no_model():
    for name in HANDLERS:
        (decorator,) = [d for d in decorators_of(name)]
        keywords = {k.arg: ast.unparse(k.value) for k in decorator.keywords}
        assert keywords == {"response_class": "Response"}, (name, keywords)


# ------------------------------- the collector dependency ----------------------------

def depends_target(name):
    defaults = FUNCS[name].args.defaults
    targets = []
    for default in defaults:
        if isinstance(default, ast.Call) and call_name(default) == "Depends":
            targets.append(ast.unparse(default.args[0]))
    return targets


def test_every_bearer_route_uses_the_collector_dependency_and_enroll_uses_none():
    for name in BEARER_HANDLERS:
        assert depends_target(name) == ["require_collector"], name
    assert depends_target("enroll") == []
    depends_calls = [c for c in calls_in(TREE) if call_name(c) == "Depends"]
    assert len(depends_calls) == 3 and all(ast.unparse(c.args[0]) == "require_collector" for c in depends_calls)


def test_no_route_uses_the_analyst_credential_dependency():
    assert "require_auth" not in SOURCE
    assert "Authorization" not in [a.id for a in ast.walk(TREE) if isinstance(a, ast.Name)]


BODY_READERS = {"stream", "body", "json", "form", "receive", "read"}


def test_the_dependency_never_reads_or_parses_the_body():
    dependency = FUNCS["require_collector"]
    assert request_attrs(dependency) <= {"headers", "client"}
    assert not (names_in(dependency) & {"stream", "receive"})
    assert not (names_in(dependency) & {"_read_body", "_request_chunks", "parse_strict_json", "ingest_batch",
                                          "process_heartbeat", "parse_rotate_request", "enroll_gate"})
    assert [a.arg for a in dependency.args.args] == ["request"]


def test_the_dependency_runs_its_checks_in_the_approved_order():
    dependency = FUNCS["require_collector"]

    def line(text):
        hits = [n.lineno for n in ast.walk(dependency) if isinstance(n, (ast.Call, ast.Attribute))
                and text in ast.unparse(n)]
        assert hits, text
        return min(hits)

    order = [line("is_enabled()"), line("rt.preauth.acquire"), line("rt.failed_auth.check"),
             line("registry.authenticate_header"), line("rt.collectors.acquire")]
    assert order == sorted(order) and len(set(order)) == len(order)
    assert line("record_failure") > line("authenticate_header")


def test_bearer_handlers_read_the_body_only_through_the_bounded_helper_and_only_after_the_dependency():
    for name in BEARER_HANDLERS:
        handler = FUNCS[name]
        reads = [c for c in calls_in(handler) if call_name(c) == "_read_body"]
        assert len(reads) == 1, name
        assert request_attrs(handler) == set() or request_attrs(handler) <= {"headers", "client"}, name
        assert not (names_in(handler) & {"stream", "_request_chunks", "enroll_gate"}), name
        service_line = first_line(handler, lambda n: isinstance(n, ast.Call) and call_name(n).split(".")[0]
                                  in ("ingest", "heartbeat", "registry", "schema", "detection_ledger")
                                  and call_name(n) != "heartbeat.MAX_HEARTBEAT_BYTES")
        assert reads[0].lineno <= service_line, name
        assert "collector" in [a.arg for a in handler.args.args]


def test_only_the_stream_helper_touches_the_request_body():
    users = [name for name, node in FUNCS.items() if names_in(node) & {"stream"}]
    assert users == ["_request_chunks"]
    for attr in ("body", "json", "form", "receive"):
        assert not [n for n in ast.walk(TREE) if isinstance(n, ast.Attribute) and n.attr == attr
                    and isinstance(n.value, ast.Name) and n.value.id == "request"], attr
    callers = {name for name, node in FUNCS.items()
               if [c for c in direct_calls(node) if call_name(c) == "_request_chunks"]}
    assert callers == {"_read_body", "enroll"}
    readers = {name for name, node in FUNCS.items() if [c for c in direct_calls(node) if call_name(c) == "_read_body"]}
    assert readers == set(BEARER_HANDLERS)
    for name in HANDLERS + ("require_collector",):
        assert request_attrs(FUNCS[name]) <= {"headers", "client"}, name


# ------------------------------------ /enroll -------------------------------------

def test_enroll_is_the_only_handler_that_reads_a_body_before_authentication_and_only_through_the_gate():
    enroll = FUNCS["enroll"]
    process = [c for c in calls_in(enroll) if call_name(c) == "rt.enroll_gate.process"]
    assert len(process) == 1
    keywords = {k.arg: ast.unparse(k.value) for k in process[0].keywords}
    assert keywords["chunks"] == "_request_chunks(request)" and keywords["before_read"] == "open_code_gate"
    assert not [c for c in calls_in(enroll) if call_name(c) == "_read_body"]
    assert not (names_in(enroll) & {"stream", "receive", "BoundedBodyReader"})
    assert request_attrs(enroll) <= {"headers", "client"}
    # the credential service runs only after the gate accepted the envelope
    gate_line = process[0].lineno
    enroll_line = first_line(enroll, lambda n: isinstance(n, ast.Call) and call_name(n) == "registry.enroll")
    assert gate_line < enroll_line
    assert not [n for n in ast.walk(enroll) if isinstance(n, ast.Call)
                and call_name(n) in ("registry.authenticate_header", "registry.authenticate", "registry.rotate")]


def test_the_open_code_gate_is_the_registry_service_run_as_the_before_read_hook():
    gate = FUNCS["open_code_gate"]
    calls = [call_name(c) for c in direct_calls(gate)]
    assert calls.count("registry.has_open_enrollment") == 1
    assert "_open_code_exists" not in SOURCE and "_OPEN_CODE_GATE_SQL" not in SOURCE
    assert not [c for c in direct_calls(gate) if call_name(c).endswith(".execute")]


SQL_START = re.compile(r"^\s*(select\s+\S|insert\s+(or\s+\w+\s+)?into\b|update\s+\S+\s+set\b|delete\s+from\b|"
                       r"(drop|alter|create)\s+(table|index|trigger|view)\b|pragma\s+\w|begin(\s+\w+)?\s*$|"
                       r"commit\s*$|rollback\s*$|with\s+\w+\s+as\b|replace\s+into\b|attach\s|vacuum\b)", re.I)
SQL_SHAPE = re.compile(r"\b(select\b.+\bfrom|insert\s+into|delete\s+from|update\s+\w+\s+set|"
                       r"create\s+(table|index|trigger)|drop\s+(table|index))\b", re.I | re.S)


def string_constants():
    docstrings = set()
    for node in ast.walk(TREE):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant):
                docstrings.add(id(body[0].value))
    return [n.value for n in ast.walk(TREE) if isinstance(n, ast.Constant) and isinstance(n.value, str)
            and id(n) not in docstrings]


def test_the_router_contains_no_sql_and_makes_no_direct_execute_calls():
    assert not [call_name(c) for c in calls_in(TREE) if call_name(c).split(".")[-1] in (
        "execute", "executemany", "executescript", "cursor", "commit", "rollback", "fetchone", "fetchall",
        "fetchmany", "set_trace_callback", "create_function")]
    for text in string_constants():
        assert not SQL_START.match(text) and not SQL_SHAPE.search(text), text
    for fragment in ("SELECT", "INSERT", "UPDATE ", "DELETE FROM", "FROM collector", "PRAGMA", "LIMIT 1"):
        assert fragment not in SOURCE, fragment
    # the database appears only as a connection factory and as error types
    uses = {ast.unparse(n) for n in ast.walk(TREE) if isinstance(n, ast.Attribute)
            and isinstance(n.value, ast.Name) and n.value.id == "sqlite3"}
    assert uses <= {"sqlite3.connect", "sqlite3.Row", "sqlite3.Error", "sqlite3.Connection"}, uses


def test_the_sql_checker_itself_detects_sql():
    assert SQL_START.match("SELECT 1") and SQL_SHAPE.search("x select a from b")
    assert SQL_START.match(" update t set a=1") and SQL_SHAPE.search("DELETE FROM t")


# -------------------------- thin handlers, fixed responses -------------------------

def test_the_router_is_thin_services_do_the_work():
    services = {"registry.enroll", "registry.rotate", "registry.authenticate_header", "ingest.ingest_batch",
                "heartbeat.process_heartbeat", "detection_ledger.attempt_after_ingest"}
    called = {call_name(c) for c in calls_in(TREE)}
    assert services <= called
    for forbidden in ("hash_token_secret", "hash_candidate", "compare_digest", "digests_equal", "verify_enrollment_code",
                      "store_events", "run_detection", "detect(", "sha256", "token_hash", "code_hash"):
        assert forbidden not in SOURCE, forbidden


def test_no_error_text_is_ever_formatted_into_a_response_or_log():
    assert not [n for n in ast.walk(TREE) if isinstance(n, ast.JoinedStr)], "no f-strings in the router"
    for needle in ("str(exc", "repr(exc", "exc.args", "traceback", "format_exc", "exc_info", "%s", ".format(",
                   "exception("):
        assert needle not in SOURCE, needle
    allowed_exc_attrs = {"code", "sqlite_errorcode", "response"}      # typed fields only, never text
    for node in ast.walk(TREE):
        if isinstance(node, ast.ExceptHandler) and node.name:
            used = [n for n in ast.walk(node) if isinstance(n, ast.Name) and n.id == node.name]
            for name_node in used:
                parents = [p for p in ast.walk(node) if isinstance(p, ast.Attribute) and p.value is name_node]
                typed_hand_off = [c for c in ast.walk(node) if isinstance(c, ast.Call)
                                  and call_name(c) == "_refusal_for_registry" and c.args == [name_node]]
                code_probe = [c for c in ast.walk(node) if isinstance(c, ast.Call) and call_name(c) == "getattr"
                              and c.args[0] is name_node and ast.unparse(c.args[1]) == "'sqlite_errorcode'"]
                typed_hand_off = typed_hand_off or code_probe
                assert typed_hand_off or (parents and all(p.attr in allowed_exc_attrs for p in parents)), (
                    node.lineno, node.name)
    for call in calls_in(TREE):
        if call_name(call).startswith("_log."):
            assert len(call.args) == 1 and isinstance(call.args[0], ast.Constant) and not call.keywords


def test_every_error_path_uses_a_fixed_constant_response():
    for call in calls_in(TREE):
        if call_name(call) in ("_to_response", "_Refusal"):
            for arg in call.args:
                text = ast.unparse(arg)
                assert ("_RESPONSE" in text or text in ("refusal.response", "outcome.response", "fixed")
                        or text.startswith(("response_for_code(", "_refusal_for_registry(",
                                            "rate_limited_response("))), text


def test_fixed_response_bodies_are_constant_json_and_distinct_per_class():
    import app.telemetry.limits as limits
    constants = {}
    for name in ("UNAUTHORIZED_RESPONSE", "BUSY_RESPONSE", "SERVER_ERROR_RESPONSE", "CLOCK_SKEW_RESPONSE",
                 "BATCH_CONFLICT_RESPONSE"):
        node = next(n for n in TREE.body if isinstance(n, ast.Assign) and n.targets[0].id == name)
        status, body = node.value.args[0].value, node.value.args[1].value
        assert isinstance(body, bytes) and isinstance(json.loads(body), dict)
        constants[name] = (status, body)
    assert constants["UNAUTHORIZED_RESPONSE"][0] == 401 and constants["BUSY_RESPONSE"][0] == 503
    assert constants["SERVER_ERROR_RESPONSE"][0] == 500 and constants["CLOCK_SKEW_RESPONSE"][0] == 422
    assert constants["BATCH_CONFLICT_RESPONSE"][0] == 409
    bodies = [b for _, b in constants.values()] + [limits.NOT_FOUND_BODY, limits.RATE_LIMITED_BODY,
                                                   limits.UNSUPPORTED_MEDIA_BODY, limits.INVALID_REQUEST_BODY,
                                                   limits.TOO_LARGE_BODY]
    assert len(set(bodies)) == len(bodies)


def _table():
    node = next(n for n in TREE.body if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "_CODE_RESPONSES")
    return {k.value: ast.unparse(v) for k, v in zip(node.value.keys, node.value.values)}


def test_the_code_table_covers_every_ingest_and_heartbeat_error_code():
    table = _table()
    for code in set(ingest.IngestError.MESSAGES) | set(heartbeat.HeartbeatError.MESSAGES) | {"invalid_rotation"}:
        assert code in table, code
    assert set(table) == set(ingest.IngestError.MESSAGES) | set(heartbeat.HeartbeatError.MESSAGES) | {
        "invalid_rotation"}


def test_response_models_are_the_allowlisted_ones():
    used = {n.attr for n in ast.walk(TREE) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
            and n.value.id == "schema"}
    models = {name for name in used if name.endswith("Response")}
    assert models == {"EnrollResponse", "RotateResponse"}
    assert {m.__name__ for m in schema.RESPONSE_MODELS} >= models | {"BatchResponse", "HeartbeatResponse"}
    assert "render_batch_response" in used and "heartbeat.response_bytes" in {
        call_name(c) for c in calls_in(TREE)}
    assert not (used & {"Ack", "AckResult", "CollectorEvent"})


def test_no_route_returns_stored_telemetry_configuration_or_instructions():
    for needle in ("get_events", "list_incidents", "events.", "telemetry\"", "settings.db_path\n", "model_dump()",
                   "jsonable_encoder", "JSONResponse", "HTMLResponse", "FileResponse", "StreamingResponse",
                   "RedirectResponse", "templates"):
        assert needle not in SOURCE, needle
    returns = [ast.unparse(n.value) for name in HANDLERS for n in direct(FUNCS[name])
               if isinstance(n, ast.Return) and n.value is not None]
    assert returns
    for text in returns:
        assert text.startswith(("_to_response(", "_json_response(")), text


def test_every_response_is_built_with_no_store():
    assert SOURCE.count('"Cache-Control"') >= 2 and 'NO_STORE = "no-store"' in SOURCE
    helper = FUNCS["_to_response"]
    assert "Cache-Control" in ast.unparse(helper) and "Cache-Control" in ast.unparse(FUNCS["_json_response"])
    route_handler = FUNCS["get_route_handler"]
    assert "Cache-Control" in ast.unparse(route_handler) and "_Refusal" in ast.unparse(route_handler)
    assert "route_class=CollectorRoute" in SOURCE


def test_no_get_endpoint_and_no_wildcard_cors_or_docs_exposure():
    for needle in (".get(\"/", ".get('/", "CORSMiddleware", "openapi_url", "docs_url", "StaticFiles", "mount("):
        assert needle not in SOURCE, needle


def test_the_router_prefix_is_the_collector_prefix():
    assert 'API_PREFIX = "/api/collector/v1"' in SOURCE
    assert "APIRouter(prefix=API_PREFIX, route_class=CollectorRoute)" in SOURCE


def test_disabled_state_is_checked_first_in_every_path():
    assert "is_enabled()" in ast.unparse(FUNCS["require_collector"]).split("\n")[1] or \
        ast.unparse(FUNCS["require_collector"]).index("is_enabled()") < ast.unparse(
            FUNCS["require_collector"]).index("rt.preauth")
    assert "enabled=is_enabled" in SOURCE


@pytest.mark.parametrize("name", ["registry", "heartbeat", "ingest", "detection_ledger", "tokens", "schema"])
def test_each_service_module_exists_and_is_used(name):
    assert (ROOT / "app" / "telemetry" / f"{name}.py").exists()
    assert f"{name}." in SOURCE

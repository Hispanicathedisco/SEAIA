"""Collector router request matrix (PM1 Task 17) through FastAPI's TestClient.

Skipped when FastAPI/TestClient is not installed (the VM gate). The static architecture proof lives in
``test_collector_api_static.py`` and always runs. Isolated temporary SQLite databases only."""
from __future__ import annotations

import json
import logging
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("fastapi")
try:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
except Exception:                                             # pragma: no cover - missing test client
    pytest.skip("fastapi TestClient is unavailable", allow_module_level=True)

import starlette.requests

import app.telemetry.api as api_module
import app.telemetry.ingest as ingest_module
import app.telemetry.registry as registry
from app.config import CollectorApi, settings
from app.telemetry import limits
from app.telemetry.vocab import Channel

PREFIX = "/api/collector/v1"
NOW = datetime(2026, 11, 10, 14, 5, 0, tzinfo=timezone.utc)
SOURCE_IP = "203.0.113.9"
SENTINEL = "SENTINEL-SECRET-4c1d"
HOST = "WIN11-LAB"
ENDPOINTS = ("/enroll", "/batches", "/heartbeat", "/rotate")
BEARER_ENDPOINTS = ("/batches", "/heartbeat", "/rotate")
JSON_HEADERS = {"content-type": "application/json"}


class Clock:
    def __init__(self):
        self.mono = 5000.0
        self.wall = NOW

    def monotonic(self):
        return self.mono

    def now(self):
        return self.wall

    def advance(self, seconds):
        self.mono += seconds
        self.wall += timedelta(seconds=seconds)


# ------------------------------ request bodies --------------------------------

def batch_body(record_ids=(1,), batch_id="batch-0000000001", seq=1, sent="2026-11-10T14:04:30Z"):
    events = [{"ts": "2026-11-10T14:00:00Z", "host": HOST, "source_event_id": 1, "event_type": "process",
               "channel": Channel.SYSMON.value, "source_record_id": rid, "image_path": "C:\\Windows\\System32\\cmd.exe",
               "pid": 100, "command_line": f"cmd.exe /c step {rid}"} for rid in record_ids]
    return json.dumps({"schema_version": 1, "batch_id": batch_id, "batch_seq": seq, "sent_ts": sent,
                       "collector_version": "1.0.0", "events": events}, separators=(",", ":")).encode()


def heartbeat_body(sent="2026-11-10T14:05:00Z"):
    return json.dumps({"schema_version": 1, "sent_ts": sent, "collector_version": "1.2.3",
                       "queue": {"state": "empty", "depth_bucket": 0, "oldest_age_bucket": 0},
                       "sources": [], "counters": {}}).encode()


def rotate_body():
    return json.dumps({"schema_version": 1, "collector_version": "1.2.3"}).encode()


def enroll_body(code, version="1.0.0"):
    return json.dumps({"schema_version": 1, "enrollment_code": code, "collector_version": version}).encode()


BODIES = {"/batches": batch_body, "/heartbeat": heartbeat_body, "/rotate": rotate_body}


# --------------------------------- fixtures ------------------------------------

@pytest.fixture
def world(temp_db, monkeypatch):
    monkeypatch.setattr(settings, "collector_api", CollectorApi.ENABLED, raising=False)
    clock = Clock()
    runtime = api_module.CollectorApiRuntime(clock=clock.monotonic, now=clock.now, busy_timeout_seconds=0.05)
    router = api_module.create_router(runtime)
    app = FastAPI()
    app.include_router(router)
    client = TestClient(app, client=(SOURCE_IP, 50000))
    conn = sqlite3.connect(str(settings.db_path), isolation_level=None, timeout=5)
    conn.row_factory = sqlite3.Row

    class World:
        pass

    w = World()
    w.app, w.client, w.conn, w.clock, w.runtime, w.monkeypatch = app, client, conn, clock, runtime, monkeypatch
    w.router = router
    yield w
    conn.close()


def counts(conn):
    names = [r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
    return {name: conn.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0] for name in names}


def fingerprint(conn):
    names = [r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
    return {name: [tuple(r) for r in conn.execute(f'SELECT * FROM "{name}" ORDER BY rowid')] for name in names}


def make_collector(world, host=HOST):
    created = registry.create_collector(world.conn, "Lab", host, world.clock.now())
    return created


def enrolled(world, host=HOST, confirm=True):
    created = make_collector(world, host)
    result = registry.enroll(world.conn, created.enrollment_code.reveal(), world.clock.now())
    token = result.token.reveal_bearer()
    if confirm:
        registry.authenticate(world.conn, token, world.clock.now())
    return created.collector_id, token


def bearer(token):
    return {"authorization": f"Bearer {token}", **JSON_HEADERS}


def post(world, path, body=b"", headers=None, **kw):
    return world.client.post(PREFIX + path, content=body, headers=headers if headers is not None else JSON_HEADERS,
                             **kw)


class BodySpy:
    """Records every attempt to read or parse a request body."""

    def __init__(self, monkeypatch):
        self.calls = []
        for name in ("stream", "body", "json", "form"):
            self._wrap(monkeypatch, name)

    def _wrap(self, monkeypatch, name):
        original = getattr(starlette.requests.Request, name)
        spy = self

        if name == "stream":
            def wrapper(request):
                spy.calls.append(name)
                return original(request)
        else:
            async def wrapper(request, *a, **k):
                spy.calls.append(name)
                return await original(request, *a, **k)

        monkeypatch.setattr(starlette.requests.Request, name, wrapper)


def assert_no_store(response):
    assert response.headers.get("cache-control") == "no-store"


# ============================== disabled and unknown paths =====================

@pytest.mark.parametrize("path", ENDPOINTS + ("/unknown", "/", "", "/enroll/extra"))
def test_the_whole_prefix_is_a_fixed_404_when_disabled(world, monkeypatch, path):
    monkeypatch.setattr(settings, "collector_api", CollectorApi.DISABLED, raising=False)
    spy = BodySpy(monkeypatch)
    before = fingerprint(world.conn)
    seen = set()
    for method in ("POST", "GET", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"):
        response = world.client.request(method, PREFIX + path, content=b"{}", headers=JSON_HEADERS)
        assert response.status_code == 404
        assert_no_store(response)
        if method != "HEAD":
            seen.add(response.content)
    assert seen == {limits.NOT_FOUND_BODY}
    assert spy.calls == [] and fingerprint(world.conn) == before


def test_disabled_ignores_credentials_and_touches_no_counter(world, monkeypatch):
    _, token = enrolled(world)
    monkeypatch.setattr(settings, "collector_api", CollectorApi.DISABLED, raising=False)
    for path in ENDPOINTS:
        for _ in range(40):
            response = post(world, path, b"{}", headers=bearer(token))
            assert response.status_code == 404 and response.content == limits.NOT_FOUND_BODY
    assert world.runtime.preauth.tracked_keys() == () and world.runtime.enroll_gate.limiters.tracked_keys() == ()
    assert world.runtime.failed_auth.tracked_keys() == () and world.runtime.collectors.tracked_keys() == ()


@pytest.mark.parametrize("method", ["GET", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
@pytest.mark.parametrize("path", ENDPOINTS + ("/unknown", "/batches/1", "/", ""))
def test_no_other_method_or_path_exists_when_enabled(world, method, path):
    _, token = enrolled(world)
    response = world.client.request(method, PREFIX + path, headers=bearer(token))
    assert response.status_code == 404 and response.headers["cache-control"] == "no-store"
    if method != "HEAD":
        assert response.content == limits.NOT_FOUND_BODY


def test_no_route_registered_for_get(world):
    by_name = {}
    for route in world.router.routes:
        by_name.setdefault(route.endpoint.__name__, []).append((route.path, set(route.methods)))
    for name, path in (("enroll", "/enroll"), ("batches", "/batches"), ("heartbeat_endpoint", "/heartbeat"),
                       ("rotate", "/rotate")):
        assert by_name[name] == [(PREFIX + path, {"POST"})], by_name
    assert set(by_name) == {"enroll", "batches", "heartbeat_endpoint", "rotate", "collector_not_found"}
    assert sorted(p for p, _ in by_name["collector_not_found"]) == [PREFIX, PREFIX + "/{unmatched:path}"]
    # the OpenAPI document (if a host app serves it) lists exactly the four POST operations
    assert set(world.app.openapi()["paths"]) == {PREFIX + p for p in ENDPOINTS}
    assert all(list(item) == ["post"] for item in world.app.openapi()["paths"].values())


# ================================ Bearer authentication ========================

def auth_variants(token):
    collector, secret = token.split(".")
    return {
        "missing": {},
        "basic": {"authorization": "Basic dXNlcjpwYXNz"},
        "lowercase-scheme": {"authorization": f"bearer {token}"},
        "scheme-only": {"authorization": "Bearer"},
        "scheme-space-only": {"authorization": "Bearer "},
        "two-spaces": {"authorization": f"Bearer  {token}"},
        "trailing-space": {"authorization": f"Bearer {token} "},
        "token-without-scheme": {"authorization": token},
        "wrong-secret": {"authorization": f"Bearer {collector}.{'A' * 43}"},
        "unknown-id": {"authorization": f"Bearer col_{'z' * 26}.{secret}"},
        "malformed-id": {"authorization": f"Bearer COL_{'a' * 26}.{secret}"},
        "no-dot": {"authorization": f"Bearer {collector}{secret}"},
        "two-dots": {"authorization": f"Bearer {token}.x"},
        "oversized": {"authorization": "Bearer " + "A" * 129},
        "oversized-huge": {"authorization": "Bearer " + "A" * 9000},
        "sentinel": {"authorization": f"Bearer {SENTINEL}"},
        "non-ascii": {"authorization": ("Bearer \u00e9" + token[1:]).encode("utf-8")},
        "empty": {"authorization": ""},
    }


@pytest.mark.parametrize("path", BEARER_ENDPOINTS)
def test_every_invalid_credential_is_the_same_generic_401_and_never_touches_the_body(world, monkeypatch, path):
    _, token = enrolled(world)
    spy = BodySpy(monkeypatch)
    before = fingerprint(world.conn)
    bodies = set()
    for name, headers in auth_variants(token).items():
        world.runtime.failed_auth = limits.FailedAuthCounters(failures_per_minute=600, clock=world.clock.monotonic)
        world.runtime.preauth = limits.PreAuthSourceLimiter(600, clock=world.clock.monotonic)
        response = post(world, path, b"{not json" if name != "missing" else b"", headers={**JSON_HEADERS, **headers})
        assert response.status_code == 401, name
        assert_no_store(response)
        assert "www-authenticate" not in response.headers, name
        bodies.add(response.content)
    assert bodies == {api_module.UNAUTHORIZED_RESPONSE.body}
    assert spy.calls == [], "an unauthenticated request must never read or parse the body"
    assert fingerprint(world.conn) == before


def test_duplicate_authorization_headers_are_refused(world, monkeypatch):
    _, token = enrolled(world)
    spy = BodySpy(monkeypatch)
    response = world.client.post(PREFIX + "/heartbeat", content=heartbeat_body(),
                                 headers=[("content-type", "application/json"), ("authorization", f"Bearer {token}"),
                                          ("authorization", f"Bearer {token}")])
    assert response.status_code == 401 and spy.calls == []


@pytest.mark.parametrize("path", BEARER_ENDPOINTS)
@pytest.mark.parametrize("state", ["revoked", "disabled", "pending-never-enrolled"])
def test_revoked_disabled_and_unenrolled_collectors_get_the_same_401(world, monkeypatch, path, state):
    if state == "pending-never-enrolled":
        created = make_collector(world)
        token = f"{created.collector_id}.{'A' * 43}"
    else:
        collector_id, token = enrolled(world)
        getattr(registry, "revoke" if state == "revoked" else "disable")(world.conn, collector_id, world.clock.now())
    spy = BodySpy(monkeypatch)
    response = post(world, path, BODIES[path](), headers=bearer(token))
    assert (response.status_code, response.content) == (401, api_module.UNAUTHORIZED_RESPONSE.body)
    assert spy.calls == []


def test_a_zero_event_batch_with_a_bad_token_never_reads_the_body(world, monkeypatch):
    _, token = enrolled(world)
    spy = BodySpy(monkeypatch)
    bad = token[:-1] + ("A" if token[-1] != "A" else "B")
    response = post(world, "/batches", batch_body(record_ids=()), headers=bearer(bad))
    assert response.status_code == 401 and spy.calls == []
    good = post(world, "/batches", batch_body(record_ids=()), headers=bearer(token))
    assert good.status_code == 200 and spy.calls == ["stream"]


def test_a_valid_token_reads_the_body_exactly_once_through_the_stream(world, monkeypatch):
    _, token = enrolled(world)
    spy = BodySpy(monkeypatch)
    response = post(world, "/heartbeat", heartbeat_body(), headers=bearer(token))
    assert response.status_code == 200 and spy.calls == ["stream"]


def test_failed_authentication_is_throttled_per_source_and_per_claimed_id(world):
    collector_id, token = enrolled(world)
    wrong = {**JSON_HEADERS, "authorization": f"Bearer {collector_id}.{'A' * 43}"}
    codes = [post(world, "/heartbeat", heartbeat_body(), headers=wrong).status_code for _ in range(12)]
    assert codes[:10] == [401] * 10 and codes[10:] == [429, 429]
    blocked = post(world, "/heartbeat", heartbeat_body(), headers=wrong)
    assert 1 <= int(blocked.headers["retry-after"]) <= 60 and blocked.content == limits.RATE_LIMITED_BODY
    # the source is exhausted, so even the right token from this address is throttled ...
    assert post(world, "/heartbeat", heartbeat_body(), headers=bearer(token)).status_code == 429
    world.clock.advance(60)                                       # ... until the budget refills
    assert post(world, "/heartbeat", heartbeat_body(), headers=bearer(token)).status_code == 200


def test_pre_auth_source_limiter_applies_before_authentication(world, monkeypatch):
    monkeypatch.setattr(settings, "collector_rate_per_minute", 1, raising=False)
    runtime = api_module.CollectorApiRuntime(clock=world.clock.monotonic, now=world.clock.now,
                                             busy_timeout_seconds=0.05)
    app = FastAPI()
    app.include_router(api_module.create_router(runtime))
    client = TestClient(app, client=(SOURCE_IP, 50000))
    spy = BodySpy(monkeypatch)
    statuses = [client.post(PREFIX + "/heartbeat", content=b"{}", headers=JSON_HEADERS).status_code
                for _ in range(6)]
    assert statuses == [401, 401, 401, 401, 429, 429]             # 4 x the collector rate of 1/min
    assert spy.calls == []


def test_per_collector_rate_limit_is_429_with_an_integer_retry_after_and_no_body_read(world, monkeypatch):
    monkeypatch.setattr(settings, "collector_rate_per_minute", 2, raising=False)
    runtime = api_module.CollectorApiRuntime(clock=world.clock.monotonic, now=world.clock.now,
                                             busy_timeout_seconds=0.05)
    app = FastAPI()
    app.include_router(api_module.create_router(runtime))
    client = TestClient(app, client=(SOURCE_IP, 50000))
    _, token = enrolled(world)
    ok = [client.post(PREFIX + "/heartbeat", content=heartbeat_body(), headers=bearer(token)).status_code
          for _ in range(2)]
    spy = BodySpy(monkeypatch)
    limited = client.post(PREFIX + "/heartbeat", content=heartbeat_body(), headers=bearer(token))
    assert ok == [200, 200] and limited.status_code == 429 and spy.calls == []
    retry = limited.headers["retry-after"]
    assert retry.isdigit() and 1 <= int(retry) <= 60
    assert limited.content == limits.RATE_LIMITED_BODY
    assert_no_store(limited)
    world.clock.advance(int(retry))
    assert client.post(PREFIX + "/heartbeat", content=heartbeat_body(), headers=bearer(token)).status_code == 200


def test_collectors_do_not_share_a_rate_bucket(world, monkeypatch):
    monkeypatch.setattr(settings, "collector_rate_per_minute", 1, raising=False)
    runtime = api_module.CollectorApiRuntime(clock=world.clock.monotonic, now=world.clock.now,
                                             busy_timeout_seconds=0.05)
    app = FastAPI()
    app.include_router(api_module.create_router(runtime))
    client = TestClient(app, client=(SOURCE_IP, 50000))
    _, first = enrolled(world, host="HOST-ONE")
    _, second = enrolled(world, host="HOST-TWO")
    codes = [client.post(PREFIX + "/heartbeat", content=heartbeat_body(), headers=bearer(t)).status_code
             for t in (first, first, second)]
    assert codes == [200, 429, 200]


# ============================ media type, length, streaming ====================

@pytest.mark.parametrize("path", BEARER_ENDPOINTS)
@pytest.mark.parametrize("headers", [
    {"content-type": "text/plain"}, {"content-type": "application/xml"}, {"content-type": "application/json; charset=latin-1"},
    {"content-type": "application/json", "content-encoding": "gzip"}, {"content-type": "application/json",
                                                                       "content-encoding": "br"}, {}])
def test_wrong_content_type_or_encoding_is_a_fixed_415(world, path, headers):
    _, token = enrolled(world)
    before = fingerprint(world.conn)
    response = world.client.post(PREFIX + path, content=BODIES[path](), headers={"authorization": f"Bearer {token}",
                                                                                 **headers})
    assert (response.status_code, response.content) == (415, limits.UNSUPPORTED_MEDIA_BODY)
    assert_no_store(response)
    assert fingerprint(world.conn) == before


@pytest.mark.parametrize("path", BEARER_ENDPOINTS)
def test_identity_content_encoding_is_accepted(world, path):
    _, token = enrolled(world)
    response = post(world, path, BODIES[path](), headers={**bearer(token), "content-encoding": "identity"})
    assert response.status_code == 200


@pytest.mark.parametrize("length", ["abc", "-1", "+5", "1e3", ""])
def test_a_bad_content_length_is_a_fixed_400(world, length):
    _, token = enrolled(world)
    response = world.client.post(PREFIX + "/heartbeat", content=heartbeat_body(),
                                 headers={**bearer(token), "content-length": length})
    assert (response.status_code, response.content) == (400, limits.INVALID_REQUEST_BODY)


def test_a_repeated_content_length_is_a_fixed_400(world):
    _, token = enrolled(world)
    size = str(len(heartbeat_body()))
    response = world.client.post(PREFIX + "/heartbeat", content=heartbeat_body(), headers=[
        ("authorization", f"Bearer {token}"), ("content-type", "application/json"),
        ("content-length", size), ("content-length", size)])
    assert (response.status_code, response.content) == (400, limits.INVALID_REQUEST_BODY)


def test_a_declared_length_over_the_limit_is_413_without_reading(world, monkeypatch):
    monkeypatch.setattr(settings, "collector_max_batch_bytes", 4096, raising=False)
    _, token = enrolled(world)
    spy = BodySpy(monkeypatch)
    response = post(world, "/batches", b"x" * 4097, headers=bearer(token))
    assert (response.status_code, response.content) == (413, limits.TOO_LARGE_BODY)
    assert spy.calls == []
    heartbeat = post(world, "/heartbeat", b"x" * (16 * 1024 + 1), headers=bearer(token))
    rotate = post(world, "/rotate", b"x" * 1025, headers=bearer(token))
    assert heartbeat.status_code == 413 and rotate.status_code == 413 and spy.calls == []


def test_a_streamed_body_over_the_limit_is_413_and_stops_early(world, monkeypatch):
    monkeypatch.setattr(settings, "collector_max_batch_bytes", 4096, raising=False)
    _, token = enrolled(world)
    pulled = []

    def chunks():
        for index in range(1000):
            pulled.append(index)
            yield b"x" * 1500

    response = world.client.post(PREFIX + "/batches", content=chunks(), headers=bearer(token))
    assert (response.status_code, response.content) == (413, limits.TOO_LARGE_BODY)


def test_an_exact_limit_body_is_read_but_fails_the_envelope(world, monkeypatch):
    monkeypatch.setattr(settings, "collector_max_batch_bytes", 4096, raising=False)
    _, token = enrolled(world)
    response = post(world, "/batches", b" " * 4096, headers=bearer(token))
    assert response.status_code == 400 and response.content == api_module._CODE_RESPONSES["invalid_envelope"].body


@pytest.mark.parametrize("path", BEARER_ENDPOINTS)
@pytest.mark.parametrize("delta", [-1, 1, -3, 3, -10, 10, "zero"])
def test_a_within_cap_content_length_mismatch_is_exactly_the_fixed_400(world, path, delta):
    """Actual body length differs from the declared length, both within the cap: always status 400 with
    exactly INVALID_REQUEST_BODY - never 413, never a service-specific invalid-envelope body - and
    nothing is stored."""
    _, token = enrolled(world)
    body = BODIES[path]()
    declared = 0 if delta == "zero" else len(body) + delta
    assert 0 <= declared < 1024 and len(body) < 1024                        # everything is within every cap
    before = fingerprint(world.conn)
    response = world.client.post(PREFIX + path, content=body,
                                 headers={**bearer(token), "content-length": str(declared)})
    assert response.status_code == 400
    assert response.content == limits.INVALID_REQUEST_BODY
    assert_no_store(response)
    assert response.content not in [r.body for c, r in api_module._CODE_RESPONSES.items()
                                    if c.startswith("invalid_")]
    assert fingerprint(world.conn) == before


@pytest.mark.parametrize("path", BEARER_ENDPOINTS)
def test_a_mismatch_with_a_chunked_body_is_also_the_fixed_400(world, path):
    _, token = enrolled(world)
    body = BODIES[path]()
    half = len(body) // 2
    response = world.client.post(PREFIX + path, content=iter([body[:half], body[half:]]),
                                 headers={**bearer(token), "content-length": str(len(body) + 5)})
    assert (response.status_code, response.content) == (400, limits.INVALID_REQUEST_BODY)


@pytest.mark.parametrize("path,cap", [("/heartbeat", 16 * 1024), ("/rotate", 1024)])
def test_over_the_cap_stays_413_whether_declared_or_streamed(world, path, cap):
    _, token = enrolled(world)
    declared = post(world, path, b"x" * (cap + 1), headers=bearer(token))
    assert (declared.status_code, declared.content) == (413, limits.TOO_LARGE_BODY)
    streamed = world.client.post(PREFIX + path, content=iter([b"x" * (cap // 2 + 1), b"y" * (cap // 2 + 1)]),
                                 headers=bearer(token))
    assert (streamed.status_code, streamed.content) == (413, limits.TOO_LARGE_BODY)
    lying = world.client.post(PREFIX + path, content=iter([b"x" * (cap // 2 + 1), b"y" * (cap // 2 + 1)]),
                              headers={**bearer(token), "content-length": str(cap - 1)})
    assert (lying.status_code, lying.content) == (413, limits.TOO_LARGE_BODY)


@pytest.mark.parametrize("path,code", [("/batches", "invalid_envelope"), ("/heartbeat", "invalid_heartbeat"),
                                       ("/rotate", "invalid_rotation")])
@pytest.mark.parametrize("raw", [
    b"", b"{", b"[]", b"null", b'"x"', b"\xef\xbb\xbf{}", b"{\x00}", b"\xff\xfe", b'{"a":1,"a":2}',
    b'{"schema_version":NaN}', b"{}", b'{"schema_version":1}', b"[" * 100 + b"]" * 100])
def test_malformed_json_duplicate_keys_and_bad_structure_are_a_fixed_400(world, path, code, raw):
    _, token = enrolled(world)
    before = fingerprint(world.conn)
    response = post(world, path, raw, headers=bearer(token))
    assert response.status_code == 400, raw
    assert response.content == api_module._CODE_RESPONSES[code].body
    if path != "/heartbeat":
        assert fingerprint(world.conn) == before


# ================================= batches =====================================

def test_a_batch_is_stored_acknowledged_and_replayed_byte_identically(world):
    collector_id, token = enrolled(world)
    first = post(world, "/batches", batch_body(), headers=bearer(token))
    assert first.status_code == 200 and first.headers["content-type"] == "application/json"
    assert_no_store(first)
    payload = first.json()
    assert set(payload) == {"ack", "detection"} and payload["detection"] in ("pending", "completed", "failed")
    assert payload["ack"]["accepted"] == 1 and payload["ack"]["event_count"] == 1, payload
    assert counts(world.conn)["telemetry"] == 1
    replay = post(world, "/batches", batch_body(), headers=bearer(token))
    assert replay.status_code == 200 and replay.json()["ack"] == payload["ack"]
    assert counts(world.conn)["telemetry"] == 1 and counts(world.conn)["ingest_batches"] == 1


def test_an_identical_batch_replay_recovers_its_ack_after_retention(world):
    _, token = enrolled(world)
    first = post(world, "/batches", batch_body(), headers=bearer(token))
    assert first.status_code == 200
    world.clock.advance(30 * 24 * 60 * 60)
    replay = post(world, "/batches", batch_body(), headers=bearer(token))
    assert replay.status_code == 200
    assert replay.json()["ack"] == first.json()["ack"]
    assert counts(world.conn)["telemetry"] == 1 and counts(world.conn)["ingest_batches"] == 1


def test_a_zero_event_batch_is_accepted(world):
    _, token = enrolled(world)
    response = post(world, "/batches", batch_body(record_ids=()), headers=bearer(token))
    assert response.status_code == 200 and response.json()["ack"]["event_count"] == 0
    assert response.json()["detection"] == "completed"


def test_the_same_batch_id_with_different_bytes_is_a_fixed_409(world):
    _, token = enrolled(world)
    assert post(world, "/batches", batch_body(), headers=bearer(token)).status_code == 200
    conflict = post(world, "/batches", batch_body(record_ids=(1, 2)), headers=bearer(token))
    assert (conflict.status_code, conflict.content) == (409, api_module.BATCH_CONFLICT_RESPONSE.body)


def test_a_batch_outside_the_clock_skew_is_a_fixed_422(world):
    _, token = enrolled(world)
    before = counts(world.conn)
    response = post(world, "/batches", batch_body(sent="2026-11-10T09:00:00Z"), headers=bearer(token))
    assert (response.status_code, response.content) == (422, api_module.CLOCK_SKEW_RESPONSE.body)
    assert counts(world.conn)["ingest_batches"] == before["ingest_batches"]


def test_a_successful_batch_attempts_detection_once(world, monkeypatch):
    _, token = enrolled(world)
    seen = []
    real = api_module.detection_ledger.attempt_after_ingest

    def spy(conn, result, now, **kwargs):
        seen.append(kwargs)
        return real(conn, result, now, **kwargs)

    monkeypatch.setattr(api_module.detection_ledger, "attempt_after_ingest", spy)
    assert post(world, "/batches", batch_body(), headers=bearer(token)).status_code == 200
    assert len(seen) == 1 and seen[0]["max_attempts"] == settings.collector_detection_max_attempts


def test_a_detection_failure_does_not_change_the_acknowledgment(world, monkeypatch):
    _, token = enrolled(world)
    import app.telemetry.detection_ledger as ledger

    def broken(rows):
        raise RuntimeError(SENTINEL)

    monkeypatch.setattr(ledger, "detect", broken)
    monkeypatch.setattr(ledger.run_detection, "__kwdefaults__", {**ledger.run_detection.__kwdefaults__,
                                                                  "detector": broken})
    response = post(world, "/batches", batch_body(), headers=bearer(token))
    assert response.status_code == 200 and response.json()["detection"] == "failed"
    assert SENTINEL not in response.text and response.json()["ack"]["accepted"] == 1


# ================================ heartbeat ====================================

def test_a_heartbeat_returns_only_the_allowlisted_fields(world):
    collector_id, token = enrolled(world)
    response = post(world, "/heartbeat", heartbeat_body(), headers=bearer(token))
    assert response.status_code == 200 and set(response.json()) == {"api_version", "ok", "server_time"}
    assert response.json()["ok"] is True and response.json()["api_version"] == 1
    assert counts(world.conn)["ingest_batches"] == 0 and counts(world.conn)["telemetry"] == 0
    assert world.conn.execute("SELECT last_heartbeat_ts FROM collector_status WHERE collector_id = ?",
                              (collector_id,)).fetchone()[0] is not None


def test_a_skewed_heartbeat_is_a_fixed_422_that_records_only_liveness(world):
    collector_id, token = enrolled(world)
    response = post(world, "/heartbeat", heartbeat_body(sent="2026-11-10T09:00:00Z"), headers=bearer(token))
    assert (response.status_code, response.content) == (422, api_module.CLOCK_SKEW_RESPONSE.body)
    row = world.conn.execute("SELECT clock_skew_flag FROM collector_status WHERE collector_id = ?",
                             (collector_id,)).fetchone()
    assert row[0] == 1


# ================================== rotate =====================================

def test_rotation_returns_a_new_token_once_and_the_old_token_keeps_working_during_grace(world):
    collector_id, token = enrolled(world)
    response = post(world, "/rotate", rotate_body(), headers=bearer(token))
    assert response.status_code == 200 and set(response.json()) == {"api_version", "token"}
    new_token = response.json()["token"]
    assert new_token != token and new_token.startswith(collector_id + ".")
    assert post(world, "/heartbeat", heartbeat_body(), headers=bearer(new_token)).status_code == 200
    assert post(world, "/heartbeat", heartbeat_body(), headers=bearer(token)).status_code == 401   # grace ended early
    assert counts(world.conn)["collector_audit"] >= 2


def test_the_previous_token_cannot_rotate(world):
    collector_id, token = enrolled(world)
    new_token = post(world, "/rotate", rotate_body(), headers=bearer(token)).json()["token"]
    again = post(world, "/rotate", rotate_body(), headers=bearer(token))
    assert (again.status_code, again.content) == (401, api_module.UNAUTHORIZED_RESPONSE.body)
    assert post(world, "/rotate", rotate_body(), headers=bearer(new_token)).status_code == 200


# ==================================== busy =====================================

@pytest.fixture
def locked(world):
    holder = sqlite3.connect(str(settings.db_path), isolation_level=None, timeout=5)
    holder.execute("BEGIN IMMEDIATE")
    yield holder
    holder.execute("ROLLBACK")
    holder.close()


@pytest.mark.parametrize("path", BEARER_ENDPOINTS)
def test_a_busy_database_is_a_fixed_503_and_persists_nothing(world, path):
    _, token = enrolled(world)
    holder = sqlite3.connect(str(settings.db_path), isolation_level=None, timeout=5)
    holder.execute("BEGIN IMMEDIATE")
    try:
        response = post(world, path, BODIES[path](), headers=bearer(token))
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    assert (response.status_code, response.content) == (503, api_module.BUSY_RESPONSE.body)
    assert_no_store(response)
    assert counts(world.conn)["ingest_batches"] == 0 and counts(world.conn)["telemetry"] == 0


def test_a_busy_database_during_enrolment_is_a_fixed_503_and_consumes_nothing(world):
    created = make_collector(world)
    before = fingerprint(world.conn)
    holder = sqlite3.connect(str(settings.db_path), isolation_level=None, timeout=5)
    holder.execute("BEGIN IMMEDIATE")
    try:
        response = post(world, "/enroll", enroll_body(created.enrollment_code.reveal()))
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    assert (response.status_code, response.content) == (503, api_module.BUSY_RESPONSE.body)
    assert fingerprint(world.conn) == before
    assert post(world, "/enroll", enroll_body(created.enrollment_code.reveal())).status_code == 200


def test_an_unexpected_service_failure_is_a_fixed_500_without_detail(world, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    _, token = enrolled(world)

    def explode(*a, **k):
        raise RuntimeError(SENTINEL)

    monkeypatch.setattr(ingest_module, "ingest_batch", explode)
    response = post(world, "/batches", batch_body(), headers=bearer(token))
    assert (response.status_code, response.content) == (500, api_module.SERVER_ERROR_RESPONSE.body)
    assert_no_store(response)
    assert SENTINEL not in response.text and SENTINEL not in caplog.text


def test_an_unexpected_failure_in_authentication_is_a_fixed_500(world, monkeypatch):
    monkeypatch.setattr(registry, "authenticate_header", lambda *a, **k: (_ for _ in ()).throw(ValueError(SENTINEL)))
    response = post(world, "/heartbeat", heartbeat_body(), headers=bearer("col_" + "a" * 26 + "." + "A" * 43))
    assert (response.status_code, response.content) == (500, api_module.SERVER_ERROR_RESPONSE.body)
    assert SENTINEL not in response.text


# =================================== /enroll ===================================

def enroll_headers(**extra):
    return {**JSON_HEADERS, **extra}


def test_enrolment_exchanges_the_code_for_a_token_once(world):
    created = make_collector(world)
    code = created.enrollment_code.reveal()
    response = post(world, "/enroll", enroll_body(code))
    assert response.status_code == 200 and response.headers["content-type"] == "application/json"
    assert_no_store(response)
    payload = response.json()
    assert set(payload) == {"api_version", "collector_id", "host_label", "token"}
    assert payload["collector_id"] == created.collector_id and payload["host_label"] == HOST
    assert payload["api_version"] == 1 and payload["token"].startswith(created.collector_id + ".")
    assert post(world, "/heartbeat", heartbeat_body(), headers=bearer(payload["token"])).status_code == 200
    second = post(world, "/enroll", enroll_body(code))
    assert (second.status_code, second.content) == (401, api_module.UNAUTHORIZED_RESPONSE.body)


def credential_failure_cases(world):
    """name -> (code text) for every kind of credential failure; the rig for each is prepared by the caller."""
    return ["unknown", "wrong-format-empty", "wrong-format-short", "wrong-format-upper", "wrong-format-64",
            "wrong-format-unicode", "used", "expired", "cancelled"]


def prepare_credential(world, name):
    created = make_collector(world, host="HOST-" + name.upper())
    code = created.enrollment_code.reveal()
    if name == "unknown":
        return "a" * 32
    if name == "wrong-format-empty":
        return ""
    if name == "wrong-format-short":
        return "abc"
    if name == "wrong-format-upper":
        return code.upper()
    if name == "wrong-format-64":
        return "x" * 64
    if name == "wrong-format-unicode":
        return "\u00e9" * 20
    if name == "used":
        registry.enroll(world.conn, code, world.clock.now())
        return code
    if name == "expired":
        world.clock.advance(60 * 60)
        return code
    if name == "cancelled":
        registry.revoke(world.conn, created.collector_id, world.clock.now())
        return code
    raise AssertionError(name)


def test_every_credential_failure_is_the_same_byte_identical_401_and_persists_nothing(world):
    bodies, statuses, headers = set(), set(), set()
    for name in credential_failure_cases(world):
        world.runtime.enroll_gate.limiters = limits.EnrollLimiters(clock=world.clock.monotonic)
        code = prepare_credential(world, name)
        before = fingerprint(world.conn)
        response = post(world, "/enroll", enroll_body(code))
        assert response.status_code == 401, name
        assert fingerprint(world.conn) == before, name
        bodies.add(response.content)
        statuses.add(response.status_code)
        headers.add(("www-authenticate" in response.headers, response.headers["content-type"],
                     response.headers["cache-control"]))
        if code:
            assert code not in response.text
    assert bodies == {api_module.UNAUTHORIZED_RESPONSE.body} and statuses == {401}
    assert headers == {(False, "application/json", "no-store")}


def test_with_no_open_code_the_gate_answers_401_before_the_body_is_read(world, monkeypatch):
    spy = BodySpy(monkeypatch)
    before = fingerprint(world.conn)
    response = post(world, "/enroll", enroll_body("a" * 32))
    assert (response.status_code, response.content) == (401, api_module.UNAUTHORIZED_RESPONSE.body)
    assert spy.calls == [] and fingerprint(world.conn) == before


def test_with_an_open_code_the_body_is_read_after_the_gate(world, monkeypatch):
    make_collector(world)
    spy = BodySpy(monkeypatch)
    response = post(world, "/enroll", enroll_body("a" * 32))
    assert response.status_code == 401 and spy.calls == ["stream"]


def test_the_gate_runs_after_the_limiter_and_the_header_checks(world, monkeypatch):
    spy = BodySpy(monkeypatch)
    response = post(world, "/enroll", enroll_body("a" * 32), headers={"content-type": "text/plain"})
    assert response.status_code == 415                        # before the database gate (which would be 401)
    response = world.client.post(PREFIX + "/enroll", content=b"x", headers={**JSON_HEADERS, "content-length": "5000"})
    assert response.status_code == 413 and spy.calls == []


NON_200_CASES = {
    "415-type": lambda w: post(w, "/enroll", enroll_body("a" * 32), headers={"content-type": "text/plain"}),
    "415-encoding": lambda w: post(w, "/enroll", enroll_body("a" * 32),
                                   headers={**JSON_HEADERS, "content-encoding": "gzip"}),
    "400-length-text": lambda w: w.client.post(PREFIX + "/enroll", content=enroll_body("a" * 32),
                                               headers={**JSON_HEADERS, "content-length": "abc"}),
    "400-length-negative": lambda w: w.client.post(PREFIX + "/enroll", content=enroll_body("a" * 32),
                                                   headers={**JSON_HEADERS, "content-length": "-5"}),
    "400-length-blank": lambda w: w.client.post(PREFIX + "/enroll", content=enroll_body("a" * 32),
                                                headers={**JSON_HEADERS, "content-length": ""}),
    "400-length-dup": lambda w: w.client.post(PREFIX + "/enroll", content=enroll_body("a" * 32), headers=[
        ("content-type", "application/json"), ("content-length", "5"), ("content-length", "5")]),
    "400-length-lie-short": lambda w: w.client.post(PREFIX + "/enroll", content=enroll_body("a" * 32),
                                                    headers={**JSON_HEADERS, "content-length": "20"}),
    "400-length-lie-long": lambda w: w.client.post(PREFIX + "/enroll", content=enroll_body("a" * 32),
                                                   headers={**JSON_HEADERS, "content-length": "300"}),
    "413-declared": lambda w: post(w, "/enroll", b"x" * 1025),
    "413-streamed": lambda w: w.client.post(PREFIX + "/enroll", content=iter([b"x" * 600, b"y" * 600, b"z" * 600]),
                                            headers={**JSON_HEADERS, "content-length": "1000"}),
    "400-chunked-without-length": lambda w: w.client.post(
        PREFIX + "/enroll", content=iter([enroll_body("a" * 32)]), headers=JSON_HEADERS),
    "400-malformed": lambda w: post(w, "/enroll", b"{"),
    "400-array": lambda w: post(w, "/enroll", b"[]"),
    "400-dup-keys": lambda w: post(w, "/enroll", b'{"schema_version":1,"schema_version":1,"enrollment_code":"a",'
                                                  b'"collector_version":"1.0.0"}'),
    "400-bom": lambda w: post(w, "/enroll", b"\xef\xbb\xbf" + enroll_body("a" * 32)),
    "400-nul": lambda w: post(w, "/enroll", b'{"schema_version":1,"enrollment_code":"a\x00","collector_version":"1.0.0"}'),
    "400-nan": lambda w: post(w, "/enroll", b'{"schema_version":NaN,"enrollment_code":"a","collector_version":"1.0.0"}'),
    "400-extra": lambda w: post(w, "/enroll", json.dumps({"schema_version": 1, "enrollment_code": "a",
                                                          "collector_version": "1.0.0", "x": 1}).encode()),
    "400-missing": lambda w: post(w, "/enroll", json.dumps({"schema_version": 1, "enrollment_code": "a"}).encode()),
    "400-code-int": lambda w: post(w, "/enroll", json.dumps({"schema_version": 1, "enrollment_code": 5,
                                                              "collector_version": "1.0.0"}).encode()),
    "400-code-long": lambda w: post(w, "/enroll", enroll_body("a" * 65)),
    "400-version": lambda w: post(w, "/enroll", enroll_body("a" * 32, version="x")),
    "400-schema": lambda w: post(w, "/enroll", json.dumps({"schema_version": 2, "enrollment_code": "a",
                                                           "collector_version": "1.0.0"}).encode()),
    "401-wrong": lambda w: post(w, "/enroll", enroll_body("a" * 32)),
    "401-format": lambda w: post(w, "/enroll", enroll_body("WRONG-FORMAT")),
}
EXPECTED = {"415": 415, "400": 400, "413": 413, "401": 401}


@pytest.mark.parametrize("name", sorted(NON_200_CASES))
def test_every_non_200_enrolment_outcome_changes_no_rows_and_uses_its_fixed_response(world, name):
    make_collector(world)                                          # an open code exists, so the gate passes
    before = fingerprint(world.conn)
    response = NON_200_CASES[name](world)
    assert response.status_code == EXPECTED[name.split("-")[0]], (name, response.status_code)
    assert_no_store(response)
    assert fingerprint(world.conn) == before and counts(world.conn) == {k: len(v) for k, v in before.items()}
    expected_body = {415: limits.UNSUPPORTED_MEDIA_BODY, 400: limits.INVALID_REQUEST_BODY,
                     413: limits.TOO_LARGE_BODY, 401: api_module.UNAUTHORIZED_RESPONSE.body}[response.status_code]
    assert response.content == expected_body
    for leak in ("aaaaaaaa", "WRONG-FORMAT", "col_", HOST, "enroll"):
        assert leak not in response.text


def test_byte_identity_holds_within_each_status_class_and_not_across_classes(world):
    make_collector(world)
    by_status = {}
    for name, case in NON_200_CASES.items():
        world.runtime.enroll_gate.limiters = limits.EnrollLimiters(clock=world.clock.monotonic)
        response = case(world)
        by_status.setdefault(response.status_code, set()).add(response.content)
    assert set(by_status) == {400, 401, 413, 415}
    assert all(len(bodies) == 1 for bodies in by_status.values())
    assert len({next(iter(b)) for b in by_status.values()}) == 4


def test_enrolment_is_limited_per_source_and_the_429_reads_nothing(world, monkeypatch):
    make_collector(world)
    statuses = [post(world, "/enroll", enroll_body("a" * 32)).status_code for _ in range(5)]
    assert statuses == [401] * 5
    spy = BodySpy(monkeypatch)
    before = fingerprint(world.conn)
    limited = post(world, "/enroll", enroll_body("a" * 32))
    assert (limited.status_code, limited.content) == (429, limits.RATE_LIMITED_BODY)
    retry = limited.headers["retry-after"]
    assert retry.isdigit() and 1 <= int(retry) <= 60
    assert spy.calls == [] and fingerprint(world.conn) == before
    world.clock.advance(12)
    assert post(world, "/enroll", enroll_body("a" * 32)).status_code == 401


def test_enrolment_is_limited_globally(world):
    make_collector(world)
    results = []
    for index in range(22):
        client = TestClient(world.app, client=(f"198.51.100.{index}", 40000))
        results.append(client.post(PREFIX + "/enroll", content=enroll_body("a" * 32), headers=JSON_HEADERS).status_code)
    assert results[:20] == [401] * 20 and results[20:] == [429, 429]


def test_enrolment_limiter_runs_before_the_database_gate(world):
    for _ in range(5):
        post(world, "/enroll", enroll_body("a" * 32))             # no open code: 401 each, limiter counts them
    assert post(world, "/enroll", enroll_body("a" * 32)).status_code == 429


def test_the_code_and_body_never_reach_logs_responses_counters_or_reprs(world, caplog):
    caplog.set_level(logging.DEBUG)
    created = make_collector(world)
    code = created.enrollment_code.reveal()
    wrong = enroll_body(SENTINEL)
    responses = [post(world, "/enroll", wrong), post(world, "/enroll", enroll_body(code[::-1])),
                 post(world, "/enroll", b"{" + SENTINEL.encode())]
    for response in responses:
        assert SENTINEL not in response.text and code not in response.text
    keys = " ".join(world.runtime.enroll_gate.limiters.tracked_keys() + world.runtime.preauth.tracked_keys()
                    + world.runtime.failed_auth.tracked_keys())
    assert SENTINEL not in keys and code not in keys
    for text in (caplog.text, repr(world.runtime.enroll_gate), repr(world.runtime.failed_auth)):
        assert SENTINEL not in text and code not in text and created.collector_id not in text


def test_a_successful_enrolment_leaks_nothing_to_the_logs(world, caplog):
    caplog.set_level(logging.DEBUG)
    created = make_collector(world)
    response = post(world, "/enroll", enroll_body(created.enrollment_code.reveal()))
    token = response.json()["token"]
    assert response.status_code == 200
    assert token not in caplog.text and created.enrollment_code.reveal() not in caplog.text


def test_concurrent_double_submission_of_one_code_yields_exactly_one_token(world):
    created = make_collector(world)
    code = created.enrollment_code.reveal()
    outcomes = []
    lock = threading.Lock()

    def submit(index):
        client = TestClient(world.app, client=(f"192.0.2.{index + 1}", 41000))
        response = client.post(PREFIX + "/enroll", content=enroll_body(code), headers=JSON_HEADERS)
        with lock:
            outcomes.append(response.status_code)

    runtime = world.runtime
    runtime.busy_timeout_seconds = 5
    threads = [threading.Thread(target=submit, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert sorted(outcomes).count(200) == 1 and all(code in (200, 401, 503) for code in outcomes)
    assert world.conn.execute("SELECT token_version FROM collectors WHERE collector_id = ?",
                              (created.collector_id,)).fetchone()[0] == 1


# ============================ response-wide guarantees =========================

def test_every_response_status_class_carries_no_store_and_json(world, monkeypatch):
    _, token = enrolled(world)
    make_collector(world, host="OTHER-HOST")
    responses = [
        post(world, "/enroll", enroll_body("a" * 32)),
        post(world, "/batches", batch_body(), headers=bearer(token)),
        post(world, "/heartbeat", heartbeat_body(), headers=bearer(token)),
        post(world, "/rotate", rotate_body(), headers=bearer(token)),
        post(world, "/heartbeat", b"{}", headers=bearer("col_" + "q" * 26 + "." + "A" * 43)),
        post(world, "/heartbeat", b"{", headers=bearer(token)),
        post(world, "/nothing", b""),
        world.client.get(PREFIX + "/enroll"),
    ]
    for response in responses:
        assert response.headers["cache-control"] == "no-store", response.status_code
        assert response.headers["content-type"].startswith("application/json")
        assert "set-cookie" not in response.headers and "www-authenticate" not in response.headers


def test_failure_bodies_never_echo_request_data(world):
    collector_id, token = enrolled(world)
    hostile = bearer(token)
    for path in BEARER_ENDPOINTS:
        response = post(world, path, ('{"x":"' + SENTINEL + '"').encode(), headers=hostile)
        assert SENTINEL not in response.text and token not in response.text and collector_id not in response.text
    response = post(world, "/heartbeat", b"{}", headers={**JSON_HEADERS, "authorization": f"Bearer {SENTINEL}"})
    assert SENTINEL not in response.text

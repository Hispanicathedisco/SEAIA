"""Collector HTTP router (PM1 Task 17; design 6.1-6.7).

A thin adapter. Every decision lives in an existing service: ``registry`` (enrolment, bearer
authentication, rotation), ``ingest`` (batches), ``heartbeat``, ``detection_ledger``, ``schema`` (wire
models) and ``limits`` (limiters, bounded reader, ``EnrollGate``). This module only maps typed outcomes
to FIXED responses.

Endpoints (all ``POST``, JSON, under ``/api/collector/v1``): ``/enroll``, ``/batches``, ``/heartbeat``,
``/rotate``. Everything else under the prefix, for any method, is the same fixed 404; so is every
path when ``SEAIA_COLLECTOR_API`` is not ``enabled``. No endpoint returns stored telemetry.
Every response carries ``Cache-Control: no-store``.

Order for the Bearer endpoints (design 6.2.2): disabled -> 404; pre-auth source limiter -> 429;
failed-auth counters -> 429; Bearer authentication -> generic 401; per-collector limiter -> 429. These
all run in the ``require_collector`` DEPENDENCY, which FastAPI resolves BEFORE the handler runs, and
which never touches the request body. Only then does the handler check Content-Type/Content-Encoding
(415), the declared length (400/413) and stream-read with a hard cap, then call one service. Handlers
declare no body parameter, so the framework never reads or parses a body on its own.

``/enroll`` (design 6.2.1) is the only handler that reads a body before authentication, and only
through ``EnrollGate``: disabled -> limiters -> Content-Type/Encoding -> Content-Length -> the cheap
"does an open, unexpired code exist?" database gate (generic 401) -> capped stream read -> strict
envelope -> code verification and the single enrolment transaction in ``registry.enroll``. Every
credential failure is the one byte-identical generic 401.

Failure bodies are constants chosen by a fixed code; no exception text, header, identifier, code or
body is ever formatted into a response or a log line. Handlers are synchronous (run in the worker
thread pool, where blocking SQLite belongs); the body is pulled chunk by chunk from the ASGI stream
into the synchronous bounded reader. The read limits cannot interrupt a client that stalls inside a
chunk: the ASGI server's own timeouts are that outer boundary.

Not in this module: configuration, wiring into ``app.main`` (Task 18), credential logic, and any SQL
(the open-code gate is ``registry.has_open_enrollment``).
"""
from __future__ import annotations

import logging
import sqlite3
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterator, Optional

import anyio.from_thread
from fastapi import APIRouter, Depends, Request, Response
from fastapi.routing import APIRoute

from ..config import CollectorApi, settings
from . import detection_ledger, heartbeat, ingest, registry, schema, tokens
from .jsonstrict import StrictJsonError, parse_strict_json
from .limits import (
    DISABLED_RESPONSE, INVALID_REQUEST_RESPONSE, TOO_LARGE_RESPONSE, UNSUPPORTED_MEDIA_RESPONSE,
    BodyReadError, BoundedBodyReader, CollectorRateLimiter, Decision, EnrollGate, EnrollLimiters,
    FailedAuthCounters, FixedResponse, GateAccepted, GateRejection, PreAuthSourceLimiter,
    normalize_claimed_collector, rate_limited_response)
from .limits import _is_identity_encoding, _is_json_content_type, _single_content_length
from .schema import API_VERSION
from .vocab import DetectionState

API_PREFIX = "/api/collector/v1"
ROTATE_MAX_BODY_BYTES = 1024
DEFAULT_BUSY_TIMEOUT_SECONDS = 10.0
DEFAULT_READ_DEADLINE_SECONDS = 30.0
DEFAULT_MAX_CHUNKS = 1024
NO_STORE = "no-store"

_log = logging.getLogger("seaia.collector_api")

# ------------------------------ fixed responses ------------------------------

UNAUTHORIZED_RESPONSE = FixedResponse(401, b'{"error":"unauthorized"}')
BUSY_RESPONSE = FixedResponse(503, b'{"error":"busy"}')
SERVER_ERROR_RESPONSE = FixedResponse(500, b'{"error":"server_error"}')
CLOCK_SKEW_RESPONSE = FixedResponse(422, b'{"error":"clock_skew"}')
BATCH_CONFLICT_RESPONSE = FixedResponse(409, b'{"error":"batch_conflict"}')

_CODE_RESPONSES = {
    "invalid_envelope": FixedResponse(400, b'{"error":"invalid_envelope"}'),
    "invalid_heartbeat": FixedResponse(400, b'{"error":"invalid_heartbeat"}'),
    "invalid_rotation": FixedResponse(400, b'{"error":"invalid_rotation"}'),
    "body_too_large": TOO_LARGE_RESPONSE,
    "clock_skew": CLOCK_SKEW_RESPONSE,
    "batch_conflict": BATCH_CONFLICT_RESPONSE,
    "collector_not_ingesting": UNAUTHORIZED_RESPONSE,
    "busy": BUSY_RESPONSE,
    "server_error": SERVER_ERROR_RESPONSE,
}


def response_for_code(code: Any) -> FixedResponse:
    """The fixed response for a typed service code; anything unknown is the fixed 500."""
    return _CODE_RESPONSES.get(code, SERVER_ERROR_RESPONSE) if isinstance(code, str) else SERVER_ERROR_RESPONSE


def _to_response(fixed: FixedResponse) -> Response:
    response = Response(content=fixed.body, status_code=fixed.status, media_type=fixed.content_type)
    for name, value in fixed.headers:
        response.headers[name] = value
    response.headers["Cache-Control"] = NO_STORE
    return response


def _json_response(body: bytes) -> Response:
    response = Response(content=body, status_code=200, media_type="application/json")
    response.headers["Cache-Control"] = NO_STORE
    return response


class _Refusal(Exception):
    """Raised by a dependency or helper to end the request with a fixed response."""

    def __init__(self, response: FixedResponse) -> None:
        super().__init__("refused")
        self.response = response


class CollectorRoute(APIRoute):
    """Guarantees: every outcome is a fixed response with ``Cache-Control: no-store``, a ``_Refusal``
    raised anywhere (dependencies included) becomes its fixed response, and an unexpected exception
    becomes the fixed 500 with no detail."""

    def get_route_handler(self) -> Callable[[Request], Any]:
        original = super().get_route_handler()

        async def handler(request: Request) -> Response:
            try:
                response = await original(request)
            except _Refusal as refusal:
                response = _to_response(refusal.response)
            except Exception:                               # noqa: BLE001 - nothing may leak
                _log.error("collector api internal error")
                response = _to_response(SERVER_ERROR_RESPONSE)
            response.headers["Cache-Control"] = NO_STORE
            return response

        return handler


# --------------------------------- runtime -----------------------------------

def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class CollectorApiRuntime:
    """Process-local state of one router: the in-memory limiters and the injected clocks."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic,
                 now: Callable[[], datetime] = _utc_now,
                 busy_timeout_seconds: float = DEFAULT_BUSY_TIMEOUT_SECONDS,
                 read_deadline_seconds: float = DEFAULT_READ_DEADLINE_SECONDS,
                 max_chunks: int = DEFAULT_MAX_CHUNKS) -> None:
        self.clock = clock
        self.now = now
        self.busy_timeout_seconds = busy_timeout_seconds
        self.read_deadline_seconds = read_deadline_seconds
        self.max_chunks = max_chunks
        rate = settings.collector_rate_per_minute
        self.preauth = PreAuthSourceLimiter(rate, clock=clock)
        self.collectors = CollectorRateLimiter(rate, clock=clock)
        self.failed_auth = FailedAuthCounters(clock=clock)
        self.enroll_gate = EnrollGate(enabled=is_enabled, limiters=EnrollLimiters(clock=clock), clock=clock,
                                      read_deadline_seconds=read_deadline_seconds)

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(settings.db_path), isolation_level=None, timeout=self.busy_timeout_seconds)
        conn.row_factory = sqlite3.Row
        return conn

    def reader(self, max_bytes: int) -> BoundedBodyReader:
        return BoundedBodyReader(max_bytes, max_chunks=self.max_chunks,
                                 deadline_seconds=self.read_deadline_seconds, clock=self.clock)


def is_enabled() -> bool:
    return settings.collector_api == CollectorApi.ENABLED


@dataclass(frozen=True)
class CollectorIdentity:
    """The authenticated collector. The token is kept only so ``/rotate`` can present it to the
    registry again; it is redacted in every representation."""
    collector_id: str
    source: str = field(repr=False)
    token: Any = field(repr=False)


# ------------------------------- small helpers --------------------------------

def _source(request: Request) -> Optional[str]:
    """The TCP peer address. Forwarding headers are NOT trusted (no proxy is configured)."""
    client = request.client
    return client.host if client is not None else None


def _claimed_id(authorization: Any) -> Optional[str]:
    """A syntactically valid collector id claimed by the header (the secret half is never kept),
    the generic key for any other claim, or ``None`` when no Bearer claim was made."""
    prefix = tokens.BEARER_SCHEME + " "
    if not isinstance(authorization, str) or len(authorization) > tokens.MAX_AUTHORIZATION_HEADER_CHARS \
            or not authorization.startswith(prefix):
        return None
    return normalize_claimed_collector(authorization[len(prefix):].partition(".")[0])


def _single_header(request: Request, name: str) -> Optional[str]:
    values = request.headers.getlist(name)
    return values[0] if len(values) == 1 else None


def _rate_refusal(decision: Decision) -> _Refusal:
    return _Refusal(rate_limited_response(decision.retry_after))


def _request_chunks(request: Request) -> Iterator[bytes]:
    """Pull the ASGI body one chunk at a time into the synchronous bounded reader. Runs only in the
    worker thread; each ``next()`` hands one ``receive()`` to the event loop."""
    stream = request.stream().__aiter__()
    while True:
        try:
            chunk = anyio.from_thread.run(stream.__anext__)
        except StopAsyncIteration:
            return
        yield chunk


def _read_body(runtime: CollectorApiRuntime, request: Request, max_bytes: int) -> bytes:
    """Bearer endpoints, after authentication: media checks, declared-length precheck, capped read."""
    if (not _is_json_content_type(_single_header(request, "content-type"))
            or not _is_identity_encoding(", ".join(request.headers.getlist("content-encoding")) or None)):
        raise _Refusal(UNSUPPORTED_MEDIA_RESPONSE)
    declared: Optional[int] = None
    lengths = request.headers.getlist("content-length")
    if lengths:
        declared = _single_content_length(lengths)
        if declared is None:
            raise _Refusal(INVALID_REQUEST_RESPONSE)
        if declared > max_bytes:
            raise _Refusal(TOO_LARGE_RESPONSE)
    try:
        return runtime.reader(max_bytes).read(_request_chunks(request), declared)
    except BodyReadError as exc:
        raise _Refusal(TOO_LARGE_RESPONSE if exc.code == BodyReadError.TOO_LARGE
                       else INVALID_REQUEST_RESPONSE) from None


def _refusal_for_registry(exc: registry.RegistryError) -> _Refusal:
    return _Refusal(response_for_code(exc.code if exc.code == "busy" else "server_error"))


# ---------------------------------- router -----------------------------------

def create_router(runtime: Optional[CollectorApiRuntime] = None) -> APIRouter:
    rt = runtime if runtime is not None else CollectorApiRuntime()
    router = APIRouter(prefix=API_PREFIX, route_class=CollectorRoute)

    # ---- the collector dependency: runs BEFORE any handler, never reads the body ----
    def require_collector(request: Request) -> CollectorIdentity:
        if not is_enabled():
            raise _Refusal(DISABLED_RESPONSE)
        source = _source(request)
        decision = rt.preauth.acquire(source)
        if not decision.allowed:
            raise _rate_refusal(decision)
        values = request.headers.getlist("authorization")
        authorization = values[0] if len(values) == 1 else None
        claimed = _claimed_id(authorization)
        blocked = rt.failed_auth.check(source, claimed)
        if not blocked.allowed:
            raise _rate_refusal(blocked)
        conn = None
        try:
            conn = rt.connect()
            authenticated = registry.authenticate_header(conn, authorization, rt.now())
        except registry.AuthenticationFailed:
            rt.failed_auth.record_failure(source, claimed)
            raise _Refusal(UNAUTHORIZED_RESPONSE) from None
        except registry.RegistryError as exc:
            raise _refusal_for_registry(exc) from None
        except sqlite3.Error:
            raise _Refusal(SERVER_ERROR_RESPONSE) from None
        finally:
            if conn is not None:
                conn.close()
        decision = rt.collectors.acquire(authenticated.collector_id)
        if not decision.allowed:
            raise _rate_refusal(decision)
        return CollectorIdentity(authenticated.collector_id, source or "", tokens.parse_authorization_header(authorization))

    # ---- POST /enroll: the only handler that reads a body before authentication ----
    @router.post("/enroll", response_class=Response)
    def enroll(request: Request) -> Response:
        def open_code_gate() -> Optional[GateRejection]:
            conn = None
            try:
                conn = rt.connect()
                if registry.has_open_enrollment(conn, rt.now()):
                    return None
            except registry.RegistryError as exc:
                return GateRejection(exc.code, _refusal_for_registry(exc).response)
            except sqlite3.Error:
                return GateRejection("server_error", SERVER_ERROR_RESPONSE)
            finally:
                if conn is not None:
                    conn.close()
            return GateRejection("credential", UNAUTHORIZED_RESPONSE)

        outcome = rt.enroll_gate.process(
            source=_source(request),
            content_type=_single_header(request, "content-type"),
            content_encoding=", ".join(request.headers.getlist("content-encoding")) or None,
            content_length=request.headers.getlist("content-length"),
            chunks=_request_chunks(request),
            before_read=open_code_gate)
        if isinstance(outcome, GateRejection):
            return _to_response(outcome.response)
        assert isinstance(outcome, GateAccepted)
        envelope = outcome.request
        conn = None
        try:
            conn = rt.connect()
            result = registry.enroll(conn, envelope.enrollment_code, rt.now(),
                                     collector_version=envelope.collector_version)
        except registry.EnrollmentRejected:
            return _to_response(UNAUTHORIZED_RESPONSE)
        except registry.RegistryError as exc:
            return _to_response(_refusal_for_registry(exc).response)
        except sqlite3.Error:
            return _to_response(SERVER_ERROR_RESPONSE)
        finally:
            if conn is not None:
                conn.close()
        body = schema.EnrollResponse(collector_id=result.collector_id, token=result.token.reveal_bearer(),
                                     host_label=result.host_label, api_version=API_VERSION)
        return _json_response(schema.canonical_json_text(body.model_dump(mode="json")).encode("utf-8"))

    # ---- POST /batches ----
    @router.post("/batches", response_class=Response)
    def batches(request: Request, collector: CollectorIdentity = Depends(require_collector)) -> Response:
        raw = _read_body(rt, request, settings.collector_max_batch_bytes)
        now = rt.now()
        limits = ingest.IngestLimits(
            max_batch_bytes=settings.collector_max_batch_bytes,
            max_batch_events=settings.collector_max_batch_events,
            max_skew_seconds=settings.collector_max_skew_seconds,
            max_event_age_hours=settings.collector_max_event_age_hours)
        conn = None
        try:
            conn = rt.connect()
            stored = ingest.ingest_batch(conn, ingest.AuthenticatedCollector(collector.collector_id), raw, now,
                                         limits=limits)
            attempt = detection_ledger.attempt_after_ingest(
                conn, stored, rt.now(), max_attempts=settings.collector_detection_max_attempts)
        except ingest.IngestError as exc:
            return _to_response(response_for_code(exc.code))
        except sqlite3.Error:
            return _to_response(SERVER_ERROR_RESPONSE)
        finally:
            if conn is not None:
                conn.close()
        state = _detection_state(attempt.detection_state, stored.detection_state)
        return _json_response(schema.render_batch_response(stored.ack_bytes, state))

    # ---- POST /heartbeat ----
    @router.post("/heartbeat", response_class=Response)
    def heartbeat_endpoint(request: Request, collector: CollectorIdentity = Depends(require_collector)) -> Response:
        raw = _read_body(rt, request, heartbeat.MAX_HEARTBEAT_BYTES)
        conn = None
        try:
            conn = rt.connect()
            result = heartbeat.process_heartbeat(conn, collector.collector_id, raw, rt.now(),
                                                 max_skew_seconds=settings.collector_max_skew_seconds)
        except heartbeat.HeartbeatError as exc:
            return _to_response(response_for_code(exc.code))
        except sqlite3.Error:
            return _to_response(SERVER_ERROR_RESPONSE)
        finally:
            if conn is not None:
                conn.close()
        return _json_response(heartbeat.response_bytes(result.response))

    # ---- POST /rotate ----
    @router.post("/rotate", response_class=Response)
    def rotate(request: Request, collector: CollectorIdentity = Depends(require_collector)) -> Response:
        raw = _read_body(rt, request, ROTATE_MAX_BODY_BYTES)
        try:
            schema.parse_rotate_request(parse_strict_json(raw, max_bytes=ROTATE_MAX_BODY_BYTES))
        except (StrictJsonError, schema.WireError):
            return _to_response(response_for_code("invalid_rotation"))
        conn = None
        try:
            conn = rt.connect()
            rotated = registry.rotate(conn, collector.token, rt.now(),
                                      grace_hours=settings.collector_rotation_grace_hours)
        except registry.AuthenticationFailed:
            return _to_response(UNAUTHORIZED_RESPONSE)
        except registry.RegistryError as exc:
            return _to_response(_refusal_for_registry(exc).response)
        except sqlite3.Error:
            return _to_response(SERVER_ERROR_RESPONSE)
        finally:
            if conn is not None:
                conn.close()
        body = schema.RotateResponse(token=rotated.token.reveal_bearer(), api_version=API_VERSION)
        return _json_response(schema.canonical_json_text(body.model_dump(mode="json")).encode("utf-8"))

    # ---- everything else under the prefix: one fixed 404, any method ----
    @router.api_route("", methods=_ALL_METHODS, include_in_schema=False)
    @router.api_route("/{unmatched:path}", methods=_ALL_METHODS, include_in_schema=False)
    def collector_not_found(request: Request) -> Response:
        return _to_response(DISABLED_RESPONSE)

    return router


_ALL_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]


def _detection_state(live: Optional[str], stored: DetectionState) -> DetectionState:
    try:
        return DetectionState(live) if live is not None else stored
    except ValueError:
        return stored


router = create_router()

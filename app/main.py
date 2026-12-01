"""FastAPI application: Web/UI + upload + investigation endpoint.

Security controls in this file:
  * HTTP Basic auth on every route (except /healthz),
  * a body-size limit middleware (max request bytes),
  * a per-IP rate limiter,
  * CORS closed by default (same origin only),
  * all user-supplied JSON parsed by Pydantic,
  * templates receive only sanitised, HTML-escaped data (Jinja autoescape),
  * no secrets reach the UI.
"""
from __future__ import annotations
import json
import logging
import sqlite3
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Deque, Dict, List

from fastapi import Depends, FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from starlette.middleware.base import BaseHTTPMiddleware

from starlette.concurrency import run_in_threadpool

from . import chat as incident_chat
from . import csrf
from .auth import credentials_match
from .config import settings, validate_for_serving
from .db import (create_incident_if_new, get_events_by_ids, init_db,
                 insert_events, list_incidents)
from .detection import detect
from .incident_page import build_index_rows, load_incident_page
from .investigation_service import ServiceResult, run_investigation
from .models import TelemetryEvent
from .service_health import load_ai_service_health
from .system_health import load_system_health
from .telemetry import api as collector_api
from .telemetry import detection_ledger
from .telemetry.health_page import load_collectors_health

# Fixed response text. No exception type, message, or traceback ever enters a
# response; unexpected errors are logged server-side only.
INVESTIGATION_ERROR_TEXT = "The investigation could not be completed."
INVESTIGATION_SAVE_ERROR_TEXT = "The investigation result could not be saved."
CSRF_REJECTED_TEXT = "The request could not be verified."

BASE_DIR = Path(__file__).parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

# Deployment validation runs BEFORE the database is touched and before the
# application object exists, so an unsafe configuration never serves.
validate_for_serving(settings)
csrf.configure(settings.seaia_pass.reveal())

app = FastAPI(title="SEAIA — Security Endpoint AI Agent",
              docs_url=None, redoc_url=None, openapi_url=None)
init_db()

# Live Windows telemetry (PM1). Startup order is pinned: configuration validation -> FastAPI creation ->
# init_db -> (bounded detection reconciliation) -> collector router inclusion. The router answers a
# fixed 404 for its whole prefix while SEAIA_COLLECTOR_API is not 'enabled'.
STARTUP_RECONCILE_LIMIT = detection_ledger.RECONCILE_MAX_LIMIT
STARTUP_RECONCILE_SECONDS = 10.0
_startup_log = logging.getLogger("seaia.startup")
_security_log = logging.getLogger("seaia.security")


def _startup_reconcile() -> None:
    """Complete detection for batches left pending/failed by a crash. Runs whether or not the collector
    API is currently enabled: already-stored evidence must not wait on new collection being switched on.
    Bounded in rows and in time; uses the configured attempt limit; a failure is logged as fixed text
    and never stops startup."""
    conn = None
    try:
        conn = sqlite3.connect(str(settings.db_path), isolation_level=None, timeout=10)
        conn.row_factory = sqlite3.Row
        detection_ledger.reconcile(
            conn, lambda: datetime.now(timezone.utc), limit=STARTUP_RECONCILE_LIMIT,
            time_budget_seconds=STARTUP_RECONCILE_SECONDS,
            max_attempts=settings.collector_detection_max_attempts)
    except Exception:                                       # noqa: BLE001 - nothing may leak or block startup
        _startup_log.error("startup detection reconciliation did not complete")
    finally:
        if conn is not None:
            conn.close()


_startup_reconcile()
collector_router = collector_api.create_router()
app.include_router(collector_router)

# Presentation assets only (CSS). Public by design: it holds no data or secrets.
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

security = HTTPBasic()


# ------------------------- Middleware -------------------------
def is_collector_path(request: Request) -> bool:
    """True only for the collector prefix itself or a path below it (decoded routing path)."""
    path = request.scope.get("path", "")
    prefix = collector_api.API_PREFIX
    return path == prefix or path.startswith(prefix + "/")


class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if is_collector_path(request):
            # The collector router enforces its own per-endpoint caps (declared length, bounded stream)
            # and answers with fixed responses; the analyst cap and its text response do not apply.
            return await call_next(request)
        length = request.headers.get("content-length")
        if length and int(length) > settings.max_body_bytes:
            return HTMLResponse("Request too large", status_code=413)
        return await call_next(request)


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app):
        super().__init__(app)
        self.window = 60.0
        self.hits: Dict[str, Deque[float]] = defaultdict(deque)

    async def dispatch(self, request: Request, call_next):
        if is_collector_path(request):
            # Collectors have their own limiters (pre-auth, per-collector, failed-auth, enrollment). They
            # neither consume nor are throttled by the analyst bucket.
            return await call_next(request)
        ip = request.client.host if request.client else "unknown"
        now = time.time()
        bucket = self.hits[ip]
        while bucket and now - bucket[0] > self.window:
            bucket.popleft()
        if len(bucket) >= settings.rate_limit_per_minute:
            return HTMLResponse("Rate limit exceeded", status_code=429)
        bucket.append(now)
        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
            "form-action 'self'; object-src 'none'")
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response


app.add_middleware(BodySizeLimitMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(SecurityHeadersMiddleware)


# ------------------------- Auth -------------------------
def require_auth(creds: HTTPBasicCredentials = Depends(security)) -> str:
    if not credentials_match(creds.username, creds.password,
                             settings.seaia_user, settings.seaia_pass):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return creds.username


# ------------------------- CSRF -------------------------
def _csrf_guard(purpose: str):
    """Dependency for a state-changing incident form post (Basic auth is resent by browsers).

    Runs after authentication: (1) the browser's Origin/Referer, when sent, must be this
    host; (2) exactly one ``csrf_token`` field, signed for this purpose, THIS incident and
    THIS user, and not expired. Any failure is the same fixed 403; nothing else runs."""
    async def check(incident_id: int, request: Request, user: str = Depends(require_auth)) -> None:
        origin = request.headers.get("origin")
        referer = request.headers.get("referer")
        fetch_site = request.headers.get("sec-fetch-site")
        origin_ok = csrf.same_origin(origin, referer, request.headers.get("host"))
        form = await request.form()
        values = form.getlist("csrf_token")
        token_ok = (len(values) == 1
                    and csrf.verify(values[0], f"{purpose}:{incident_id}", user))
        # A signed token is the fallback for clients that omit Origin/Referer.
        # Chromium form posts normally send Origin; accepting that explicit,
        # exact same-origin proof also makes a form robust across an application
        # restart that invalidated a page's previously rendered token.
        explicit_same_origin = bool(origin or referer) and origin_ok
        fetch_same_origin = (fetch_site or "").strip().lower() == "same-origin"
        # A valid purpose-bound token plus browser Fetch Metadata is sufficient
        # even when Edge emits an Origin value that cannot be normalized to the
        # Host header. A cross-site browser submission has neither combination.
        request_ok = ((origin_ok and (token_ok or explicit_same_origin
                                     or fetch_same_origin))
                      or (token_ok and fetch_same_origin))
        if not request_ok:
            _security_log.warning(
                "incident_form_rejected origin_ok=%s explicit_origin=%s fetch_site=%s "
                "token_count=%d token_ok=%s",
                origin_ok, bool(origin or referer), (fetch_site or "missing")[:16],
                len(values), token_ok)
            raise HTTPException(403, CSRF_REJECTED_TEXT)
    return check


require_chat_csrf = _csrf_guard("chat")
require_investigation_csrf = _csrf_guard("investigate")


async def require_upload_csrf(request: Request, user: str = Depends(require_auth)) -> None:
    origin = request.headers.get("origin")
    referer = request.headers.get("referer")
    fetch_site = request.headers.get("sec-fetch-site")
    origin_ok = csrf.same_origin(origin, referer, request.headers.get("host"))
    form = await request.form()
    values = form.getlist("csrf_token")
    token_ok = len(values) == 1 and csrf.verify(values[0], "upload:0", user)
    explicit_same_origin = bool(origin or referer) and origin_ok
    fetch_same_origin = (fetch_site or "").strip().lower() == "same-origin"
    request_ok = ((origin_ok and (token_ok or explicit_same_origin
                                 or fetch_same_origin))
                  or (token_ok and fetch_same_origin))
    if not request_ok:
        _security_log.warning(
            "upload_form_rejected origin_ok=%s explicit_origin=%s fetch_site=%s "
            "token_count=%d token_ok=%s",
            origin_ok, bool(origin or referer), (fetch_site or "missing")[:16],
            len(values), token_ok)
        raise HTTPException(403, CSRF_REJECTED_TEXT)


# ------------------------- Routes -------------------------
@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def index(request: Request, user: str = Depends(require_auth)):
    all_incidents = build_index_rows(list_incidents())
    status_filter = request.query_params.get("status", "")
    severity_filter = request.query_params.get("severity", "")
    query = request.query_params.get("q", "")[:80].strip()
    if status_filter not in {"", "open", "investigated", "error"}:
        status_filter = ""
    if severity_filter not in {"", "high", "medium", "low", "info"}:
        severity_filter = ""
    query_folded = query.casefold()
    incidents = tuple(item for item in all_incidents
                      if (not status_filter or item.status == status_filter
                          or (status_filter == "error" and item.status == "error_unrecorded"))
                      and (not severity_filter or item.severity == severity_filter)
                      and (not query_folded or query_folded in item.title.casefold()
                           or query_folded in item.host.casefold()
                           or query_folded in item.rule.casefold()))
    summary = {
        "open": sum(item.status == "open" for item in all_incidents),
        "investigated": sum(item.status == "investigated" for item in all_incidents),
        "error": sum(item.status in {"error", "error_unrecorded"} for item in all_incidents),
        "high": sum(item.severity == "high" for item in all_incidents),
        "total": len(all_incidents),
    }
    return templates.TemplateResponse(
        request, "index.html", {"incidents": incidents, "summary": summary,
                                "status_filter": status_filter,
                                "severity_filter": severity_filter,
                                "query": query, "user": user,
                                "system_health": load_system_health(refresh_path="/")}
    )


@app.get("/upload", response_class=HTMLResponse)
def upload_form(request: Request, user: str = Depends(require_auth)):
    return templates.TemplateResponse(
        request, "upload.html", {"user": user, "csrf_token": csrf.issue("upload:0", user),
                                 "system_health": load_system_health(refresh_path="/upload")}
    )


@app.get("/collectors", response_class=HTMLResponse)
def collectors_page(request: Request, user: str = Depends(require_auth)):
    collectors = load_collectors_health()
    summary = {
        "total": len(collectors),
        "healthy": sum(item.health == "healthy" for item in collectors),
        "degraded": sum(item.health == "degraded" for item in collectors),
        "offline": sum(item.health == "offline" for item in collectors),
    }
    return templates.TemplateResponse(
        request, "collectors.html", {"collectors": collectors, "summary": summary,
                                     "user": user,
                                     "system_health": load_system_health(
                                         refresh_path="/collectors", collectors=collectors)}
    )


@app.get("/ai-service", response_class=HTMLResponse)
def ai_service_page(request: Request, user: str = Depends(require_auth)):
    ai_service = load_ai_service_health()
    return templates.TemplateResponse(
        request, "ai_service.html", {"ai_service": ai_service, "user": user,
                                     "system_health": load_system_health(
                                         refresh_path="/ai-service", ai_service=ai_service)}
    )


@app.post("/upload")
async def upload(request: Request, user: str = Depends(require_auth),
                 _csrf: None = Depends(require_upload_csrf)):
    # Manually parse the form data to avoid 422 validation errors
    form = await request.form()
    payload = form.get("payload")
    
    if not payload or not isinstance(payload, str):
        raise HTTPException(400, "No payload received. Please paste some JSON.")

    try:
        data = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise HTTPException(400, f"Invalid JSON: {exc}") from exc

    raw_events: List[dict]
    if isinstance(data, dict) and isinstance(data.get("events"), list):
        raw_events = data["events"]
    elif isinstance(data, list):
        raw_events = data
    else:
        raise HTTPException(400, "Expected a JSON list or {'events': [...]}")

    # Validate every event with Pydantic before touching the DB.
    try:
        validated = [TelemetryEvent.model_validate(e) for e in raw_events]
    except (ValidationError, TypeError):
        raise HTTPException(400, "Telemetry events failed validation") from None
    event_dicts = [e.model_dump() for e in validated]
    ids = insert_events(event_dicts)

    # Load the inserted rows so detection sees the DB ids.
    inserted = get_events_by_ids(ids)
    created = 0
    for incident in detect(inserted):
        new_id = create_incident_if_new(
            rule=incident["rule"],
            host=incident["host"],
            pid=incident["pid"],
            title=incident["title"],
            severity=incident["severity"],
            event_ids=incident["event_ids"],
        )
        if new_id is not None:
            created += 1

    return RedirectResponse(url="/", status_code=303)


@app.get("/incident/{incident_id}", response_class=HTMLResponse)
def incident_detail(incident_id: int, request: Request,
                    user: str = Depends(require_auth)):
    # The presentation layer validates stored data and builds a narrow view;
    # the template receives only ``page``, ``chat`` and ``user``.
    page = load_incident_page(incident_id)
    if page is None:
        raise HTTPException(404, "Incident not found")
    # The chat panel exists only for an incident with a current saved report. The
    # notice code and reference are re-validated against fixed sets by the view.
    chat_view = incident_chat.build_chat_view(
        incident_id, csrf.issue(f"chat:{incident_id}", user),
        request.query_params.get("chat"), request.query_params.get("ref"))
    return templates.TemplateResponse(
        request, "incident.html",
        {"user": user, "page": page, "chat": chat_view,
         "investigation_csrf": csrf.issue(f"investigate:{incident_id}", user),
         "system_health": load_system_health(
             refresh_path=f"/incident/{incident_id}")})


@app.post("/incident/{incident_id}/chat")
async def incident_chat_post(incident_id: int, request: Request,
                             user: str = Depends(require_auth),
                             _csrf: None = Depends(require_chat_csrf)):
    form = await request.form()                     # already parsed (and cached) by the CSRF check
    messages = form.getlist("message")
    message = messages[0] if len(messages) == 1 and isinstance(messages[0], str) else None
    result = await run_in_threadpool(incident_chat.ask, incident_id, message)
    if result.status is incident_chat.ChatStatus.NOT_FOUND:
        raise HTTPException(404, "Incident not found")
    code = {incident_chat.ChatStatus.ANSWERED: "answered",
            incident_chat.ChatStatus.INVALID_MESSAGE: "invalid_message",
            incident_chat.ChatStatus.TURN_LIMIT: "turn_limit",
            incident_chat.ChatStatus.BUSY: "busy",
            incident_chat.ChatStatus.NOT_ELIGIBLE: "not_eligible"}.get(result.status, "failed")
    target = f"/incident/{incident_id}?chat={code}"
    if code == "failed" and result.reference:
        target += f"&ref={result.reference}"
    return RedirectResponse(url=target + "#chat", status_code=303)


@app.post("/incident/{incident_id}/investigate")
def investigate(incident_id: int, user: str = Depends(require_auth),
                _csrf: None = Depends(require_investigation_csrf)):
    # The service persists the typed outcome and returns a fixed result. No
    # exception type, message, or traceback ever reaches this response.
    result = run_investigation(incident_id, model=settings.llm_model)
    if result is ServiceResult.NOT_FOUND:
        raise HTTPException(404, "Incident not found")
    if result is ServiceResult.UNEXPECTED_ERROR:
        raise HTTPException(500, INVESTIGATION_ERROR_TEXT)
    if result is ServiceResult.PERSISTENCE_FAILED:
        raise HTTPException(500, INVESTIGATION_SAVE_ERROR_TEXT)
    if result is ServiceResult.BUSY:
        raise HTTPException(409, "Another request for this incident is already running.")
    if result in (ServiceResult.COMPLETED, ServiceResult.FAILED_RECORDED):
        # The incident page then shows either the successful report or the
        # safe failure panel.
        return RedirectResponse(url=f"/incident/{incident_id}", status_code=303)
    raise HTTPException(500, INVESTIGATION_ERROR_TEXT)      # unknown result: fail closed

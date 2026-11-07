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
import secrets
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Deque, Dict, List

from fastapi import Depends, FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.base import BaseHTTPMiddleware

from . import agent as agent_module
from .config import settings
from .db import (create_incident_if_new, get_events_by_ids, get_events_for_incident,
                 get_incident, init_db, insert_events, latest_assessment,
                 list_incidents, list_tool_calls, set_incident_status)
from .detection import detect
from .models import TelemetryEvent

BASE_DIR = Path(__file__).parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

app = FastAPI(title="SEAIA — Security Endpoint AI Agent")
init_db()

security = HTTPBasic()


# ------------------------- Middleware -------------------------
class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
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
        ip = request.client.host if request.client else "unknown"
        now = time.time()
        bucket = self.hits[ip]
        while bucket and now - bucket[0] > self.window:
            bucket.popleft()
        if len(bucket) >= settings.rate_limit_per_minute:
            return HTMLResponse("Rate limit exceeded", status_code=429)
        bucket.append(now)
        return await call_next(request)


app.add_middleware(BodySizeLimitMiddleware)
app.add_middleware(RateLimitMiddleware)


# ------------------------- Auth -------------------------
def require_auth(creds: HTTPBasicCredentials = Depends(security)) -> str:
    ok_user = secrets.compare_digest(creds.username, settings.seaia_user)
    ok_pass = secrets.compare_digest(creds.password, settings.seaia_pass)
    if not (ok_user and ok_pass):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return creds.username


# ------------------------- Routes -------------------------
@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def index(request: Request, user: str = Depends(require_auth)):
    incidents = list_incidents()
    return templates.TemplateResponse(
        request, "index.html", {"incidents": incidents, "user": user}
    )


@app.get("/upload", response_class=HTMLResponse)
def upload_form(request: Request, user: str = Depends(require_auth)):
    return templates.TemplateResponse(
        request, "upload.html", {"user": user}
    )


@app.post("/upload")
async def upload(request: Request, user: str = Depends(require_auth)):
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
    if isinstance(data, dict) and "events" in data:
        raw_events = data["events"]
    elif isinstance(data, list):
        raw_events = data
    else:
        raise HTTPException(400, "Expected a JSON list or {'events': [...]}")

    # Validate every event with Pydantic before touching the DB.
    validated = [TelemetryEvent.model_validate(e) for e in raw_events]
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
    incident = get_incident(incident_id)
    if not incident:
        raise HTTPException(404, "Incident not found")
    events = get_events_for_incident(incident_id)
    
    # Renamed this to 'tool_calls' to match the dictionary below
    tool_calls = list_tool_calls(incident_id) 
    
    assessment = latest_assessment(incident_id)
    return templates.TemplateResponse(
        request,
        "incident.html",
        {
            "user": user,
            "incident": incident,
            "events": events,
            "tool_calls": tool_calls,
            "assessment": assessment,
        },
    )


@app.post("/incident/{incident_id}/investigate")
def investigate(incident_id: int, user: str = Depends(require_auth)):
    incident = get_incident(incident_id)
    if not incident:
        raise HTTPException(404, "Incident not found")
    events = get_events_for_incident(incident_id)

    try:
        outcome = agent_module.investigate(incident, events)
    except Exception as exc:  # noqa: BLE001 — return a safe message to the UI
        # Unexpected programming/runtime errors only. Typed validation and
        # model-client failures arrive as an InvestigationFailure outcome.
        import traceback
        traceback.print_exc()   # <-- add this line
        set_incident_status(incident_id, "error")
        raise HTTPException(
            500, f"Investigation failed: {type(exc).__name__}") from exc

    # apply_outcome stores ONLY report.model_dump(mode="json") on success and
    # stores nothing on a typed failure (it marks the incident "error").
    failure = agent_module.apply_outcome(
        incident_id, outcome, model=settings.gemini_model)
    if failure is not None:
        # Only the fixed category and the correlation reference are exposed.
        raise HTTPException(
            500, f"Investigation failed: {failure.public_message}")
    return RedirectResponse(url=f"/incident/{incident_id}", status_code=303)

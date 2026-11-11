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
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Deque, Dict, List
from fastapi import Body

from fastapi import Depends, FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.base import BaseHTTPMiddleware

from .auth import credentials_match
from .config import settings, validate_for_serving
from .db import (create_incident_if_new, get_events_by_ids, init_db,
                 insert_events, list_incidents)
from .detection import detect
from .incident_page import build_index_rows, load_incident_page
from .investigation_service import ServiceResult, run_investigation
from .models import TelemetryEvent

# Fixed response text. No exception type, message, or traceback ever enters a
# response; unexpected errors are logged server-side only.
INVESTIGATION_ERROR_TEXT = "The investigation could not be completed."
INVESTIGATION_SAVE_ERROR_TEXT = "The investigation result could not be saved."

BASE_DIR = Path(__file__).parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

# Deployment validation runs BEFORE the database is touched and before the
# application object exists, so an unsafe configuration never serves.
validate_for_serving(settings)

app = FastAPI(title="SEAIA — Security Endpoint AI Agent")
init_db()

# Presentation assets only (CSS). Public by design: it holds no data or secrets.
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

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
    if not credentials_match(creds.username, creds.password,
                             settings.seaia_user, settings.seaia_pass):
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
    incidents = build_index_rows(list_incidents())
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

@app.post("/api/ingest")
async def api_ingest(
    events: List[TelemetryEvent] = Body(...), 
    user: str = Depends(require_auth)
):
    """API endpoint for the live collector to send JSON telemetry directly."""
    event_dicts = [e.model_dump() for e in events]
    ids = insert_events(event_dicts)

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

    return {"status": "success", "events_processed": len(ids), "incidents_created": created}

@app.get("/incident/{incident_id}", response_class=HTMLResponse)
def incident_detail(incident_id: int, request: Request,
                    user: str = Depends(require_auth)):
    # The presentation layer validates stored data and builds a narrow view;
    # the template receives only ``page`` and ``user``.
    page = load_incident_page(incident_id)
    if page is None:
        raise HTTPException(404, "Incident not found")
    return templates.TemplateResponse(
        request, "incident.html", {"user": user, "page": page})


@app.post("/incident/{incident_id}/investigate")
def investigate(incident_id: int, user: str = Depends(require_auth)):
    # The service persists the typed outcome and returns a fixed result. No
    # exception type, message, or traceback ever reaches this response.
    result = run_investigation(incident_id, model=settings.llm_model)
    if result is ServiceResult.NOT_FOUND:
        raise HTTPException(404, "Incident not found")
    if result is ServiceResult.UNEXPECTED_ERROR:
        raise HTTPException(500, INVESTIGATION_ERROR_TEXT)
    if result is ServiceResult.PERSISTENCE_FAILED:
        raise HTTPException(500, INVESTIGATION_SAVE_ERROR_TEXT)
    if result in (ServiceResult.COMPLETED, ServiceResult.FAILED_RECORDED):
        # The incident page then shows either the successful report or the
        # safe failure panel.
        return RedirectResponse(url=f"/incident/{incident_id}", status_code=303)
    raise HTTPException(500, INVESTIGATION_ERROR_TEXT)      # unknown result: fail closed

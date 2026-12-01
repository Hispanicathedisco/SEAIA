"""Read-only presentation model for the configured AI investigation service."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlsplit

from . import db
from .config import settings


@dataclass(frozen=True, slots=True)
class AIServiceHealthView:
    provider: str
    model: str
    state: str
    state_class: str
    last_success: str
    last_failure: str
    failure_category: str
    availability_note: str


def _parse_time(value: object) -> Optional[datetime]:
    if not isinstance(value, str) or not 1 <= len(value) <= 40:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _display_time(value: object) -> str:
    parsed = _parse_time(value)
    return parsed.strftime("%Y-%m-%d %H:%M:%S UTC") if parsed else "Never"


def _provider_label() -> str:
    host = (urlsplit(settings.llm_base_url).hostname or "").lower()
    if host.endswith("googleapis.com"):
        return "Gemini"
    if host.endswith("openai.com"):
        return "OpenAI"
    return "Configured provider"


def load_ai_service_health() -> AIServiceHealthView:
    with db.connect() as conn:
        success = conn.execute(
            "SELECT model, ts FROM assessments ORDER BY id DESC LIMIT 1"
        ).fetchone()
        failure = conn.execute(
            "SELECT category, retryable, model, created_ts "
            "FROM investigation_failures ORDER BY id DESC LIMIT 1"
        ).fetchone()

    configured = bool(settings.llm_api_key) and bool(settings.llm_model)
    success_ts = _parse_time(success["ts"]) if success else None
    failure_ts = _parse_time(failure["created_ts"]) if failure else None

    if not configured:
        state, state_class = "Unavailable", "health-offline"
        note = "Investigation is unavailable until a model and API key are configured."
    elif success_ts is None and failure_ts is None:
        state, state_class = "Not tested", "health-unknown"
        note = "The first investigation request will test the configured service."
    elif success_ts is not None and (failure_ts is None or success_ts >= failure_ts):
        state, state_class = "Available", "health-ok"
        note = "The most recent AI service request completed successfully."
    elif failure and bool(failure["retryable"]):
        state, state_class = "Degraded", "health-warning"
        note = "The most recent request failed, but retrying may succeed. Previous reports remain available."
    else:
        state, state_class = "Unavailable", "health-offline"
        note = "The most recent request failed and requires a configuration or service change."

    category = str(failure["category"]) if failure else "None"
    return AIServiceHealthView(
        provider=_provider_label(),
        model=settings.llm_model or "Not configured",
        state=state,
        state_class=state_class,
        last_success=_display_time(success["ts"] if success else None),
        last_failure=_display_time(failure["created_ts"] if failure else None),
        failure_category=category,
        availability_note=note,
    )

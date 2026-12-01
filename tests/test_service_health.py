"""Read-only AI and global health presentation models."""
from __future__ import annotations

from types import SimpleNamespace

from app import db
from app.config import Secret, settings
from app.service_health import load_ai_service_health
from app.system_health import load_system_health


def test_ai_health_shows_primary_fallback_and_last_used_model(temp_db, monkeypatch):
    monkeypatch.setattr(settings, "llm_api_key", Secret("test-key"), raising=False)
    monkeypatch.setattr(settings, "llm_base_url",
                        "https://generativelanguage.googleapis.com/v1beta/openai/",
                        raising=False)
    monkeypatch.setattr(settings, "llm_model", "primary", raising=False)
    monkeypatch.setattr(settings, "llm_fallback_model", "fallback", raising=False)
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO assessments (incident_id, model, report_json, ts) "
            "VALUES (1, 'fallback', '{}', '2026-12-01T16:40:00+00:00')")
        conn.execute(
            "INSERT INTO model_attempts "
            "(incident_id, model, outcome, category, status_code, created_ts) VALUES "
            "(1, 'primary', 'failure', 'provider', 503, '2026-12-01T16:39:59+00:00'),"
            "(1, 'fallback', 'success', NULL, NULL, '2026-12-01T16:40:00+00:00')")

    view = load_ai_service_health()
    assert view.provider == "Gemini"
    assert view.last_used_model == "fallback" and view.fallback_used == "Yes"
    assert [(item.role, item.model, item.state) for item in view.models] == [
        ("Primary", "primary", "Degraded"),
        ("Fallback", "fallback", "Available"),
    ]


def test_system_health_uses_text_labels_and_manual_refresh_path(temp_db):
    collectors = (
        SimpleNamespace(health="healthy"),
        SimpleNamespace(health="degraded"),
    )
    ai = SimpleNamespace(state="Available", state_class="health-ok")
    view = load_system_health(
        refresh_path="/collectors", collectors=collectors, ai_service=ai)
    assert view.web == "Online" and view.database == "Connected"
    assert view.collectors == "1 healthy, 1 degraded"
    assert view.collectors_class == "health-warning"
    assert view.ai == "Available" and view.refresh_path == "/collectors"
    assert view.updated.endswith(" UTC")

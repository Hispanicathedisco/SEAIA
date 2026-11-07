"""Shared pytest fixtures for SEAIA baseline (Task 1) tests.

Database isolation enforced here:
  * Every test that touches the database runs against a fresh temporary
    SQLite file created under pytest's tmp_path. The developer's real
    seaia.db is never opened or modified.
  * The fixture overrides ``app.config.settings.db_path`` for the duration
    of a test and restores the original value afterwards.

Offline posture (by inspection, not mechanically enforced):
  * No fixture constructs the LLM client, reads API credentials, performs
    network I/O, or starts the FastAPI server, and test modules avoid
    importing ``app.agent`` and ``app.main`` so no client code runs.
  * pytest does not yet block sockets in this task, so "offline" is a
    property of how these tests are written rather than an enforced sandbox.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

import pytest

from app import db as db_module
from app.config import settings


@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    """Point the application at an isolated temporary SQLite database.

    Returns the ``app.db`` module so tests can call its public functions
    against the temporary database.
    """
    db_file = tmp_path / "seaia_test.db"
    # Redirect all persistence at the temp file before initializing schema.
    monkeypatch.setattr(settings, "db_path", db_file, raising=False)
    db_module.init_db()
    yield db_module
    # tmp_path is cleaned up by pytest; monkeypatch restores settings.db_path.


def _as_event(**overrides: Any) -> Dict[str, Any]:
    """Build a telemetry row dict in the shape ``insert_events`` expects.

    Field names mirror app.models.TelemetryEvent.model_dump(): note the
    boundary uses ``user`` while the DB column is ``username`` (db.py maps
    ``e.get("user")`` into the ``username`` column).
    """
    event: Dict[str, Any] = {
        "timestamp": datetime(2026, 11, 10, 14, 0, 0, tzinfo=timezone.utc),
        "host": "WIN11-LAB",
        "event_id": 4688,
        "event_type": "process",
        "process": None,
        "pid": None,
        "parent_pid": None,
        "parent_process": None,
        "command_line": "",
        "user": None,
        "dest_ip": None,
        "dest_port": None,
    }
    event.update(overrides)
    return event


@pytest.fixture
def make_event():
    """Factory for telemetry row dicts (DB-insert shape)."""
    return _as_event


def _seed(db, events: List[Dict[str, Any]]) -> List[int]:
    """Insert events and return their DB ids (in insertion order)."""
    return db.insert_events(events)


@pytest.fixture
def seed_events(temp_db):
    """Insert a list of event dicts into the temp DB and return their ids."""

    def _inner(events: List[Dict[str, Any]]) -> List[int]:
        return _seed(temp_db, events)

    return _inner

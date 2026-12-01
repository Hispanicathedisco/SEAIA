"""Small read-only presentation model for the global status strip."""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional, Tuple

from . import db
from .service_health import AIServiceHealthView, load_ai_service_health
from .telemetry.health_page import CollectorHealthView, load_collectors_health


@dataclass(frozen=True, slots=True)
class SystemHealthView:
    web: str
    database: str
    database_class: str
    collectors: str
    collectors_class: str
    ai: str
    ai_class: str
    updated: str
    refresh_path: str


def load_system_health(*, refresh_path: str,
                       collectors: Optional[Tuple[CollectorHealthView, ...]] = None,
                       ai_service: Optional[AIServiceHealthView] = None) -> SystemHealthView:
    try:
        with db.connect() as conn:
            database_ok = conn.execute("SELECT 1").fetchone()[0] == 1
    except (sqlite3.Error, OSError):
        database_ok = False
    collector_rows = collectors if collectors is not None else load_collectors_health()
    ai = ai_service if ai_service is not None else load_ai_service_health()
    healthy = sum(item.health == "healthy" for item in collector_rows)
    degraded = sum(item.health == "degraded" for item in collector_rows)
    offline = sum(item.health == "offline" for item in collector_rows)
    parts = [f"{healthy} healthy"]
    if degraded:
        parts.append(f"{degraded} degraded")
    if offline:
        parts.append(f"{offline} offline")
    collector_class = "health-offline" if offline else (
        "health-warning" if degraded else "health-ok")
    return SystemHealthView(
        web="Online",
        database="Connected" if database_ok else "Unavailable",
        database_class="health-ok" if database_ok else "health-offline",
        collectors=", ".join(parts),
        collectors_class=collector_class,
        ai=ai.state,
        ai_class=ai.state_class,
        updated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        refresh_path=refresh_path,
    )

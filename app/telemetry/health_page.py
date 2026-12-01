"""Framework-independent, read-only collector health presentation models."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Tuple

from .. import db

_STATUS_CLASSES = {
    "pending": "health-pending", "active": "health-ok", "disabled": "health-warning",
    "revoked": "health-offline",
}
_HEALTH_CLASSES = {
    "healthy": "health-ok", "degraded": "health-warning", "offline": "health-offline",
}
_SOURCE_STATES = {
    "ok", "missing", "access_denied", "policy_unverified", "read_error",
    "cleared", "wrap_risk", "queue_full", "unknown",
}


@dataclass(frozen=True, slots=True)
class SourceHealthView:
    source: str
    state: str
    tone: str


@dataclass(frozen=True, slots=True)
class CollectorHealthView:
    display_name: str
    host_label: str
    status: str
    status_class: str
    health: str
    health_class: str
    collector_version: str
    last_seen: str
    last_heartbeat: str
    queue_state: str
    sources: Tuple[SourceHealthView, ...]


def _text(value: Any, limit: int) -> str:
    return "" if value is None else str(value)[:limit]


def _time(value: Any) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 40:
        return "Never"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return "Unknown"
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return "Unknown"
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def build_collector_health(rows: Iterable[Dict[str, Any]]) -> Tuple[CollectorHealthView, ...]:
    result = []
    for row in rows:
        status = row.get("status") if row.get("status") in _STATUS_CLASSES else "unknown"
        source_rows = row.get("sources") if isinstance(row.get("sources"), (list, tuple)) else ()
        sources = tuple(SourceHealthView(
            _text(item.get("source"), 16),
            item.get("state") if item.get("state") in _SOURCE_STATES else "unknown",
            "ok" if item.get("state") == "ok" else
            "warning" if item.get("state") in {"policy_unverified", "wrap_risk", "cleared"}
            else "offline",
        ) for item in source_rows if isinstance(item, dict))
        source_degraded = any(item.state != "ok" for item in sources)
        if status != "active" or not row.get("last_heartbeat_ts"):
            health = "offline"
        elif source_degraded or row.get("queue_state") in ("high", "full", "unknown") \
                or bool(row.get("clock_skew_flag")):
            health = "degraded"
        else:
            health = "healthy"
        result.append(CollectorHealthView(
            display_name=_text(row.get("display_name"), 64),
            host_label=_text(row.get("host_label"), 128),
            status=status,
            status_class=_STATUS_CLASSES.get(status, "health-unknown"),
            health=health,
            health_class=_HEALTH_CLASSES[health],
            collector_version=_text(row.get("collector_version"), 15) or "Unknown",
            last_seen=_time(row.get("last_seen_ts")),
            last_heartbeat=_time(row.get("last_heartbeat_ts")),
            queue_state=_text(row.get("queue_state"), 16) or "unknown",
            sources=sources,
        ))
    return tuple(result)


def load_collectors_health() -> Tuple[CollectorHealthView, ...]:
    with db.connect() as conn:
        collectors = [dict(row) for row in conn.execute(
            "SELECT c.collector_id, c.display_name, c.host_label, c.status, c.collector_version, c.last_seen_ts, "
            "s.last_heartbeat_ts, s.queue_state, s.clock_skew_flag "
            "FROM collectors c LEFT JOIN collector_status s ON s.collector_id = c.collector_id "
            "ORDER BY c.display_name COLLATE NOCASE, c.collector_id")]
        for row in collectors:
            source_rows = conn.execute(
                "SELECT source, state FROM collector_channel_state "
                "WHERE collector_id = ? ORDER BY source", (row["collector_id"],)).fetchall()
            row["sources"] = [dict(item) for item in source_rows]
            del row["collector_id"]
    return build_collector_health(collectors)

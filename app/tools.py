"""Read-only investigation tools.

Every tool:
  * validates its arguments with Pydantic (see models.py),
  * touches SQLite only through parameterised queries,
  * returns at most a bounded amount of data so token cost stays small,
  * records its call in the audit table (see agent.py which does the logging).
No shell execution, no file writes, no endpoint modification.
"""
from __future__ import annotations
from datetime import datetime, timedelta
from typing import Any, Dict, List

from .db import connect
from .models import (
    NetworkConnArgs, ProcessContextArgs, RelatedEventsArgs,
)

MAX_ROWS = 100


def get_process_context(args: Dict[str, Any]) -> Dict[str, Any]:
    a = ProcessContextArgs.model_validate(args)
    with connect() as conn:
        row = conn.execute(
            """SELECT * FROM telemetry
               WHERE host = ? AND pid = ? AND process IS NOT NULL
               ORDER BY ts DESC, id DESC LIMIT 1""",
            (a.host, a.pid),
        ).fetchone()
    if not row:
        return {"found": False, "host": a.host, "pid": a.pid}
    r = dict(row)
    return {
        "found": True,
        # telemetry_id is the SQLite telemetry.id (the only citable identity);
        # source_event_id is the Windows/Sysmon/Event Log event number.
        "telemetry_id": r["id"],
        "source_event_id": r["event_id"],
        "host": r["host"],
        "pid": r["pid"],
        "process": r["process"],
        "parent_pid": r["parent_pid"],
        "parent_process": r["parent_process"],
        "command_line": r["command_line"],
        "user": r["username"],
        "timestamp": r["ts"],
    }


def get_related_events(args: Dict[str, Any]) -> Dict[str, Any]:
    a = RelatedEventsArgs.model_validate(args)
    if a.end_time < a.start_time:
        raise ValueError("end_time must be >= start_time")
    # Output uses explicit names: telemetry_id (SQLite telemetry.id, citable)
    # and source_event_id (Windows event number). Column names are unchanged.
    sql = ("SELECT id AS telemetry_id, ts, host, event_id AS source_event_id, "
           "event_type, process, pid, "
           "command_line, dest_ip, dest_port FROM telemetry "
           "WHERE host = ? AND ts BETWEEN ? AND ?")
    params: List[Any] = [a.host, a.start_time.isoformat(), a.end_time.isoformat()]
    if a.source_event_ids:
        # Filters on the Windows event number column, never on telemetry.id.
        placeholders = ",".join("?" for _ in a.source_event_ids)
        sql += f" AND event_id IN ({placeholders})"
        params.extend(a.source_event_ids)
    sql += " ORDER BY ts LIMIT ?"
    params.append(MAX_ROWS)
    with connect() as conn:
        rows = conn.execute(sql, params).fetchall()
    return {"host": a.host, "count": len(rows),
            "events": [dict(r) for r in rows]}


def get_network_connections(args: Dict[str, Any]) -> Dict[str, Any]:
    a = NetworkConnArgs.model_validate(args)
    with connect() as conn:
        anchor = conn.execute(
            "SELECT ts FROM telemetry WHERE host=? AND pid=? ORDER BY ts LIMIT 1",
            (a.host, a.pid),
        ).fetchone()
        if not anchor:
            return {"host": a.host, "pid": a.pid, "connections": []}
        anchor_ts = datetime.fromisoformat(anchor["ts"])
        lo = (anchor_ts - timedelta(minutes=a.time_window_minutes)).isoformat()
        hi = (anchor_ts + timedelta(minutes=a.time_window_minutes)).isoformat()
        rows = conn.execute(
            """SELECT id AS telemetry_id, ts, event_id AS source_event_id,
                      process, dest_ip, dest_port
               FROM telemetry
               WHERE host = ? AND pid = ? AND dest_ip IS NOT NULL
                 AND ts BETWEEN ? AND ?
               ORDER BY ts LIMIT ?""",
            (a.host, a.pid, lo, hi, MAX_ROWS),
        ).fetchall()
    return {"host": a.host, "pid": a.pid,
            "connections": [dict(r) for r in rows]}


# Tool dispatch table — used by the orchestrator and by the /tools endpoint.
TOOL_IMPLS = {
    "get_process_context": get_process_context,
    "get_related_events": get_related_events,
    "get_network_connections": get_network_connections,
}

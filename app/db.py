"""SQLite storage + audit layer.

Tables:
  telemetry     — normalized events
  incidents     — one row per opened incident
  tool_calls    — every tool call the agent makes (audit)
  assessments   — final agent report per incident
"""
from __future__ import annotations
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS telemetry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    host TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    event_type TEXT,
    process TEXT,
    pid INTEGER,
    parent_pid INTEGER,
    parent_process TEXT,
    command_line TEXT,
    username TEXT,
    dest_ip TEXT,
    dest_port INTEGER
);
CREATE INDEX IF NOT EXISTS ix_tel_host_ts ON telemetry(host, ts);
CREATE INDEX IF NOT EXISTS ix_tel_host_pid ON telemetry(host, pid);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule TEXT NOT NULL,
    host TEXT NOT NULL,
    pid INTEGER,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_ts TEXT NOT NULL,
    event_ids TEXT NOT NULL,
    UNIQUE(rule, host, pid)
);

CREATE TABLE IF NOT EXISTS tool_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    tool_name TEXT NOT NULL,
    args TEXT,
    result TEXT,
    error TEXT,
    ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_tc_incident ON tool_calls(incident_id);

CREATE TABLE IF NOT EXISTS assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL,
    model TEXT,
    report_json TEXT NOT NULL,
    ts TEXT NOT NULL
);
"""


def init_db() -> None:
    settings.db_path.parent.mkdir(parents=True, exist_ok=True)
    with connect() as conn:
        conn.executescript(SCHEMA)


@contextmanager
def connect():
    conn = sqlite3.connect(settings.db_path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


# ---------- Telemetry ----------

def insert_events(events: Iterable[Dict[str, Any]]) -> List[int]:
    ids: List[int] = []
    with connect() as conn:
        for e in events:
            cur = conn.execute(
                """INSERT INTO telemetry
                   (ts, host, event_id, event_type, process, pid, parent_pid,
                    parent_process, command_line, username, dest_ip, dest_port)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    e["timestamp"].isoformat() if hasattr(e["timestamp"], "isoformat") else str(e["timestamp"]),
                    e["host"], e["event_id"], e.get("event_type", "process"),
                    e.get("process"), e.get("pid"), e.get("parent_pid"),
                    e.get("parent_process"), e.get("command_line"),
                    e.get("user"), e.get("dest_ip"), e.get("dest_port"),
                ),
            )
            ids.append(cur.lastrowid)
    return ids


def get_events_by_ids(ids: List[int]) -> List[Dict[str, Any]]:
    if not ids:
        return []
    placeholders = ",".join("?" for _ in ids)
    with connect() as conn:
        rows = conn.execute(
            f"SELECT * FROM telemetry WHERE id IN ({placeholders}) ORDER BY ts", ids
        ).fetchall()
    return [dict(r) for r in rows]


def get_events_for_incident(incident_id: int) -> List[Dict[str, Any]]:
    incident = get_incident(incident_id)
    if not incident:
        return []
    return get_events_by_ids(json.loads(incident["event_ids"]))


# ---------- Incidents ----------

def create_incident_if_new(rule: str, host: str, pid: Optional[int], title: str,
                           severity: str, event_ids: List[int]) -> Optional[int]:
    with connect() as conn:
        try:
            cur = conn.execute(
                """INSERT INTO incidents
                   (rule, host, pid, title, severity, status, created_ts, event_ids)
                   VALUES (?,?,?,?,?, 'open', ?, ?)""",
                (rule, host, pid, title, severity,
                 datetime.now(timezone.utc).isoformat(), json.dumps(event_ids)),
            )
            return cur.lastrowid
        except sqlite3.IntegrityError:
            return None  # duplicate incident for same rule/host/pid


def list_incidents() -> List[Dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM incidents ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]


def get_incident(incident_id: int) -> Optional[Dict[str, Any]]:
    with connect() as conn:
        row = conn.execute(
            "SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    return dict(row) if row else None


def set_incident_status(incident_id: int, status: str) -> None:
    with connect() as conn:
        conn.execute("UPDATE incidents SET status=? WHERE id=?",
                     (status, incident_id))


# ---------- Tool call audit ----------

def log_tool_call(incident_id: int, tool_name: str, args: Dict[str, Any],
                  result: Any = None, error: Optional[str] = None) -> None:
    with connect() as conn:
        conn.execute(
            """INSERT INTO tool_calls
               (incident_id, tool_name, args, result, error, ts)
               VALUES (?,?,?,?,?,?)""",
            (
                incident_id, tool_name,
                json.dumps(args, default=str)[:8000],
                json.dumps(result, default=str)[:8000] if result is not None else None,
                error,
                datetime.now(timezone.utc).isoformat(),
            ),
        )


def list_tool_calls(incident_id: int) -> List[Dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM tool_calls WHERE incident_id=? ORDER BY id",
            (incident_id,)).fetchall()
    return [dict(r) for r in rows]


# ---------- Assessments ----------

def save_assessment(incident_id: int, model: str, report: Dict[str, Any]) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO assessments (incident_id, model, report_json, ts) VALUES (?,?,?,?)",
            (incident_id, model, json.dumps(report, default=str),
             datetime.now(timezone.utc).isoformat()),
        )


def latest_assessment(incident_id: int) -> Optional[Dict[str, Any]]:
    with connect() as conn:
        row = conn.execute(
            "SELECT * FROM assessments WHERE incident_id=? ORDER BY id DESC LIMIT 1",
            (incident_id,)).fetchone()
    if not row:
        return None
    return {"model": row["model"], "ts": row["ts"],
            "report": json.loads(row["report_json"])}
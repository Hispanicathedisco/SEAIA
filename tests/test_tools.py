"""Baseline tests for the three read-only investigation tools.

Covers exactly:
  * get_process_context
  * get_related_events
  * get_network_connections

All tests run against an isolated temporary SQLite database (temp_db fixture).
They pin CURRENT tool behavior (Task 1) and do not alter production code.
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from app.tools import (
    MAX_ROWS,
    get_network_connections,
    get_process_context,
    get_related_events,
)


def _ts(hour: int, minute: int = 0, second: int = 0) -> datetime:
    return datetime(2026, 11, 10, hour, minute, second, tzinfo=timezone.utc)


# ------------------------- get_process_context -------------------------

def test_process_context_found(seed_events, make_event):
    seed_events([
        make_event(timestamp=_ts(14, 2, 11), host="WIN11-LAB", event_id=4104,
                   process="powershell.exe", pid=4412, parent_pid=3200,
                   parent_process="winword.exe",
                   command_line="powershell.exe -EncodedCommand SQBFAFgA",
                   user="LAB\\student"),
    ])
    out = get_process_context({"host": "WIN11-LAB", "pid": 4412})
    assert out["found"] is True
    assert out["host"] == "WIN11-LAB"
    assert out["pid"] == 4412
    assert out["process"] == "powershell.exe"
    assert out["parent_process"] == "winword.exe"
    # db.py stores the boundary `user` into the `username` column; the tool
    # surfaces it back as `user`.
    assert out["user"] == "LAB\\student"
    assert out["command_line"] == "powershell.exe -EncodedCommand SQBFAFgA"


def test_process_context_not_found(temp_db):
    out = get_process_context({"host": "WIN11-LAB", "pid": 9999})
    assert out == {"found": False, "host": "WIN11-LAB", "pid": 9999}


def test_process_context_requires_process_not_null(seed_events, make_event):
    # The query filters `process IS NOT NULL`; a row with no process name is
    # not returned as context.
    seed_events([
        make_event(host="WIN11-LAB", event_id=5156, process=None, pid=4412,
                   dest_ip="203.0.113.42", dest_port=443),
    ])
    out = get_process_context({"host": "WIN11-LAB", "pid": 4412})
    assert out["found"] is False


def test_process_context_returns_earliest_by_ts(seed_events, make_event):
    seed_events([
        make_event(timestamp=_ts(15, 0), host="H", process="later.exe", pid=7),
        make_event(timestamp=_ts(14, 0), host="H", process="earliest.exe",
                   pid=7),
    ])
    out = get_process_context({"host": "H", "pid": 7})
    # ORDER BY ts LIMIT 1 -> earliest timestamp wins.
    assert out["process"] == "earliest.exe"


def test_process_context_rejects_bad_args():
    # Pydantic argument validation inside the tool: negative pid is invalid.
    with pytest.raises(ValidationError):
        get_process_context({"host": "H", "pid": -1})


# ------------------------- get_related_events -------------------------

def test_related_events_within_window(seed_events, make_event):
    seed_events([
        make_event(timestamp=_ts(13, 0), host="H", event_id=1,
                   process="a.exe", pid=1),   # before window
        make_event(timestamp=_ts(14, 0), host="H", event_id=2,
                   process="b.exe", pid=2),   # inside
        make_event(timestamp=_ts(14, 30), host="H", event_id=3,
                   process="c.exe", pid=3),   # inside
        make_event(timestamp=_ts(16, 0), host="H", event_id=4,
                   process="d.exe", pid=4),   # after window
    ])
    out = get_related_events({
        "host": "H",
        "start_time": _ts(13, 30).isoformat(),
        "end_time": _ts(15, 0).isoformat(),
    })
    assert out["host"] == "H"
    assert out["count"] == 2
    returned_event_ids = {e["event_id"] for e in out["events"]}
    assert returned_event_ids == {2, 3}


def test_related_events_filter_by_event_ids(seed_events, make_event):
    # The event_ids filter matches the Windows `event_id` column (not DB id).
    seed_events([
        make_event(timestamp=_ts(14, 0), host="H", event_id=4104,
                   process="p.exe", pid=1),
        make_event(timestamp=_ts(14, 5), host="H", event_id=5156,
                   process="p.exe", pid=1, dest_ip="203.0.113.42"),
    ])
    out = get_related_events({
        "host": "H",
        "start_time": _ts(13, 0).isoformat(),
        "end_time": _ts(15, 0).isoformat(),
        "event_ids": [5156],
    })
    assert out["count"] == 1
    assert out["events"][0]["event_id"] == 5156


def test_related_events_scoped_to_host(seed_events, make_event):
    seed_events([
        make_event(timestamp=_ts(14, 0), host="H1", event_id=1, process="a",
                   pid=1),
        make_event(timestamp=_ts(14, 0), host="H2", event_id=2, process="b",
                   pid=2),
    ])
    out = get_related_events({
        "host": "H1",
        "start_time": _ts(13, 0).isoformat(),
        "end_time": _ts(15, 0).isoformat(),
    })
    assert out["count"] == 1
    assert out["events"][0]["host"] == "H1"


def test_related_events_end_before_start_raises(temp_db):
    with pytest.raises(ValueError):
        get_related_events({
            "host": "H",
            "start_time": _ts(15, 0).isoformat(),
            "end_time": _ts(14, 0).isoformat(),
        })


def test_related_events_row_cap(seed_events, make_event):
    # Seed more than MAX_ROWS rows inside the window; the tool caps results.
    events = [
        make_event(timestamp=_ts(14, 0, s % 60), host="H",
                   event_id=1000 + i, process="p.exe", pid=1)
        for i, s in enumerate(range(MAX_ROWS + 10))
    ]
    seed_events(events)
    out = get_related_events({
        "host": "H",
        "start_time": _ts(13, 0).isoformat(),
        "end_time": _ts(15, 0).isoformat(),
    })
    assert out["count"] == MAX_ROWS


# ------------------------- get_network_connections -------------------------

def test_network_connections_found_within_window(seed_events, make_event):
    seed_events([
        # anchor + connection for pid 4412
        make_event(timestamp=_ts(14, 2, 20), host="H", event_id=5156,
                   process="powershell.exe", pid=4412,
                   dest_ip="203.0.113.42", dest_port=443),
    ])
    out = get_network_connections({"host": "H", "pid": 4412,
                                   "time_window_minutes": 30})
    assert out["host"] == "H"
    assert out["pid"] == 4412
    assert len(out["connections"]) == 1
    assert out["connections"][0]["dest_ip"] == "203.0.113.42"
    assert out["connections"][0]["dest_port"] == 443


def test_network_connections_no_anchor_returns_empty(temp_db):
    out = get_network_connections({"host": "H", "pid": 123})
    assert out == {"host": "H", "pid": 123, "connections": []}


def test_network_connections_excludes_rows_without_dest_ip(seed_events,
                                                           make_event):
    seed_events([
        # anchor row (no dest_ip) + a later row with dest_ip
        make_event(timestamp=_ts(14, 0), host="H", event_id=4688,
                   process="cmd.exe", pid=50),
        make_event(timestamp=_ts(14, 5), host="H", event_id=5156,
                   process="cmd.exe", pid=50, dest_ip="198.51.100.9",
                   dest_port=8080),
    ])
    out = get_network_connections({"host": "H", "pid": 50,
                                   "time_window_minutes": 30})
    # Only the row with a dest_ip is a connection.
    assert len(out["connections"]) == 1
    assert out["connections"][0]["dest_ip"] == "198.51.100.9"


def test_network_connections_outside_window_excluded(seed_events, make_event):
    seed_events([
        # anchor is the earliest row for the pid (14:00, no dest_ip)
        make_event(timestamp=_ts(14, 0), host="H", event_id=4688,
                   process="cmd.exe", pid=60),
        # connection 2 hours later, beyond a 30-minute window
        make_event(timestamp=_ts(16, 0), host="H", event_id=5156,
                   process="cmd.exe", pid=60, dest_ip="198.51.100.9"),
    ])
    out = get_network_connections({"host": "H", "pid": 60,
                                   "time_window_minutes": 30})
    assert out["connections"] == []


def test_network_connections_rejects_bad_window(temp_db):
    # time_window_minutes is bounded 1..1440 by Pydantic; 0 is invalid.
    with pytest.raises(ValidationError):
        get_network_connections({"host": "H", "pid": 1,
                                 "time_window_minutes": 0})

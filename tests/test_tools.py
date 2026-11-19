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
    ids = seed_events([
        make_event(timestamp=_ts(14, 2, 11), host="WIN11-LAB", event_id=4104,
                   process="powershell.exe", pid=4412, parent_pid=3200,
                   parent_process="winword.exe",
                   command_line="powershell.exe -EncodedCommand SQBFAFgA",
                   user="LAB\\student"),
    ])
    out = get_process_context({"host": "WIN11-LAB", "pid": 4412})
    assert out["found"] is True
    # Identity: SQLite row id vs Windows event number, never the legacy keys.
    assert out["telemetry_id"] == ids[0]
    assert out["source_event_id"] == 4104
    assert "id" not in out and "event_id" not in out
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


def test_process_context_returns_newest_by_ts(seed_events, make_event):
    seed_events([
        make_event(timestamp=_ts(15, 0), host="H", process="later.exe", pid=7),
        make_event(timestamp=_ts(14, 0), host="H", process="earliest.exe",
                   pid=7),
    ])
    out = get_process_context({"host": "H", "pid": 7})
    # Reused PIDs must resolve to the newest matching process instance.
    assert out["process"] == "later.exe"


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
    returned_source_ids = {e["source_event_id"] for e in out["events"]}
    assert returned_source_ids == {2, 3}
    # Identity: SQLite row ids under telemetry_id; no legacy keys exposed.
    assert {e["telemetry_id"] for e in out["events"]} == {2, 3}
    for event in out["events"]:
        assert "id" not in event and "event_id" not in event


def test_related_events_telemetry_id_differs_from_source_event_id(seed_events, make_event):
    # Row 1 has Windows number 2 and row 2 has Windows number 1: the two
    # identities must never be confused.
    ids = seed_events([
        make_event(timestamp=_ts(14, 0), host="H", event_id=2, process="a", pid=1),
        make_event(timestamp=_ts(14, 1), host="H", event_id=1, process="b", pid=2),
    ])
    out = get_related_events({"host": "H", "start_time": _ts(13, 0).isoformat(),
                              "end_time": _ts(15, 0).isoformat()})
    pairs = [(e["telemetry_id"], e["source_event_id"]) for e in out["events"]]
    assert pairs == [(ids[0], 2), (ids[1], 1)]


def test_related_events_filter_by_source_event_ids(seed_events, make_event):
    # The filter matches the Windows source event number, never telemetry.id.
    ids = seed_events([
        make_event(timestamp=_ts(14, 0), host="H", event_id=4104,
                   process="p.exe", pid=1),
        make_event(timestamp=_ts(14, 5), host="H", event_id=5156,
                   process="p.exe", pid=1, dest_ip="203.0.113.42"),
    ])
    out = get_related_events({
        "host": "H",
        "start_time": _ts(13, 0).isoformat(),
        "end_time": _ts(15, 0).isoformat(),
        "source_event_ids": [5156],
    })
    assert out["count"] == 1
    assert out["events"][0]["source_event_id"] == 5156
    assert out["events"][0]["telemetry_id"] == ids[1]


def test_related_events_filter_does_not_match_telemetry_ids(seed_events, make_event):
    ids = seed_events([
        make_event(timestamp=_ts(14, 0), host="H", event_id=4104, process="p", pid=1),
    ])
    out = get_related_events({
        "host": "H", "start_time": _ts(13, 0).isoformat(),
        "end_time": _ts(15, 0).isoformat(),
        "source_event_ids": [ids[0]],          # a SQLite id, not a Windows number
    })
    assert out["count"] == 0


def test_retired_event_ids_argument_fails_instead_of_broadening(seed_events, make_event):
    seed_events([
        make_event(timestamp=_ts(14, 0), host="H", event_id=4104, process="p", pid=1),
        make_event(timestamp=_ts(14, 5), host="H", event_id=5156, process="p", pid=1),
    ])
    # If the old name were silently ignored this would return BOTH rows.
    with pytest.raises(ValidationError):
        get_related_events({
            "host": "H", "start_time": _ts(13, 0).isoformat(),
            "end_time": _ts(15, 0).isoformat(), "event_ids": [5156],
        })


def _related_args(**overrides):
    args = {"host": "H", "start_time": _ts(13, 0).isoformat(),
            "end_time": _ts(15, 0).isoformat()}
    args.update(overrides)
    return args


def test_source_event_ids_empty_list_is_accepted(seed_events, make_event):
    seed_events([make_event(timestamp=_ts(14, 0), host="H", event_id=4104,
                            process="p", pid=1)])
    out = get_related_events(_related_args(source_event_ids=[]))
    assert out["count"] == 1                      # empty list = no filter


@pytest.mark.parametrize("value", [0, 1, 4688, 65535])
def test_source_event_ids_accepts_valid_windows_event_numbers(temp_db, value):
    assert get_related_events(_related_args(source_event_ids=[value]))["count"] == 0


def test_source_event_ids_exactly_100_entries_are_accepted(temp_db):
    out = get_related_events(_related_args(source_event_ids=list(range(100))))
    assert out["count"] == 0


def test_source_event_ids_101_entries_are_rejected_before_any_query(temp_db, monkeypatch):
    import app.tools as tools_module

    def no_query():
        raise AssertionError("the database must not be touched")

    monkeypatch.setattr(tools_module, "connect", no_query)
    with pytest.raises(ValidationError):
        get_related_events(_related_args(source_event_ids=list(range(101))))
    with pytest.raises(ValidationError):          # 101 duplicates: not normalized
        get_related_events(_related_args(source_event_ids=[5] * 101))


@pytest.mark.parametrize("bad", [-1, -100, 65536, 100000, 2**40])
def test_source_event_ids_rejects_out_of_range_numbers(temp_db, bad):
    with pytest.raises(ValidationError):
        get_related_events(_related_args(source_event_ids=[bad]))
    with pytest.raises(ValidationError):          # one bad entry poisons the list
        get_related_events(_related_args(source_event_ids=[1, 2, bad]))


@pytest.mark.parametrize("bad", [True, False, 1.0, 4688.0, 1.5, "1", "4688", "",
                                 None, [1], {"a": 1}, b"1"])
def test_source_event_ids_rejects_non_integer_entries(temp_db, bad):
    with pytest.raises(ValidationError):
        get_related_events(_related_args(source_event_ids=[bad]))


@pytest.mark.parametrize("bad", ["1", 1, 4688, None, {"a": 1}, (1, 2), {1, 2}, True])
def test_source_event_ids_must_be_a_real_list(temp_db, bad):
    with pytest.raises(ValidationError):
        get_related_events(_related_args(source_event_ids=bad))


def test_rejected_source_event_ids_never_run_an_unfiltered_query(seed_events, make_event):
    seed_events([
        make_event(timestamp=_ts(14, 0), host="H", event_id=4104, process="p", pid=1),
        make_event(timestamp=_ts(14, 5), host="H", event_id=5156, process="p", pid=1),
    ])
    for bad in ([True], [1.0], ["4104"], [None], [-1], [65536], list(range(101)),
                "4104"):
        with pytest.raises(ValidationError):
            get_related_events(_related_args(source_event_ids=bad))
    # The retired name also fails instead of silently returning both rows.
    with pytest.raises(ValidationError):
        get_related_events(_related_args(event_ids=[4104]))
    with pytest.raises(ValidationError):
        get_related_events(_related_args(source_event_ids=[4104], event_ids=[4104]))


def test_exported_tool_schema_communicates_the_same_bounds():
    from app.agent import TOOL_SPECS
    spec = {t.name: t for t in TOOL_SPECS}["get_related_events"]
    prop = spec.parameters["properties"]["source_event_ids"]
    assert prop["type"] == "array" and prop["maxItems"] == 100
    assert prop["items"] == {"type": "integer", "minimum": 0, "maximum": 65535}
    assert "event_ids" not in spec.parameters["properties"]
    assert spec.parameters["additionalProperties"] is False


def test_related_events_rejects_unknown_arguments(temp_db):
    with pytest.raises(ValidationError):
        get_related_events({
            "host": "H", "start_time": _ts(13, 0).isoformat(),
            "end_time": _ts(15, 0).isoformat(), "unexpected": True,
        })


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
    ids = seed_events([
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
    # Identity: SQLite row id vs Windows event number, no legacy keys.
    assert out["connections"][0]["telemetry_id"] == ids[0]
    assert out["connections"][0]["source_event_id"] == 5156
    assert "id" not in out["connections"][0]
    assert "event_id" not in out["connections"][0]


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

"""Tool-contract freeze (PM1 Task 9, threat T-18).

PM1 changes persistence, not what the model can see. The three read-only tools and
``initial_row_view`` must return EXACTLY their existing keys for a collector-sourced
row; none of the new persistence columns (provenance, hashes, GUIDs, paths, script
text, network detail, ...) may widen the LLM evidence surface.

Isolated temporary SQLite databases only."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

import pytest

from app import db as db_module
from app.config import settings
from app.evidence import initial_row_view, render_initial_evidence
from app.telemetry.events import CollectorContext, store_events
from app.telemetry.schema import parse_collector_event
from app.telemetry.vocab import Channel
from app.tools import get_network_connections, get_process_context, get_related_events

HOST = "WIN11-LAB"
COLLECTOR = "col_" + "a" * 26
SYSMON = Channel.SYSMON.value
GUID_PROC = "b3d6c0aa-1c2e-4f5a-9d7e-0123456789ab"
GUID_PARENT = "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0"
POWERSHELL_IMAGE = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"

# --- the frozen contract: literal key sets, written out on purpose ---
PROCESS_CONTEXT_KEYS = {"found", "telemetry_id", "source_event_id", "host", "pid", "process",
                        "parent_pid", "parent_process", "command_line", "user", "timestamp"}
RELATED_ENVELOPE_KEYS = {"host", "count", "events"}
RELATED_EVENT_KEYS = {"telemetry_id", "ts", "host", "source_event_id", "event_type", "process",
                      "pid", "command_line", "dest_ip", "dest_port"}
NETWORK_ENVELOPE_KEYS = {"host", "pid", "connections"}
NETWORK_ITEM_KEYS = {"telemetry_id", "ts", "source_event_id", "process", "dest_ip", "dest_port"}
INITIAL_VIEW_KEYS = {"telemetry_id", "source_event_id", "ts", "host", "event_type", "process", "pid",
                     "parent_pid", "parent_process", "command_line", "user", "dest_ip", "dest_port"}

# Values that exist only on collector rows and must never reach a tool result.
LEAK_MARKERS = (COLLECTOR, GUID_PROC, GUID_PARENT, "collector", Channel.SYSMON.value,
                "event_sha256", "received_ts", "ingest_", "image_path", "hash_sha256", "SECRET-HASH")


def collector_events():
    base = dict(host=HOST, channel=SYSMON)
    return [
        parse_collector_event(dict(
            base, ts="2026-11-10T14:02:11.250000Z", source_event_id=1, event_type="process",
            source_record_id=1001, image_path=POWERSHELL_IMAGE, pid=4412, process_guid=GUID_PROC,
            parent_pid=700, parent_image_path="C:\\Windows\\explorer.exe",
            parent_process_guid=GUID_PARENT, command_line="powershell.exe -enc AAAA",
            user="LAB\\student", sha256="a" * 64, provider="Microsoft-Windows-Sysmon")),
        parse_collector_event(dict(
            base, ts="2026-11-10T14:02:20.000000Z", source_event_id=3, event_type="network",
            source_record_id=1002, image_path=POWERSHELL_IMAGE, pid=4412, process_guid=GUID_PROC,
            direction="outbound", protocol="tcp", src_ip="10.0.0.5", src_port=51515,
            dest_ip="203.0.113.42", dest_port=443, user="LAB\\student")),
    ]


@pytest.fixture
def collector_rows(temp_db):
    conn = sqlite3.connect(str(settings.db_path), isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("INSERT INTO collectors (collector_id, display_name, host_label, host_key, status, "
                 "created_ts) VALUES (?,?,?,?,?,?)",
                 (COLLECTOR, "c", HOST, HOST.lower(), "active", "2026-11-10T14:00:00Z"))
    conn.execute("BEGIN IMMEDIATE")
    store_events(conn, CollectorContext(COLLECTOR, "2026-11-10T14:05:00Z", 1), collector_events())
    conn.execute("COMMIT")
    ids = [r[0] for r in conn.execute("SELECT id FROM telemetry ORDER BY id")]
    conn.close()
    return ids


def test_fixture_rows_really_are_collector_sourced_and_carry_the_new_columns(collector_rows):
    rows = db_module.get_events_by_ids(collector_rows)
    assert len(rows) == 2
    assert {r["ingest_source"] for r in rows} == {"collector"}
    first = rows[0]
    assert first["process_guid"] == GUID_PROC and first["collector_id"] == COLLECTOR
    assert first["channel"] == SYSMON and first["hash_sha256"] == "a" * 64
    assert first["image_path"] == POWERSHELL_IMAGE and first["event_sha256"]


def test_get_process_context_returns_exactly_the_existing_keys(collector_rows):
    out = get_process_context({"host": HOST, "pid": 4412})
    assert set(out) == PROCESS_CONTEXT_KEYS
    assert out["found"] is True and out["process"] == "powershell.exe"
    assert out["command_line"] == "powershell.exe -enc AAAA" and out["user"] == "LAB\\student"
    assert out["parent_pid"] == 700 and out["parent_process"] == "explorer.exe"
    assert out["source_event_id"] == 1 and out["timestamp"] == "2026-11-10T14:02:11.250000+00:00"


def test_get_related_events_returns_exactly_the_existing_keys(collector_rows):
    out = get_related_events({"host": HOST,
                              "start_time": datetime(2026, 11, 10, 14, 0, tzinfo=timezone.utc),
                              "end_time": datetime(2026, 11, 10, 15, 0, tzinfo=timezone.utc)})
    assert set(out) == RELATED_ENVELOPE_KEYS and out["count"] == 2
    for item in out["events"]:
        assert set(item) == RELATED_EVENT_KEYS
    assert [e["source_event_id"] for e in out["events"]] == [1, 3]
    filtered = get_related_events({"host": HOST, "source_event_ids": [3],
                                   "start_time": datetime(2026, 11, 10, 14, 0, tzinfo=timezone.utc),
                                   "end_time": datetime(2026, 11, 10, 15, 0, tzinfo=timezone.utc)})
    assert filtered["count"] == 1 and set(filtered["events"][0]) == RELATED_EVENT_KEYS


def test_get_network_connections_returns_exactly_the_existing_keys(collector_rows):
    out = get_network_connections({"host": HOST, "pid": 4412})
    assert set(out) == NETWORK_ENVELOPE_KEYS and len(out["connections"]) == 1
    item = out["connections"][0]
    assert set(item) == NETWORK_ITEM_KEYS
    assert (item["dest_ip"], item["dest_port"], item["process"]) == ("203.0.113.42", 443, "powershell.exe")


def test_initial_row_view_returns_exactly_the_existing_keys(collector_rows):
    for row in db_module.get_events_by_ids(collector_rows):
        view = initial_row_view(row)
        assert set(view) == INITIAL_VIEW_KEYS
    first = initial_row_view(db_module.get_events_by_ids(collector_rows)[0])
    assert first["telemetry_id"] == collector_rows[0] and first["user"] == "LAB\\student"


def test_no_collector_only_value_reaches_any_tool_or_evidence_output(collector_rows):
    rows = db_module.get_events_by_ids(collector_rows)
    window = {"start_time": datetime(2026, 11, 10, 14, 0, tzinfo=timezone.utc),
              "end_time": datetime(2026, 11, 10, 15, 0, tzinfo=timezone.utc)}
    outputs = [get_process_context({"host": HOST, "pid": 4412}),
               get_related_events({"host": HOST, **window}),
               get_network_connections({"host": HOST, "pid": 4412}),
               [initial_row_view(r) for r in rows],
               render_initial_evidence(rows).text if hasattr(render_initial_evidence(rows), "text") else
               str(render_initial_evidence(rows))]
    blob = json.dumps(outputs, default=str)
    for marker in LEAK_MARKERS:
        assert marker not in blob, marker


def test_a_collector_row_and_an_equivalent_upload_row_have_identical_tool_shapes(collector_rows):
    """The frozen shape does not depend on where the row came from."""
    db_module.insert_events([
        {"timestamp": datetime(2026, 11, 10, 14, 2, 11, 250000, tzinfo=timezone.utc), "host": "UPLOAD-LAB",
         "event_id": 1, "event_type": "process", "process": "powershell.exe", "pid": 4412,
         "parent_pid": 700, "parent_process": "explorer.exe",
         "command_line": "powershell.exe -enc AAAA", "user": "LAB\\student"},
        {"timestamp": datetime(2026, 11, 10, 14, 2, 20, tzinfo=timezone.utc), "host": "UPLOAD-LAB",
         "event_id": 3, "event_type": "network", "process": "powershell.exe", "pid": 4412,
         "dest_ip": "203.0.113.42", "dest_port": 443, "user": "LAB\\student"}])
    for tool, args in ((get_process_context, {"pid": 4412}), (get_network_connections, {"pid": 4412})):
        collector_out = tool({"host": HOST, **args})
        upload_out = tool({"host": "UPLOAD-LAB", **args})
        assert collector_out.keys() == upload_out.keys()
    c = get_network_connections({"host": HOST, "pid": 4412})["connections"][0]
    u = get_network_connections({"host": "UPLOAD-LAB", "pid": 4412})["connections"][0]
    assert c.keys() == u.keys()


def test_tool_registry_is_still_exactly_the_three_read_only_tools():
    from app.tools import TOOL_IMPLS
    assert sorted(TOOL_IMPLS) == ["get_network_connections", "get_process_context",
                                  "get_related_events"]


def test_tool_and_evidence_sources_do_not_mention_the_new_columns():
    """A static guard: nobody quietly started selecting a new column in the tool layer."""
    import pathlib
    root = pathlib.Path(__file__).resolve().parent.parent / "app"
    new_columns = ("process_guid", "collector_id", "event_sha256", "hash_sha256", "image_path",
                   "script_text", "ingest_source", "source_record_id", "channel", "registry_key")
    for name in ("tools.py", "evidence.py", "agent.py"):
        source = (root / name).read_text(encoding="utf-8")
        for column in new_columns:
            assert column not in source, (name, column)

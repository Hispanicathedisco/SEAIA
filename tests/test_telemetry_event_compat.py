"""Task 2: the analyst-upload model keeps working and gains the new optional fields."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from app import db as db_module
from app.detection import detect
from app.evidence import initial_row_view
from app.models import TelemetryEvent
from app.telemetry import schema as sc
from app.telemetry.vocab import SERVER_OWNED_FIELDS

SAMPLE = Path(__file__).resolve().parent.parent / "sample_telemetry.json"
LEGACY_FIELDS = ["timestamp", "host", "event_id", "event_type", "process", "pid", "parent_pid",
                 "parent_process", "command_line", "user", "dest_ip", "dest_port"]


def sample_events():
    return json.loads(SAMPLE.read_text(encoding="utf-8"))


def legacy(**overrides):
    event = {"timestamp": "2026-11-10T14:00:00Z", "host": "WIN11-LAB", "event_id": 4688}
    event.update(overrides)
    return event


def test_field_set_is_the_legacy_fields_plus_the_documented_extension():
    fields = list(TelemetryEvent.model_fields)
    assert fields[:len(LEGACY_FIELDS)] == LEGACY_FIELDS
    assert fields[len(LEGACY_FIELDS):] == list(sc.UPLOAD_EXTENSION_FIELDS)
    assert "ts" not in fields and "source_event_id" not in fields
    assert not set(fields) & SERVER_OWNED_FIELDS


def test_sample_telemetry_still_validates_exactly_as_before():
    parsed = [TelemetryEvent.model_validate(e) for e in sample_events()]
    assert len(parsed) == 5
    first = parsed[0].model_dump()
    assert first["host"] == "WIN11-LAB" and first["event_id"] == 4688 and first["pid"] == 2000
    assert first["user"] == "LAB\\student" and first["dest_ip"] is None
    for event in parsed:
        dumped = event.model_dump()
        assert all(dumped[name] is None for name in sc.UPLOAD_EXTENSION_FIELDS)


def test_existing_upload_semantics_are_unchanged():
    event = TelemetryEvent.model_validate(legacy())
    assert event.event_type == "process" and event.command_line == "" and event.pid is None
    for bad in (dict(host=""), dict(host="h" * 129), dict(pid=-1), dict(pid=10_000_001),
                dict(dest_port=65_536), dict(command_line="x" * 8193), dict(event_id="abc")):
        with pytest.raises(ValidationError):
            TelemetryEvent.model_validate(legacy(**bad))
    assert TelemetryEvent.model_validate(legacy(pid=10_000_000, dest_port=65_535)).pid == 10_000_000
    assert TelemetryEvent.model_validate(legacy(dest_ip="not-an-ip")).dest_ip == "not-an-ip"   # still lenient


def test_naive_upload_timestamps_remain_accepted():
    event = TelemetryEvent.model_validate(legacy(timestamp="2026-11-10T14:00:00"))
    assert event.timestamp.tzinfo is None
    aware = TelemetryEvent.model_validate(legacy(timestamp="2026-11-10T14:00:00+02:00"))
    assert aware.timestamp.utcoffset().total_seconds() == 7200


def test_unknown_upload_keys_are_ignored_for_compatibility():
    event = TelemetryEvent.model_validate(legacy(totally_unknown="x", another={"a": 1}))
    dumped = event.model_dump()
    assert "totally_unknown" not in dumped and "another" not in dumped


@pytest.mark.parametrize("name", sorted(SERVER_OWNED_FIELDS))
def test_uploaders_cannot_assign_server_owned_fields(name):
    # Rejected outright (R-SCH-3), not silently dropped - whatever the value.
    for value in ("attacker-value", 1, None, ""):
        with pytest.raises(ValidationError) as info:
            TelemetryEvent.model_validate(legacy(**{name: value}))
        assert info.value.errors(include_input=False)[0]["type"] == "server_owned_field"
    assert name not in TelemetryEvent.model_fields


def test_ordinary_unknown_keys_are_still_ignored_next_to_the_server_owned_check():
    event = TelemetryEvent.model_validate(legacy(totally_unknown="x", collector_idx="near-miss",
                                                 Collector_Id="case-differs"))
    dumped = event.model_dump()
    assert not {"totally_unknown", "collector_idx", "Collector_Id"} & set(dumped)


def test_server_owned_check_does_not_affect_non_dict_input_errors():
    for bad in (None, [], "x", 5):
        with pytest.raises(ValidationError):
            TelemetryEvent.model_validate(bad)


def test_new_optional_fields_are_accepted_normalized_and_bounded():
    event = TelemetryEvent.model_validate(legacy(
        process_guid="{B3D6C0AA-1C2E-4F5A-9D7E-0123456789AB}", src_ip="2001:DB8:0:0:0:0:0:1",
        sha256="AB" * 32, image_path=r"C:\Windows\System32\cmd.exe", channel="Security",
        source_record_id=7, direction="inbound", logon_type=3, script_text_truncated=False))
    assert event.process_guid == "b3d6c0aa-1c2e-4f5a-9d7e-0123456789ab"
    assert event.src_ip == "2001:db8::1" and event.sha256 == "ab" * 32
    for bad in (dict(process_guid="nope"), dict(src_ip="999.1.1.1"), dict(sha256="zz"),
                dict(channel="Other"), dict(direction="sideways"), dict(logon_type=21),
                dict(source_record_id=-1), dict(image_path="x" * 2049),
                dict(script_text_truncated=1)):
        with pytest.raises(ValidationError):
            TelemetryEvent.model_validate(legacy(**bad))


# --------- the new fields do not reach storage, detection, or the LLM views -----

def test_upload_flow_is_unchanged_for_the_sample_file(temp_db):
    validated = [TelemetryEvent.model_validate(e) for e in sample_events()]
    ids = db_module.insert_events([e.model_dump() for e in validated])
    rows = db_module.get_events_by_ids(ids)
    assert len(rows) == 5
    original = {"id", "ts", "host", "event_id", "event_type", "process", "pid", "parent_pid",
                "parent_process", "command_line", "username", "dest_ip", "dest_port"}
    columns = set(rows[0])
    # Migration 0003 adds columns. An upload fills only its provenance trio
    # (ingest_source, ts_epoch_us, ts_zone); every collector-only column stays NULL.
    assert original <= columns
    provenance = {"ingest_source", "ts_epoch_us", "ts_zone"}
    for row in rows:
        assert row["ingest_source"] == "upload"
        assert row["ts_zone"] in ("aware", "naive")
        assert (row["ts_epoch_us"] is not None) == (row["ts_zone"] == "aware")
        assert all(row[name] is None for name in columns - original - provenance)
    rules = sorted(i["rule"] for i in detect(rows))
    assert rules == ["R1_encoded_powershell", "R2_suspicious_process_outbound",
                     "R2_suspicious_process_outbound"]


def test_model_visible_row_view_is_unchanged():
    assert sorted(initial_row_view({})) == sorted([
        "telemetry_id", "source_event_id", "ts", "host", "event_type", "process", "pid",
        "parent_pid", "parent_process", "command_line", "user", "dest_ip", "dest_port"])


def test_new_upload_fields_are_not_persisted_yet(temp_db):
    event = TelemetryEvent.model_validate(legacy(process_guid="b3d6c0aa-1c2e-4f5a-9d7e-0123456789ab",
                                                 process="a.exe", pid=5))
    ids = db_module.insert_events([event.model_dump()])
    row = db_module.get_events_by_ids(ids)[0]
    # The column now exists (migration 0003) but upload ingestion still does not populate it.
    assert row["process_guid"] is None and row["process"] == "a.exe" and row["pid"] == 5


def test_models_module_still_has_no_network_or_framework_imports():
    source = (Path(__file__).resolve().parent.parent / "app" / "models.py").read_text(encoding="utf-8")
    for forbidden in ("fastapi", "starlette", "openai", "import socket", "httpx", "requests"):
        assert forbidden not in source

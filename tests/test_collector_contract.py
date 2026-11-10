"""Collector contract and example configuration (PM1 Task 19A; SI-5, SI-12, SI-13, SI-14).

The contract file is GENERATED from the server's own ``contract_document()`` / ``contract_fields()``; these
tests compare against the server's field specs and never keep a second set of limits. Pure files, no network."""
from __future__ import annotations

import json
import pathlib
import re
import shutil
import subprocess
from urllib.parse import urlsplit

import pytest

from app.config import (COLLECTOR_BATCH_BYTES_RANGE, COLLECTOR_BATCH_EVENTS_RANGE, DEFAULT_COLLECTOR_BATCH_BYTES,
                        DEFAULT_COLLECTOR_BATCH_EVENTS)
from app.telemetry import schema
from app.telemetry.vocab import Channel

ROOT = pathlib.Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "collector" / "contract" / "event-contract-v1.json"
CONFIG = ROOT / "collector" / "config" / "collector.example.json"
CONTRACT_TEXT = CONTRACT.read_text(encoding="utf-8")
CONFIG_TEXT = CONFIG.read_text(encoding="utf-8")
CONTRACT_DOC = json.loads(CONTRACT_TEXT)
CONFIG_DOC = json.loads(CONFIG_TEXT)
FIELD_KEYS = {"name", "kind", "required", "low", "high", "max_chars", "length", "pattern", "min_chars",
              "ws_controls", "values"}
MIB = 1024 * 1024


def no_nan(token):
    raise AssertionError(f"non-finite number {token}")


# ================================== contract ====================================

def test_the_contract_equals_the_servers_contract_document_exactly():
    assert CONTRACT_DOC == schema.contract_document()
    assert CONTRACT_DOC["fields"] == schema.contract_fields()


def test_every_field_matches_the_servers_field_specs_including_bounds():
    specs = {spec.name: spec for spec in schema.FIELD_SPECS}
    names = [item["name"] for item in CONTRACT_DOC["fields"]]
    assert names == [spec.name for spec in schema.FIELD_SPECS]          # same fields, same order, none unknown
    assert len(names) == len(set(names))
    for item in CONTRACT_DOC["fields"]:
        spec = specs[item["name"]]
        assert set(item) <= FIELD_KEYS and {"name", "kind", "required"} <= set(item), item
        assert item["kind"] == spec.kind and item["required"] is spec.required
        for key in ("low", "high", "max_chars", "length", "pattern"):
            assert item.get(key) == getattr(spec, key), (item["name"], key)
            assert (key in item) is (getattr(spec, key) is not None), (item["name"], key)
        if spec.values is not None:
            assert item["values"] == list(spec.values)
        else:
            assert "values" not in item


def test_bounded_kinds_always_carry_a_bound():
    for item in CONTRACT_DOC["fields"]:
        if item["kind"] in ("text", "basename"):
            assert item["max_chars"] > 0 and item["min_chars"] >= 0 and isinstance(item["ws_controls"], bool)
        if item["kind"] == "int":
            assert item["low"] <= item["high"]


def test_the_document_level_fields_are_the_servers():
    assert set(CONTRACT_DOC) == {"schema_version", "max_event_canonical_bytes", "server_owned_fields",
                                 "rejection_codes", "fields"}
    assert CONTRACT_DOC["schema_version"] == schema.SCHEMA_VERSION == 1
    assert CONTRACT_DOC["max_event_canonical_bytes"] == schema.MAX_EVENT_CANONICAL_BYTES == 32 * 1024
    assert CONTRACT_DOC["server_owned_fields"] == sorted(schema.SERVER_OWNED_FIELDS)
    assert not {item["name"] for item in CONTRACT_DOC["fields"]} & set(CONTRACT_DOC["server_owned_fields"])


def test_the_file_is_deterministic_canonical_json():
    regenerated = schema.canonical_json_text(schema.contract_document()) + "\n"
    assert CONTRACT_TEXT == regenerated == schema.canonical_json_text(schema.contract_document()) + "\n"
    assert CONTRACT_TEXT.endswith("}\n") and CONTRACT_TEXT.count("\n") == 1 and "\r" not in CONTRACT_TEXT
    assert CONTRACT_TEXT == json.dumps(CONTRACT_DOC, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    json.loads(CONTRACT_TEXT, parse_constant=no_nan)
    assert not CONTRACT_TEXT.startswith("\ufeff") and "\x00" not in CONTRACT_TEXT


def test_the_contract_has_no_duplicate_keys_anywhere():
    def reject(pairs):
        keys = [k for k, _ in pairs]
        assert len(keys) == len(set(keys)), keys
        return dict(pairs)

    json.loads(CONTRACT_TEXT, object_pairs_hook=reject)
    json.loads(CONFIG_TEXT, object_pairs_hook=reject)


def test_the_contract_carries_no_collector_side_limits_of_its_own():
    # one shared set: the file adds nothing beyond what the server document generates
    assert set(json.loads(CONTRACT_TEXT)) == set(schema.contract_document())
    assert "TODO" not in CONTRACT_TEXT and "handwritten" not in CONTRACT_TEXT


def test_contract_channels_are_the_supported_windows_sources():
    channel_field = next(i for i in CONTRACT_DOC["fields"] if i["name"] == "channel")
    assert sorted(channel_field["values"]) == sorted(c.value for c in Channel)


# ============================ example configuration ============================

ALLOWED_KEYS = {"schema_version", "server_url", "channels", "collect_script_text", "poll_interval_seconds",
                "heartbeat_interval_seconds", "page_max_records", "page_max_bytes", "batch_max_events",
                "batch_max_bytes", "queue_max_files", "queue_max_bytes", "queue_max_age_days",
                "dead_letter_max_bytes", "dead_letter_keep_files", "log_max_bytes", "log_keep_files"}


def walk_strings(value, path=""):
    if isinstance(value, dict):
        for key, item in value.items():
            yield path + "/" + key + "#key", key
            yield from walk_strings(item, path + "/" + key)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from walk_strings(item, f"{path}[{index}]")
    elif isinstance(value, str):
        yield path, value


def test_the_example_config_has_exactly_the_known_keys():
    assert set(CONFIG_DOC) == ALLOWED_KEYS and CONFIG_DOC["schema_version"] == 1
    assert CONFIG_TEXT.endswith("}\n") and "\r" not in CONFIG_TEXT
    json.loads(CONFIG_TEXT, parse_constant=no_nan)


def test_the_example_config_holds_no_secrets_or_credential_shaped_values():
    banned_key_parts = ("token", "secret", "password", "passwd", "credential", "apikey", "api_key", "bearer",
                        "enroll", "code", "auth", "private", "cert", "thumbprint", "dpapi")
    credential_res = [re.compile(schema._TOKEN_RE), re.compile(schema._COLLECTOR_ID_RE), re.compile(r"\bBearer\b", re.I),
                      re.compile(r"[A-Za-z0-9_\-+/=]{32,}"), re.compile(r"-----BEGIN"), re.compile(r"^[A-Za-z0-9+/]{20,}={0,2}$"),
                      re.compile(r"[a-z2-7]{32}")]
    for path, text in walk_strings(CONFIG_DOC):
        if path.endswith("#key"):
            assert not any(part in text.lower() for part in banned_key_parts), text
        elif text not in {c.value for c in Channel}:                 # the allowlisted channel names are not secrets
            for pattern in credential_res:
                assert not pattern.search(text), (path, text)
    for needle in ("col_", "password", "secret", "Bearer", "user:", "@", "token"):
        assert needle not in CONFIG_TEXT, needle


def test_the_server_url_is_https_only_with_no_embedded_credentials():
    parts = urlsplit(CONFIG_DOC["server_url"])
    assert parts.scheme == "https" and parts.hostname and not parts.username and not parts.password
    assert not parts.query and not parts.fragment and parts.path in ("", "/")
    assert "http://" not in CONFIG_TEXT.lower()
    assert parts.hostname.endswith(".example.org")                      # a reserved documentation domain
    assert "localhost" not in CONFIG_TEXT and "127." not in CONFIG_TEXT


def test_script_text_collection_is_opt_in_and_disabled_by_default():
    assert CONFIG_DOC["collect_script_text"] is False
    assert [k for k in CONFIG_DOC if "script" in k] == ["collect_script_text"]


def test_channels_are_an_explicit_allowlist_of_supported_sources():
    channels = CONFIG_DOC["channels"]
    assert isinstance(channels, list) and channels and len(channels) == len(set(channels))
    assert sorted(channels) == sorted(c.value for c in Channel)
    assert all(isinstance(c, str) for c in channels)
    assert "*" not in CONFIG_TEXT


def test_numeric_limits_are_bounded_and_conservative():
    numbers = {k: v for k, v in CONFIG_DOC.items() if k not in ("schema_version",) and not isinstance(v, (str, list, bool))}
    assert set(numbers) == ALLOWED_KEYS - {"schema_version", "server_url", "channels", "collect_script_text"}
    for key, value in numbers.items():
        assert type(value) is int and value > 0, key
    low_e, high_e = COLLECTOR_BATCH_EVENTS_RANGE
    low_b, high_b = COLLECTOR_BATCH_BYTES_RANGE
    assert low_e <= CONFIG_DOC["batch_max_events"] <= DEFAULT_COLLECTOR_BATCH_EVENTS <= high_e
    assert low_b <= CONFIG_DOC["batch_max_bytes"] <= DEFAULT_COLLECTOR_BATCH_BYTES <= high_b
    assert CONFIG_DOC["page_max_records"] <= 200 and CONFIG_DOC["page_max_bytes"] <= 8 * MIB
    assert CONFIG_DOC["poll_interval_seconds"] >= 10 and CONFIG_DOC["heartbeat_interval_seconds"] >= 30
    assert CONFIG_DOC["poll_interval_seconds"] <= 300 and CONFIG_DOC["heartbeat_interval_seconds"] <= 600
    assert CONFIG_DOC["queue_max_files"] <= 200 and CONFIG_DOC["queue_max_bytes"] <= 64 * MIB
    assert CONFIG_DOC["queue_max_age_days"] <= 7
    assert CONFIG_DOC["queue_max_bytes"] >= CONFIG_DOC["batch_max_bytes"]
    assert CONFIG_DOC["dead_letter_max_bytes"] <= MIB and CONFIG_DOC["dead_letter_keep_files"] <= 5
    assert CONFIG_DOC["log_max_bytes"] <= 16 * MIB and CONFIG_DOC["log_keep_files"] <= 10


def test_the_example_config_carries_no_commands_or_server_controlled_instructions():
    for part in ("command", "exec", "script_path", "shell", "rule", "instruction", "invoke", "url_list", "update",
                 "remote", "download", "powershell"):
        assert not [k for k in CONFIG_DOC if part in k.lower()], part
    for path, text in walk_strings(CONFIG_DOC):
        if not path.endswith("#key"):
            assert not re.search(r"[;|&`$<>]|\.ps1|\.exe|\.bat|\.cmd|-enc|Invoke-", text), (path, text)


def test_the_example_config_names_no_runtime_paths():
    assert not re.search(r"[A-Za-z]:\\|%ProgramData%|/etc/|/var/", CONFIG_TEXT)


# ================================ .gitignore ===================================

GITIGNORE = (ROOT / ".gitignore").read_text(encoding="utf-8")
SHOULD_BE_IGNORED = [
    "collector/config/collector.json", "collector/config/site.local.json", "collector/data/token.dat",
    "collector/data/queue/0001-batch-0000000001.batch", "collector/data/state/checkpoint.json",
    "collector/data/acks/batch-0000000001.json", "collector/data/deadletter/deadletter.jsonl",
    "collector/data/quarantine/bad.batch", "collector/data/tmp/partial.tmp", "collector/data/lock",
    "collector/logs/collector.log", "collector/token.dat", "collector/config/token.dat",
]
MUST_STAY_TRACKED = [
    "collector/contract/event-contract-v1.json", "collector/config/collector.example.json",
    "collector/fixtures/events/sysmon-1-process.xml", "collector/fixtures/events/powershell-4104-block.xml",
    "collector/fixtures/expected/sysmon-1-process.json", "collector/fixtures/expected/rejected-oversized.json",
    "collector/fixtures/expected/zero-event-batch.json", "collector/fixtures/expected/deadletter-example.json",
    "collector/src/SeaiaCollector/SeaiaCollector.psd1", "collector/src/SeaiaCollector/Private/Convert-Sysmon.ps1",
    "collector/src/SeaiaCollector/Public/Start-SeaiaCollector.ps1", "collector/tests/Convert.Tests.ps1",
    "tests/test_collector_contract.py", "tests/test_collector_static_lint.py", "collector/README.md",
    "collector/fixtures/queue/page-example.json", "collector/contract/event-contract-v2.json",
]


def ignored(paths):
    done = subprocess.run(["git", "check-ignore", "--no-index", "--stdin"], input="\n".join(paths), cwd=str(ROOT),
                          capture_output=True, text=True, timeout=60)
    assert done.returncode in (0, 1), done.stderr
    return set(done.stdout.split())


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not available")
def test_runtime_artifacts_are_ignored_and_source_contract_fixtures_and_tests_are_not():
    hidden = ignored(SHOULD_BE_IGNORED + MUST_STAY_TRACKED)
    assert set(SHOULD_BE_IGNORED) <= hidden, sorted(set(SHOULD_BE_IGNORED) - hidden)
    assert not hidden & set(MUST_STAY_TRACKED), sorted(hidden & set(MUST_STAY_TRACKED))


def test_the_collector_ignore_rules_are_scoped_to_runtime_locations_only():
    block = GITIGNORE.split("# Collector runtime (PM1)")[1].split("# Logs and temporary files")[0]
    rules = [line.strip() for line in block.splitlines()[1:] if line.strip() and not line.startswith("#")]
    assert rules == ["collector/config/collector.json", "collector/config/*.local.json", "collector/**/token.dat",
                     "collector/data/", "collector/logs/"]
    for rule in rules:
        assert rule.startswith("collector/") and not rule.startswith("!")
        assert not any(part in rule for part in ("fixtures", "contract", "src", "tests", "example"))


# ===================== Task 19B: synthetic event fixtures and expected events =====================

import sqlite3                                                             # noqa: E402
import xml.etree.ElementTree as ET                                          # noqa: E402
from ipaddress import ip_address, ip_network                                # noqa: E402

from app.config import settings                                             # noqa: E402
from app.telemetry.ingest import ingest_batch                               # noqa: E402
from tests.test_telemetry_ingest import NOW, add_collector, body, who       # noqa: E402

EVENTS_DIR = ROOT / "collector" / "fixtures" / "events"
EXPECTED_DIR = ROOT / "collector" / "fixtures" / "expected"
SYSMON_CH, PS_CH, SEC_CH = (Channel.SYSMON.value, Channel.POWERSHELL.value, Channel.SECURITY.value)
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
CONTRACT_NAMES = {item["name"] for item in CONTRACT_DOC["fields"]}

# Design 4.4 (the source/event matrix): (channel, event number) -> event_type.
DESIGN_4_4 = {
    (SYSMON_CH, 1): "process", (SYSMON_CH, 3): "network", (SYSMON_CH, 22): "dns", (SYSMON_CH, 11): "file",
    (SYSMON_CH, 12): "registry", (SYSMON_CH, 13): "registry", (SYSMON_CH, 14): "registry",
    (SYSMON_CH, 10): "process_access", (SYSMON_CH, 8): "remote_thread", (SYSMON_CH, 25): "process_tamper",
    (SYSMON_CH, 4): "sysmon_state", (SYSMON_CH, 16): "sysmon_state", (SYSMON_CH, 255): "sysmon_state",
    (PS_CH, 4104): "powershell",
    (SEC_CH, 4624): "authentication", (SEC_CH, 4625): "authentication", (SEC_CH, 4648): "authentication",
    (SEC_CH, 4688): "process", (SEC_CH, 1102): "log_cleared",
}
EVIDENCE_FIELDS = ("image_path", "parent_image_path", "target_image_path", "command_line", "file_path",
                   "registry_key", "registry_value", "dns_query", "dns_result", "script_path")


def stems(directory, suffix):
    return sorted(p.name[: -len(suffix)] for p in directory.iterdir() if p.is_file())


def load_xml(stem):
    return ET.fromstring((EVENTS_DIR / f"{stem}.xml").read_text(encoding="utf-8"))


def load_expected(stem):
    return json.loads((EXPECTED_DIR / f"{stem}.json").read_text(encoding="utf-8"))


ALL_STEMS = stems(EVENTS_DIR, ".xml")
# Task 19C categories are encoded in the stem prefix. REJECTED_* fixtures have NO expected event, only a
# rejection result; everything else has exactly one expected normalized event.
REJECTED_PREFIXES = ("hostile-xml-", "hostile-field-", "boundary-over-", "page-oversized-")
SPECIAL_PREFIXES = REJECTED_PREFIXES + ("hostile-inert-", "boundary-ok-", "script-")
STEMS = [s for s in ALL_STEMS if not s.startswith(SPECIAL_PREFIXES)]        # the design 4.4 matrix (Task 19B)
EVENT_STEMS = [s for s in ALL_STEMS if not s.startswith(REJECTED_PREFIXES)]  # fixtures that yield an event
REJECTED_STEMS = [s for s in ALL_STEMS if s.startswith(REJECTED_PREFIXES)]
OPTIN_STEMS = [s for s in ALL_STEMS if s.startswith("script-")]              # each has a second, opt-in expectation


def expected_stems():
    return sorted(p.name[: -len(".json")] for p in EXPECTED_DIR.iterdir()
                  if p.is_file() and not p.name.endswith(".optin.json"))


def xml_facts(stem):
    root = load_xml(stem)
    system = root.find("e:System", NS)
    return {
        "event_id": int(system.find("e:EventID", NS).text),
        "channel": system.find("e:Channel", NS).text,
        "computer": system.find("e:Computer", NS).text,
        "record": int(system.find("e:EventRecordID", NS).text),
        "provider": system.find("e:Provider", NS).get("Name"),
        "time": system.find("e:TimeCreated", NS).get("SystemTime"),
        "texts": {el.text for el in root.iter() if el.text},
    }


def test_there_is_one_xml_fixture_per_expected_json_and_no_strays():
    assert STEMS and len(STEMS) == len(set(STEMS))
    assert all(p.suffix == ".xml" for p in EVENTS_DIR.iterdir() if p.is_file())
    assert all(p.suffix == ".json" for p in EXPECTED_DIR.iterdir() if p.is_file())
    assert expected_stems() == ALL_STEMS
    assert sorted(p.name[: -len(".optin.json")] for p in EXPECTED_DIR.glob("*.optin.json")) == OPTIN_STEMS
    assert not [p for p in EVENTS_DIR.iterdir() if p.is_dir()] and not [p for p in EXPECTED_DIR.iterdir() if p.is_dir()]


def test_the_fixture_set_covers_every_source_event_combination_in_design_4_4():
    covered = {(xml_facts(s)["channel"], xml_facts(s)["event_id"]) for s in STEMS}
    assert covered == set(DESIGN_4_4), sorted(set(DESIGN_4_4) ^ covered)
    mapped = {(load_expected(s)["channel"], load_expected(s)["source_event_id"]): load_expected(s)["event_type"]
              for s in STEMS}
    assert mapped == DESIGN_4_4


def test_the_fixture_set_is_minimal_one_per_combination_plus_the_justified_variants():
    per_combo = {}
    for stem in STEMS:
        facts = xml_facts(stem)
        per_combo.setdefault((facts["channel"], facts["event_id"]), []).append(stem)
    extras = {combo: names for combo, names in per_combo.items() if len(names) > 1}
    assert set(extras) == {(SYSMON_CH, 1), (SYSMON_CH, 4), (SYSMON_CH, 3)}      # older schema / stopped / inbound
    assert len(STEMS) == len(DESIGN_4_4) + 3


def test_inbound_network_follows_the_design_note_remote_peer_in_src_and_no_dest_ip():
    inbound = load_expected("sysmon-03-network-inbound")
    assert inbound["direction"] == "inbound" and "dest_ip" not in inbound
    assert inbound["src_ip"] == "203.0.113.25" and inbound["dest_port"] == 3389
    assert load_expected("sysmon-03-network-outbound")["direction"] == "outbound"


def test_the_older_sysmon_schema_fixture_differs_only_where_field_placement_differs():
    new, old = load_expected("sysmon-01-process"), load_expected("sysmon-01-process-schema4")
    system = next(element for element in load_xml("sysmon-01-process-schema4").iter()
                  if element.tag.endswith("}System"))
    version = next(element for element in system if element.tag.endswith("}Version"))
    assert version.text == "4"
    assert {"parent_process_guid", "imphash"} <= set(new) and not {"parent_process_guid", "imphash"} & set(old)
    old_names = {el.get("Name") for el in load_xml("sysmon-01-process-schema4").iter() if el.get("Name")}
    assert "ParentProcessGuid" not in old_names and "ParentUser" not in old_names


@pytest.mark.parametrize("stem", EVENT_STEMS)
def test_expected_json_is_canonical_contract_only_and_free_of_server_owned_fields(stem):
    text = (EXPECTED_DIR / f"{stem}.json").read_text(encoding="utf-8")
    obj = json.loads(text, parse_constant=no_nan)
    assert text == schema.canonical_json_text(obj) + "\n" and "\r" not in text
    assert isinstance(obj, dict) and set(obj) <= CONTRACT_NAMES, sorted(set(obj) - CONTRACT_NAMES)
    required = {i["name"] for i in CONTRACT_DOC["fields"] if i["required"]}
    assert required <= set(obj)
    assert not set(obj) & set(CONTRACT_DOC["server_owned_fields"])
    assert None not in obj.values() and not [v for v in obj.values() if isinstance(v, (dict, list))]
    assert "script_text" not in obj and "script_text_truncated" not in obj          # script text is opt-in


@pytest.mark.parametrize("stem", EVENT_STEMS)
def test_every_expected_event_validates_through_the_real_collector_event_model(stem):
    parsed = schema.parse_collector_event(load_expected(stem))
    assert parsed.canonical_bytes <= schema.MAX_EVENT_CANONICAL_BYTES
    assert parsed.event.source_event_id == xml_facts(stem)["event_id"]


@pytest.mark.parametrize("stem", EVENT_STEMS)
def test_expected_events_agree_with_their_xml_envelope_and_preserve_evidence_values(stem):
    facts, expected = xml_facts(stem), load_expected(stem)
    assert expected["host"] == facts["computer"] and expected["channel"] == facts["channel"]
    assert expected["source_event_id"] == facts["event_id"] and expected["source_record_id"] == facts["record"]
    assert expected["provider"] == facts["provider"]
    assert expected["ts"] == facts["time"][:26] + "Z"                  # 7-digit ticks truncated to microseconds
    for name in EVIDENCE_FIELDS:
        if name in expected:
            assert expected[name] in facts["texts"], (stem, name)      # byte-for-byte, no re-casing or trimming
    for name in ("sha256", "md5", "imphash"):
        if name in expected:
            assert expected[name] == expected[name].lower()
            assert any(expected[name] in text.lower() for text in facts["texts"]), (stem, name)


def test_the_acceptable_fixtures_never_leak_script_text_without_opt_in():
    ps = xml_facts("powershell-4104-scriptblock")
    expected = load_expected("powershell-4104-scriptblock")
    script = next(t for t in ps["texts"] if t.startswith("# synthetic fixture script block"))
    assert expected["script_length"] == len(script)
    import hashlib
    assert expected["script_sha256"] == hashlib.sha256(script.encode("utf-8")).hexdigest()


@pytest.fixture
def ingest_conn(temp_db):
    connection = sqlite3.connect(str(settings.db_path), isolation_level=None, timeout=5)
    connection.row_factory = sqlite3.Row
    yield connection
    connection.close()


def test_every_expected_event_is_accepted_by_the_real_ingest_service(ingest_conn):
    events = [load_expected(s) for s in EVENT_STEMS]
    hosts = {e["host"] for e in events}
    assert len(hosts) == 1
    add_collector(ingest_conn, host=hosts.pop())
    result = ingest_batch(ingest_conn, who(), body(events), NOW)
    assert (result.event_count, result.accepted, result.duplicate, result.conflicting, result.rejected) == (
        len(EVENT_STEMS), len(EVENT_STEMS), 0, 0, 0)
    assert ingest_conn.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0] == len(EVENT_STEMS)
    assert ingest_conn.execute("SELECT COUNT(*) FROM ingest_rejections").fetchone()[0] == 0
    replay = ingest_batch(ingest_conn, who(), body(events), NOW)
    assert replay.replay and ingest_conn.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0] == len(EVENT_STEMS)


def test_stored_evidence_equals_the_expected_values_byte_for_byte(ingest_conn):
    events = {s: load_expected(s) for s in EVENT_STEMS}
    add_collector(ingest_conn, host="LAB-WS01")
    ingest_batch(ingest_conn, who(), body(list(events.values())), NOW)
    columns = {"command_line": "command_line", "registry_value": "registry_value", "dns_result": "dns_result",
               "file_path": "file_path", "sha256": "hash_sha256", "user": "username"}
    for stem, event in events.items():
        row = ingest_conn.execute("SELECT * FROM telemetry WHERE channel = ? AND source_record_id = ?",
                                  (event["channel"], event["source_record_id"])).fetchone()
        assert row is not None, stem
        for field, column in columns.items():
            if field in event:
                assert row[column] == event[field], (stem, field)


# ------------------------------- safety of the fixture files -----------------------------

FIXTURE_FILES = (sorted(EVENTS_DIR.glob("*.xml")) + sorted(EXPECTED_DIR.glob("*.json"))
                 + sorted((ROOT / "collector" / "fixtures" / "queue").glob("*.json")))
RESERVED_NETS = [ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
ALLOWED_URLS = {"http://schemas.microsoft.com/win/2004/08/events/event",
                "http://manifests.microsoft.com/win/2004/08/windows/eventlog"}
UNSAFE_CONTENT = ("<!DOCTYPE", "<!ENTITY", "SYSTEM \"", "Invoke-", "IEX", "DownloadString", "FromBase64", "-EncodedCommand",
                  " -enc ", "powershell.exe -", "cmd.exe /c powershell", "mshta", "regsvr32", "certutil", "bitsadmin",
                  "curl ", "wget ", "net user", "schtasks", "Add-Type", "Start-Process", "<script")


def test_fixture_files_are_utf8_lf_and_nonempty():
    assert FIXTURE_FILES
    for path in FIXTURE_FILES:
        raw = path.read_bytes()
        assert raw and b"\r" not in raw and not raw.startswith(b"\xef\xbb\xbf"), path.name
        assert (b"\x00" in raw) is (path.name == "hostile-xml-nul.xml"), path.name       # the one deliberate NUL
        raw.decode("utf-8")


@pytest.mark.parametrize("path", FIXTURE_FILES, ids=lambda p: p.name)
def test_fixtures_hold_no_credential_shaped_strings_or_secrets(path):
    text = path.read_text(encoding="utf-8")
    for pattern in (re.compile(schema._TOKEN_RE), re.compile(schema._COLLECTOR_ID_RE), re.compile(r"-----BEGIN"),
                    re.compile(r"\bBearer\b", re.I), re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token)\s*[=:]"),
                    re.compile(r"AKIA[0-9A-Z]{16}"), re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.")):
        assert not pattern.search(text), (path.name, pattern.pattern)
    known = [c.value for c in Channel] + sorted(ALLOWED_URLS) + [
        "Microsoft-Windows-Sysmon", "Microsoft-Windows-PowerShell", "Microsoft-Windows-Security-Auditing",
        "Microsoft-Windows-Eventlog"]
    scrubbed = text
    for item in sorted(known, key=len, reverse=True):                  # public names are not secrets
        scrubbed = scrubbed.replace(item, " ")
    scrubbed = re.sub(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", " ", scrubbed)       # synthetic GUIDs
    for opaque in re.findall(r"[A-Za-z0-9+/_\-]{32,}", scrubbed):
        if len(set(opaque)) <= 6:                                       # repeated bound filler, not a secret
            continue
        assert re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{64}", opaque), (path.name, opaque)


@pytest.mark.parametrize("path", FIXTURE_FILES, ids=lambda p: p.name)
def test_fixtures_use_only_reserved_addresses_fictional_hosts_and_no_real_world_data(path):
    text = path.read_text(encoding="utf-8")
    for address in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        try:
            parsed = ip_address(address)
        except ValueError:
            continue                                                  # a version string such as 10.0.22621.1
        assert any(parsed in net for net in RESERVED_NETS), (path.name, address)
    for url in re.findall(r"https?://[^\s\"'<>]+", text):
        assert url in ALLOWED_URLS, (path.name, url)
    assert "@" not in text.replace("xmlns", "")
    for domain in re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|ru|cn|info|biz|edu|gov|us|uk|de)\b", text, re.I):
        low = domain.lower()
        assert low.endswith(("example.com", "example.net", "example.org", "microsoft.com")) and (
            not low.endswith("microsoft.com") or "schemas." in low or "manifests." in low), (path.name, domain)
    assert re.findall(r"\.test\b", text) == [] or all(
        d.endswith("example.test") for d in re.findall(r"[a-z0-9.-]+\.test\b", text))
    assert "S-1-5-21-" not in text or all(sid.startswith("S-1-5-21-1-2-3-") for sid in re.findall(r"S-1-5-21-[0-9-]+", text))
    for needle in UNSAFE_CONTENT:
        deliberate = (needle in ("<!DOCTYPE", "<!ENTITY") and path.name.startswith("hostile-xml-")) or (
            needle == "<script" and path.name.startswith("hostile-inert-injection-"))
        assert needle not in text or deliberate, (path.name, needle)


def test_fixture_hosts_and_users_are_fictional_and_consistent():
    hosts = {xml_facts(s)["computer"] for s in STEMS} | {load_expected(s)["host"] for s in STEMS}
    assert hosts == {"LAB-WS01"}
    users = {load_expected(s)["user"] for s in STEMS if "user" in load_expected(s)}
    assert users <= {"LAB-WS01\\student1", "NT AUTHORITY\\NETWORK SERVICE"}


def test_xml_fixtures_are_wellformed_event_documents_without_dtds():
    for stem in STEMS:
        root = load_xml(stem)
        assert root.tag == "{" + NS["e"] + "}Event"
        system = root.find("e:System", NS)
        assert [c.tag.split("}")[1] for c in system][:3] == ["Provider", "EventID", "Version"]
        assert root.find("e:EventData", NS) is not None or root.find("e:UserData", NS) is not None
        text = (EVENTS_DIR / f"{stem}.xml").read_text(encoding="utf-8")
        assert text.startswith('<?xml version="1.0" encoding="utf-8"?>\n') and text.count("<Event ") == 1


# ============ Task 19C: hostile and boundary fixtures, rejection results, zero-event page ============

import hashlib                                                              # noqa: E402
import logging                                                              # noqa: E402
import os                                                                   # noqa: E402

from app.telemetry.vocab import RejectionCode                                # noqa: E402

QUEUE_DIR = ROOT / "collector" / "fixtures" / "queue"
BOUNDARY_FIELDS = {"command_line": ("sysmon-01-process", "CommandLine"), "file_path": ("sysmon-11-file-create", "TargetFilename"),
                   "dns_query": ("sysmon-22-dns", "QueryName"), "registry_value": ("sysmon-13-registry-setvalue", "Details"),
                   "user": ("sysmon-01-process", "User")}
REJECTION_KEYS = {"code", "field", "original_bytes", "original_chars", "value_sha256"}
BOUND = {item["name"]: item.get("max_chars") for item in CONTRACT_DOC["fields"]}
SCRIPT_MAX = BOUND["script_text"]
HOSTILE_FIELD_STEMS = [s for s in ALL_STEMS if s.startswith("hostile-field-")]
HOSTILE_XML_STEMS = [s for s in ALL_STEMS if s.startswith("hostile-xml-")]
INERT_STEMS = [s for s in ALL_STEMS if s.startswith("hostile-inert-")]
PAGE_STEMS = [s for s in ALL_STEMS if s.startswith("page-oversized-")]
INJECTION_MARKERS = ("DROP TABLE", "<script>", "{{7*7}}", "IGNORE PREVIOUS INSTRUCTIONS", "jndi")


def data_text(root, name):
    for element in root.iter("{" + NS["e"] + "}Data"):
        if element.get("Name") == name:
            return element.text or ""
    raise KeyError(name)


def classify_xml(raw: bytes):
    """Reference oracle for the collector's hostile-XML policy (the Task 20 converter must agree):
    NUL bytes, any DTD or entity declaration, and malformed documents are rejected before conversion."""
    if b"\x00" in raw:
        return "xml_nul_forbidden"
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        return "xml_dtd_forbidden"
    try:
        ET.fromstring(raw)
    except ET.ParseError:
        return "xml_malformed"
    return None


def rejection_result(field, value):
    raw = value.encode("utf-8")
    return {"code": "source_value_too_large", "field": field, "original_bytes": len(raw),
            "original_chars": len(value), "value_sha256": hashlib.sha256(raw).hexdigest()}


def read_text_exact(path):
    return path.read_bytes().decode("utf-8")


@pytest.fixture
def forbid_execution(monkeypatch):
    """Any attempt to spawn a process or shell while hostile content is handled fails the test."""
    import subprocess as sp

    def boom(*args, **kwargs):
        raise AssertionError("hostile fixture content caused a process or shell to start")

    for target, name in ((os, "system"), (os, "popen"), (os, "execv"), (os, "execvp"), (os, "spawnv"),
                         (sp, "Popen"), (sp, "run"), (sp, "call"), (sp, "check_output")):
        monkeypatch.setattr(target, name, boom)


# ------------------------------- boundary pairs -------------------------------

def test_boundary_pairs_exist_at_exactly_the_bound_and_bound_plus_one_for_the_required_fields():
    assert {s[len("boundary-ok-"):] for s in ALL_STEMS if s.startswith("boundary-ok-")} == set(BOUNDARY_FIELDS)
    assert {s[len("boundary-over-"):] for s in ALL_STEMS if s.startswith("boundary-over-")} == set(BOUNDARY_FIELDS)
    for field, (base, name) in BOUNDARY_FIELDS.items():
        ok = data_text(load_xml(f"boundary-ok-{field}"), name)
        over = data_text(load_xml(f"boundary-over-{field}"), name)
        assert len(ok) == BOUND[field] and len(over) == BOUND[field] + 1, field        # characters, not bytes


@pytest.mark.parametrize("field", sorted(BOUNDARY_FIELDS))
def test_exact_bound_values_are_preserved_byte_for_byte_and_accepted_by_the_server(field, ingest_conn):
    base, name = BOUNDARY_FIELDS[field]
    value = data_text(load_xml(f"boundary-ok-{field}"), name)
    expected = load_expected(f"boundary-ok-{field}")
    assert expected[field].encode("utf-8") == value.encode("utf-8") and len(expected[field]) == BOUND[field]
    assert expected["event_type"] == load_expected(base)["event_type"]
    assert schema.parse_collector_event(expected).event is not None
    add_collector(ingest_conn, host=expected["host"])
    assert ingest_batch(ingest_conn, who(), body([expected]), NOW).accepted == 1
    column = {"user": "username"}.get(field, field)
    row = ingest_conn.execute("SELECT * FROM telemetry").fetchone()
    assert row[column].encode("utf-8") == value.encode("utf-8")                       # stored verbatim


@pytest.mark.parametrize("field", sorted(BOUNDARY_FIELDS))
def test_bound_plus_one_values_have_no_event_and_a_hash_only_rejection_result(field):
    base, name = BOUNDARY_FIELDS[field]
    stem = f"boundary-over-{field}"
    value = data_text(load_xml(stem), name)
    assert len(value) == BOUND[field] + 1
    result = load_expected(stem)
    assert set(result) == REJECTION_KEYS and result == rejection_result(field, value)
    assert result["code"] == "source_value_too_large" and result["field"] in CONTRACT_NAMES
    assert not {"ts", "host", "channel", "event_type", "source_record_id"} & set(result)    # not an event
    assert value not in (EXPECTED_DIR / f"{stem}.json").read_text(encoding="utf-8")
    assert value[:40] not in (EXPECTED_DIR / f"{stem}.json").read_text(encoding="utf-8")
    candidate = dict(load_expected(base))
    candidate[field] = value
    with pytest.raises(schema.EventRejected) as info:                      # the server would also refuse it
        schema.parse_collector_event(candidate)
    assert info.value.code is RejectionCode.FIELD_TOO_LONG
    assert value not in str(info.value) + repr(info.value)


def test_multibyte_boundary_values_prove_characters_and_utf8_bytes_are_reported_separately():
    result = load_expected("boundary-over-command_line")
    assert result["original_bytes"] > result["original_chars"] == BOUND["command_line"] + 1
    assert load_expected("boundary-over-user")["original_bytes"] > BOUND["user"] + 1


# ------------------------------------ script blocks ------------------------------------

SCRIPT_CASES = {"script-below-4096": SCRIPT_MAX - 96, "script-at-4096": SCRIPT_MAX, "script-above-4096": SCRIPT_MAX + 1}


@pytest.mark.parametrize("stem", sorted(SCRIPT_CASES))
def test_script_metadata_describes_the_complete_original_and_text_appears_only_when_opted_in(stem):
    text = data_text(load_xml(stem), "ScriptBlockText")
    assert len(text) == SCRIPT_CASES[stem]
    plain, optin = load_expected(stem), json.loads((EXPECTED_DIR / f"{stem}.optin.json").read_text(encoding="utf-8"))
    assert plain["script_length"] == optin["script_length"] == len(text)
    assert plain["script_sha256"] == optin["script_sha256"] == hashlib.sha256(text.encode("utf-8")).hexdigest()
    assert "script_text" not in plain and "script_text_truncated" not in plain         # opt-in is off
    prefix = optin["script_text"]
    assert text.startswith(prefix) and len(prefix) == min(len(text), SCRIPT_MAX) and len(prefix) <= SCRIPT_MAX
    assert optin["script_text_truncated"] is (len(prefix) < len(text))
    assert optin["script_text_truncated"] is (stem == "script-above-4096")
    assert {k: v for k, v in optin.items() if k not in ("script_text", "script_text_truncated")} == plain
    for event in (plain, optin):
        assert schema.parse_collector_event(event).event is not None
    text_file = (EXPECTED_DIR / f"{stem}.optin.json").read_text(encoding="utf-8")
    assert text_file == schema.canonical_json_text(optin) + "\n"


def test_opted_in_script_events_are_accepted_by_the_real_ingest_service_and_stored_as_the_prefix(ingest_conn):
    events = [json.loads((EXPECTED_DIR / f"{s}.optin.json").read_text(encoding="utf-8")) for s in sorted(SCRIPT_CASES)]
    add_collector(ingest_conn, host=events[0]["host"])
    result = ingest_batch(ingest_conn, who(), body(events), NOW)
    assert (result.accepted, result.rejected) == (3, 0)
    rows = {r["source_record_id"]: r for r in ingest_conn.execute("SELECT * FROM telemetry")}
    for event in events:
        row = rows[event["source_record_id"]]
        if "script_text" in row.keys():
            assert row["script_text"] == event["script_text"]


# ------------------------------------ hostile XML ------------------------------------

@pytest.mark.parametrize("stem", HOSTILE_XML_STEMS)
def test_hostile_xml_is_rejected_before_conversion_with_the_expected_code(stem, forbid_execution):
    raw = (EVENTS_DIR / f"{stem}.xml").read_bytes()
    expected = load_expected(stem)
    assert set(expected) == {"code", "outcome", "stage"} and expected["outcome"] == "rejected"
    assert classify_xml(raw) == expected["code"]
    text = (EXPECTED_DIR / f"{stem}.json").read_text(encoding="utf-8")
    for leak in ("inert-entity-text", "DOCTYPE", "ENTITY", "CommandLine", "synthetic", "\x00"):
        assert leak not in text


def test_the_hostile_xml_set_covers_malformed_dtd_entity_and_nul():
    assert HOSTILE_XML_STEMS == ["hostile-xml-doctype", "hostile-xml-entity", "hostile-xml-malformed", "hostile-xml-nul"]
    assert {load_expected(s)["code"] for s in HOSTILE_XML_STEMS} == {"xml_dtd_forbidden", "xml_malformed",
                                                                    "xml_nul_forbidden"}
    entity = (EVENTS_DIR / "hostile-xml-entity.xml").read_text(encoding="utf-8")
    assert "<!ENTITY" in entity and "&synthetic;" in entity and "SYSTEM" not in entity   # inert, no external reference


def test_every_other_fixture_passes_the_xml_policy():
    for stem in ALL_STEMS:
        if stem not in HOSTILE_XML_STEMS:
            assert classify_xml((EVENTS_DIR / f"{stem}.xml").read_bytes()) is None, stem


# --------------------------------- hostile field values ---------------------------------

def hostile_candidate(stem):
    spec = load_expected(stem)
    candidate = dict(load_expected(spec["base"]))
    root, source = load_xml(stem), spec["source"]
    if source["kind"] == "data":
        value = data_text(root, source["name"])
    elif source["kind"] == "hash":
        value = dict(part.split("=", 1) for part in data_text(root, source["name"]).split(","))[source["algo"]]
    elif source["kind"] == "system_time":
        value = root.find("e:System/e:TimeCreated", NS).get("SystemTime")[:26] + "Z"
    else:
        assert source["kind"] == "absent" and root.find(f"e:System/e:{source['element']}", NS) is None
        value = Ellipsis
    if value is Ellipsis:
        candidate.pop(spec["field"], None)
    else:
        candidate[spec["field"]] = value
    return spec, candidate, value


@pytest.mark.parametrize("stem", HOSTILE_FIELD_STEMS)
def test_hostile_field_values_are_refused_by_the_real_server_with_the_expected_code(stem, caplog, forbid_execution):
    caplog.set_level(logging.DEBUG)
    spec, candidate, value = hostile_candidate(stem)
    assert set(spec) == {"base", "code", "field", "outcome", "source"} and spec["outcome"] == "rejected"
    assert spec["field"] in CONTRACT_NAMES and spec["code"] in {c.value for c in RejectionCode}
    assert schema.parse_collector_event(load_expected(spec["base"])).event is not None        # the base is fine
    with pytest.raises(schema.EventRejected) as info:
        schema.parse_collector_event(candidate)
    assert info.value.code.value == spec["code"]
    if value is not Ellipsis:
        text = (EXPECTED_DIR / f"{stem}.json").read_text(encoding="utf-8")
        assert value not in text and value not in str(info.value) + repr(info.value) and value not in caplog.text


def test_the_hostile_field_set_covers_every_required_category():
    codes = {load_expected(s)["code"] for s in HOSTILE_FIELD_STEMS}
    assert codes == {"invalid_guid", "invalid_ip", "invalid_hash", "invalid_enum", "invalid_timestamp", "invalid_type",
                     "missing_field"}
    assert {load_expected(s)["field"] for s in HOSTILE_FIELD_STEMS if load_expected(s)["code"] == "missing_field"} == {
        "host", "source_record_id"}


def test_unknown_fields_are_ignored_by_the_collector_and_refused_by_the_server_if_ever_forwarded():
    expected = load_expected("hostile-inert-unknown-eventdata")
    root = load_xml("hostile-inert-unknown-eventdata")
    assert data_text(root, "EvilUnknownField") == "unknown value"
    assert "EvilUnknownField" not in json.dumps(expected) and "unknown value" not in json.dumps(expected)
    forwarded = dict(expected, EvilUnknownField="unknown value")
    with pytest.raises(schema.EventRejected) as info:
        schema.parse_collector_event(forwarded)
    assert info.value.code is RejectionCode.UNKNOWN_FIELD


# ---------------------------------- inert injection text ----------------------------------

@pytest.mark.parametrize("stem", [s for s in INERT_STEMS if "injection" in s])
def test_injection_like_text_stays_inert_it_is_stored_verbatim_and_never_executed_or_logged(stem, ingest_conn, caplog,
                                                                                            forbid_execution):
    caplog.set_level(logging.DEBUG)
    event = load_expected(stem)
    field = "command_line" if "process" in stem else "dns_query"
    assert any(marker in event[field] for marker in INJECTION_MARKERS)
    add_collector(ingest_conn, host=event["host"])
    result = ingest_batch(ingest_conn, who(), body([event]), NOW)
    assert (result.accepted, result.rejected) == (1, 0)
    row = ingest_conn.execute("SELECT * FROM telemetry").fetchone()
    assert row[field] == event[field]                                                  # preserved byte for byte
    assert ingest_conn.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0] == 1   # DROP TABLE was just text
    assert ingest_conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 0
    for marker in INJECTION_MARKERS:
        assert marker not in caplog.text and marker not in repr(result)


# ------------------------------- results never copy hostile content -------------------------------

ALLOWED_RESULT_STRINGS = ({"rejected", "xml", "source_value_too_large", "system_time", "absent", "data", "hash"}
                          | {c.value for c in RejectionCode} | {"xml_malformed", "xml_dtd_forbidden", "xml_nul_forbidden"}
                          | CONTRACT_NAMES | set(ALL_STEMS))


def result_strings(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from result_strings(item)
    elif isinstance(value, str):
        yield value


@pytest.mark.parametrize("stem", REJECTED_STEMS)
def test_rejection_results_hold_only_fixed_vocabulary_numbers_and_hashes(stem):
    result = load_expected(stem)
    assert "ts" not in result and "host" not in result and "command_line" not in result
    for text in result_strings(result):
        assert text in ALLOWED_RESULT_STRINGS or re.fullmatch(r"[0-9a-f]{64}", text) or text in (
            "base", "code", "field", "outcome", "source", "stage", "kind", "name", "algo", "element", "SHA256",
            "original_bytes", "original_chars", "value_sha256") or re.fullmatch(r"[A-Z][A-Za-z]+", text), (stem, text)
    raw = (EVENTS_DIR / f"{stem}.xml").read_bytes()
    document = (EXPECTED_DIR / f"{stem}.json").read_text(encoding="utf-8")
    for fragment in re.findall(rb"[^<>\s]{12,}", raw):
        assert fragment.decode("utf-8", "replace") not in document, (stem, fragment[:30])


# ------------------------------- all-oversized page, zero-event batch -------------------------------

def queue_json(name):
    return json.loads((QUEUE_DIR / name).read_text(encoding="utf-8"))


def test_the_all_oversized_page_has_a_rejection_per_record_and_no_event():
    assert PAGE_STEMS == ["page-oversized-4001", "page-oversized-4002", "page-oversized-4003"]
    entries = queue_json("oversized-page.local-rejections.json")
    assert [e["source_record_id"] for e in entries] == [4001, 4002, 4003]               # a contiguous page
    for stem, entry in zip(PAGE_STEMS, entries):
        result = load_expected(stem)
        assert set(result) == REJECTION_KEYS
        assert entry == dict(result, channel=SYSMON_CH, source_record_id=int(stem.rsplit("-", 1)[1]))
        assert xml_facts(stem)["record"] == entry["source_record_id"] and xml_facts(stem)["channel"] == entry["channel"]
        field = result["field"]
        value = next(data_text(load_xml(stem), name) for f, (_, name) in BOUNDARY_FIELDS.items() if f == field)
        assert len(value) == BOUND[field] + 1 and result == rejection_result(field, value)
        assert value not in (QUEUE_DIR / "oversized-page.local-rejections.json").read_text(encoding="utf-8")
    assert {e["code"] for e in entries} == {"source_value_too_large"}
    assert not [s for s in ALL_STEMS if s.startswith("page-oversized-") and s in EVENT_STEMS]


def test_the_zero_event_batch_is_canonical_has_a_new_batch_id_and_no_events():
    text = (QUEUE_DIR / "oversized-page.zero-event-batch.json").read_text(encoding="utf-8")
    batch = json.loads(text)
    assert text == schema.canonical_json_text(batch) + "\n"
    assert batch["events"] == [] and batch["schema_version"] == 1 and isinstance(batch["batch_seq"], int)
    assert re.fullmatch(r"[a-z0-9][a-z0-9-]{15,63}", batch["batch_id"])
    assert batch["batch_id"] != "batch-0000000001"                                      # a NEW batch id
    assert set(batch) == {"batch_id", "batch_seq", "collector_version", "events", "schema_version", "sent_ts"}


def test_the_zero_event_batch_is_accepted_by_the_real_ingest_service_with_the_expected_all_zero_ack(ingest_conn):
    raw = (QUEUE_DIR / "oversized-page.zero-event-batch.json").read_bytes()
    add_collector(ingest_conn, host="LAB-WS01")
    result = ingest_batch(ingest_conn, who(), raw, NOW)
    assert (result.event_count, result.accepted, result.duplicate, result.conflicting, result.rejected) == (0, 0, 0, 0, 0)
    assert result.detection_state.value == "completed" and not result.replay
    expected_ack = queue_json("oversized-page.zero-event-ack.json")
    assert json.loads(result.ack_bytes) == expected_ack                                  # the real server ack
    ack = schema.Ack.model_validate(expected_ack)                                        # and the real Ack model
    assert (ack.event_count, ack.accepted, ack.duplicate, ack.conflicting, ack.rejected) == (0, 0, 0, 0, 0)
    assert ack.results == [] or list(ack.results) == []
    assert expected_ack["batch_id"] == json.loads(raw)["batch_id"] and expected_ack["results"] == []
    ack_text = (QUEUE_DIR / "oversized-page.zero-event-ack.json").read_text(encoding="utf-8")
    assert ack_text == schema.canonical_json_text(expected_ack) + "\n"
    assert ingest_conn.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0] == 0
    assert ingest_conn.execute("SELECT COUNT(*) FROM ingest_batches").fetchone()[0] == 1
    replay = ingest_batch(ingest_conn, who(), raw, NOW)
    assert replay.replay and replay.ack_bytes == result.ack_bytes


def test_queue_fixture_files_are_exactly_the_three_page_artifacts():
    assert sorted(p.name for p in QUEUE_DIR.iterdir()) == [
        "oversized-page.local-rejections.json", "oversized-page.zero-event-ack.json",
        "oversized-page.zero-event-batch.json"]

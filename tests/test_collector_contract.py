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

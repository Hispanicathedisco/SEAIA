"""Tests for the deterministic detection rules.

These tests pin the CURRENT behavior of app.detection.detect (Task 1). They
do not change production behavior; where the current rules behave in a
surprising-but-intentional way, the test asserts the behavior as-is and notes
it in a comment.

detect() consumes event dicts shaped like rows returned by
app.db.get_events_by_ids, i.e. each event carries an integer ``id`` and a
``host`` key, plus optional process/command_line/pid/dest_ip fields.
"""
from __future__ import annotations

from typing import Any, Dict

from app.detection import detect


def _ev(id: int, **overrides: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "id": id,
        "host": "WIN11-LAB",
        "event_id": 4688,
        "process": None,
        "pid": None,
        "command_line": "",
        "dest_ip": None,
        "dest_port": None,
        "channel": "Security",
        "event_type": "process",
        "auth_result": None,
        "src_ip": None,
        "username": None,
        "ts_epoch_us": 1_800_000_000_000_000 + id,
    }
    base.update(overrides)
    return base


def _rules(incidents):
    return {i["rule"] for i in incidents}


# --------------------------- R1: encoded PowerShell ---------------------------

def test_r1_fires_on_encoded_powershell():
    events = [
        _ev(1, process="powershell.exe", pid=4412,
            command_line="powershell.exe -EncodedCommand SQBFAFgA"),
    ]
    incidents = [i for i in detect(events) if i["rule"] == "R1_encoded_powershell"]
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["host"] == "WIN11-LAB"
    assert inc["pid"] == 4412
    assert inc["severity"] == "high"
    assert inc["event_ids"] == [1]


def test_r1_fires_on_enc_short_flag():
    events = [
        _ev(1, process="powershell.exe", pid=10,
            command_line="powershell -enc ABCD"),
    ]
    assert "R1_encoded_powershell" in _rules(detect(events))


def test_r1_fires_on_all_valid_short_encoded_command_prefixes():
    for index, flag in enumerate(("-e", "-ec", "-en", "-enco", "-encodedcommand"), 1):
        event = _ev(index, process=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    pid=100 + index, command_line=f"powershell.exe {flag} SQBFAFgA")
        assert "R1_encoded_powershell" in _rules(detect([event])), flag


def test_r1_does_not_guess_misspelled_flags():
    event = _ev(1, process="powershell.exe", pid=10,
                command_line="powershell.exe -EncodedCommax SQBFAFgA")
    assert "R1_encoded_powershell" not in _rules(detect([event]))


def test_r1_fires_for_pwsh():
    events = [
        _ev(1, process="pwsh.exe", pid=11,
            command_line="pwsh.exe -EncodedCommand ZZZ"),
    ]
    assert "R1_encoded_powershell" in _rules(detect(events))


def test_r1_no_fire_without_encoded_flag():
    events = [
        _ev(1, process="powershell.exe", pid=12,
            command_line="powershell.exe -NoProfile Get-Process"),
    ]
    assert "R1_encoded_powershell" not in _rules(detect(events))


def test_r1_no_fire_for_non_powershell_process():
    # cmd.exe with an -enc-looking string is not matched by R1 (process gate).
    events = [
        _ev(1, process="cmd.exe", pid=13,
            command_line="cmd.exe -EncodedCommand SQBFAFgA"),
    ]
    assert "R1_encoded_powershell" not in _rules(detect(events))


def test_r1_process_regex_requires_trailing_token():
    # CURRENT BEHAVIOR: POWERSHELL_PROCS = r"(?i)\b(powershell|pwsh)(\.exe)?\s*$"
    # is anchored at end-of-string, so a process value with trailing text after
    # "powershell.exe" does NOT match. Pinning this as-is.
    events = [
        _ev(1, process="powershell.exe (suspicious)", pid=14,
            command_line="powershell.exe -EncodedCommand SQBFAFgA"),
    ]
    assert "R1_encoded_powershell" not in _rules(detect(events))


# ------------------- R2: suspicious process + outbound network ----------------

def test_r2_fires_on_suspicious_process_with_outbound():
    events = [
        _ev(1, process="powershell.exe", pid=4412, command_line="x"),
        _ev(2, process="powershell.exe", pid=4412, event_id=5156,
            dest_ip="203.0.113.42", dest_port=443),
    ]
    incidents = [i for i in detect(events)
                 if i["rule"] == "R2_suspicious_process_outbound"]
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["host"] == "WIN11-LAB"
    assert inc["pid"] == 4412
    assert inc["severity"] == "medium"
    # Groups by (host, pid); both rows belong to the incident.
    assert sorted(inc["event_ids"]) == [1, 2]


def test_r2_normalizes_fully_qualified_windows_process_paths():
    events = [
        _ev(1, process=r"C:\Windows\System32\cmd.exe", pid=7010),
        _ev(2, process=r"C:\Windows\System32\cmd.exe", pid=7010,
            event_id=3, event_type="network", dest_ip="203.0.113.42", dest_port=443),
    ]
    assert "R2_suspicious_process_outbound" in _rules(detect(events))


def test_r2_no_fire_without_outbound():
    events = [
        _ev(1, process="powershell.exe", pid=4412, command_line="x"),
    ]
    assert "R2_suspicious_process_outbound" not in _rules(detect(events))


def test_r2_no_fire_without_suspicious_process():
    # notepad.exe is not in SUSPICIOUS_PROCS, so even with outbound it is quiet.
    events = [
        _ev(1, process="notepad.exe", pid=2000),
        _ev(2, process="notepad.exe", pid=2000, event_id=5156,
            dest_ip="203.0.113.42", dest_port=443),
    ]
    assert "R2_suspicious_process_outbound" not in _rules(detect(events))


def test_r2_groups_by_host_pid_independently():
    # Suspicious process event on pid 100 (no outbound) and a benign-process
    # outbound on pid 200. Neither (host, pid) group satisfies BOTH conditions,
    # so R2 does not fire.
    events = [
        _ev(1, process="cmd.exe", pid=100),
        _ev(2, process="notepad.exe", pid=200, event_id=5156,
            dest_ip="198.51.100.9", dest_port=8080),
    ]
    assert "R2_suspicious_process_outbound" not in _rules(detect(events))


def test_r2_fires_on_single_combined_event_ambiguous_behavior():
    """AMBIGUOUS behavior pending a later detection-design decision.

    _r2_check_group inspects a (host, pid) group and sets has_suspicious_process
    and has_outbound independently across the group. A SINGLE event that is both
    a suspicious process AND carries a dest_ip satisfies both flags on its own,
    so R2 currently fires from one row rather than from a distinct process event
    plus a distinct network event.

    Whether this is correct depends on how "suspicious process + outbound
    network" should be defined — a question for a future detection-design
    decision (Milestone 1), not Task 1. This test pins the CURRENT behavior and
    asserts nothing about which interpretation is ultimately desired; the
    assertion and production detection logic are intentionally unchanged.
    """
    events = [
        _ev(1, process="cmd.exe", pid=200, event_id=5156,
            dest_ip="198.51.100.9", dest_port=8080),
    ]
    assert "R2_suspicious_process_outbound" in _rules(detect(events))


def test_r2_skips_events_without_pid():
    # Events with pid=None are excluded from R2 grouping entirely.
    events = [
        _ev(1, process="cmd.exe", pid=None),
        _ev(2, process="cmd.exe", pid=None, event_id=5156,
            dest_ip="198.51.100.9"),
    ]
    assert "R2_suspicious_process_outbound" not in _rules(detect(events))


def test_both_rules_can_fire_on_sample_like_data():
    # Mirrors the shape of sample_telemetry.json (encoded PS + outbound).
    events = [
        _ev(1, process="powershell.exe", pid=4412,
            command_line="powershell.exe -EncodedCommand SQBFAFgA"),
        _ev(2, process="powershell.exe", pid=4412, event_id=5156,
            dest_ip="203.0.113.42", dest_port=443),
    ]
    rules = _rules(detect(events))
    assert "R1_encoded_powershell" in rules
    assert "R2_suspicious_process_outbound" in rules


# ------------------------ R3: repeated failed logons -------------------------

def _failed_logon(id: int, *, seconds: int = 0, source: str = "192.0.2.50",
                  username: str = "MALWARE\\student") -> Dict[str, Any]:
    return _ev(
        id,
        event_id=4625,
        event_type="authentication",
        auth_result="failure",
        src_ip=source,
        username=username,
        ts_epoch_us=1_800_000_000_000_000 + seconds * 1_000_000,
    )


def test_r3_fires_on_five_matching_failures_within_five_minutes():
    incidents = [item for item in detect([
        _failed_logon(i, seconds=(i - 1) * 30) for i in range(1, 6)
    ]) if item["rule"] == "R3_repeated_logon_failures"]
    assert incidents == [{
        "rule": "R3_repeated_logon_failures",
        "host": "WIN11-LAB",
        "pid": None,
        "title": "Repeated logon failures on WIN11-LAB from 192.0.2.50",
        "severity": "high",
        "event_ids": [1, 2, 3, 4, 5],
    }]


def test_r3_does_not_fire_below_threshold_or_outside_window():
    assert "R3_repeated_logon_failures" not in _rules(detect([
        _failed_logon(i, seconds=i * 20) for i in range(1, 5)
    ]))
    assert "R3_repeated_logon_failures" not in _rules(detect([
        _failed_logon(i, seconds=(i - 1) * 76) for i in range(1, 6)
    ]))


def test_r3_never_combines_different_sources_or_users():
    events = [
        _failed_logon(1, source="192.0.2.10"),
        _failed_logon(2, source="192.0.2.10"),
        _failed_logon(3, source="192.0.2.10"),
        _failed_logon(4, source="192.0.2.20"),
        _failed_logon(5, source="192.0.2.20"),
        _failed_logon(6, username="MALWARE\\other"),
    ]
    assert "R3_repeated_logon_failures" not in _rules(detect(events))


def test_r3_uses_a_separate_fallback_bucket_when_windows_omits_source_ip():
    incidents = [item for item in detect([
        _failed_logon(i, seconds=(i - 1) * 30, source=None) for i in range(1, 6)
    ]) if item["rule"] == "R3_repeated_logon_failures"]
    assert len(incidents) == 1
    assert incidents[0]["title"] == (
        "Repeated logon failures on WIN11-LAB with source unavailable")
    assert incidents[0]["event_ids"] == [1, 2, 3, 4, 5]


def test_r3_requires_collector_security_failure_fields_and_trusted_time():
    base = [_failed_logon(i) for i in range(1, 6)]
    for field, value in (
        ("channel", "Other"),
        ("event_id", 4624),
        ("event_type", "process"),
        ("auth_result", "success"),
        ("username", None),
        ("ts_epoch_us", None),
    ):
        altered = [dict(item, **{field: value}) for item in base]
        assert "R3_repeated_logon_failures" not in _rules(detect(altered)), field

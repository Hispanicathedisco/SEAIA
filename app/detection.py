"""Deterministic detection layer.

Rules:
  R1 — Encoded / obfuscated PowerShell execution.
  R2 — Suspicious process + outbound network activity on the same host+pid.
  R3 — Five failed logons from one source/user within five minutes.
"""
from __future__ import annotations
import re
from collections import defaultdict
from typing import Any, Dict, List, Tuple

# R1 — encoded / obfuscated PowerShell
POWERSHELL_PROCS = re.compile(r"(?i)\b(powershell|pwsh)(\.exe)?\s*$")
POWERSHELL_FLAG = re.compile(r"(?i)(?:^|\s)-([a-z]+)\b")

# R2 — suspicious process set (narrow on purpose; the model does not decide this)
SUSPICIOUS_PROCS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "bitsadmin.exe", "certutil.exe",
}

# Benign allowlist (never auto-flagged by R2)
BENIGN_PROCS = {"explorer.exe", "svchost.exe", "chrome.exe", "firefox.exe",
                "teams.exe", "notepad.exe"}

R3_THRESHOLD = 5
R3_WINDOW_MICROSECONDS = 5 * 60 * 1_000_000


def _r1_check(ev: Dict[str, Any]) -> bool:
    proc = re.split(r"[\\/]", (ev.get("process") or "").strip().lower())[-1]
    cmd = (ev.get("command_line") or "")
    if not proc or not POWERSHELL_PROCS.search(proc):
        return False
    return any(match.group(1).lower() in {"e", "ec"}
               or "encodedcommand".startswith(match.group(1).lower())
               for match in POWERSHELL_FLAG.finditer(cmd))


def _r2_check_group(group_events: List[Dict[str, Any]]) -> bool:
    """A group is (host, pid) events. R2 fires only when both a process event
    with a suspicious process AND a network event with dest_ip occur."""
    has_suspicious_process = False
    has_outbound = False
    for ev in group_events:
        proc = re.split(r"[\\/]", (ev.get("process") or "").strip().lower())[-1]
        if proc in SUSPICIOUS_PROCS and proc not in BENIGN_PROCS:
            has_suspicious_process = True
        if ev.get("dest_ip"):
            has_outbound = True
    return has_suspicious_process and has_outbound


def _r3_incidents(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Find bounded bursts of validated Security 4625 events.

    Detection receives at most one bounded ingest batch. Events without the
    trusted collector timestamp or username cannot contribute. Source IP is
    used when Windows supplies it; otherwise failures are grouped into a
    separate source-unavailable bucket for the same host and username.
    """
    grouped: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = defaultdict(list)
    for ev in events:
        epoch = ev.get("ts_epoch_us")
        if (ev.get("channel") != "Security"
                or ev.get("event_id") != 4625
                or ev.get("event_type") != "authentication"
                or ev.get("auth_result") != "failure"
                or not isinstance(epoch, int) or isinstance(epoch, bool)
                or not isinstance(ev.get("username"), str) or not ev["username"]):
            continue
        source_ip = ev.get("src_ip")
        source_key = source_ip if isinstance(source_ip, str) and source_ip else ""
        grouped[(ev["host"], source_key, ev["username"])].append(ev)

    incidents: List[Dict[str, Any]] = []
    for (host, source_ip, _username), group in sorted(grouped.items()):
        ordered = sorted(group, key=lambda item: (item["ts_epoch_us"], item["id"]))
        start = 0
        for end, item in enumerate(ordered):
            while item["ts_epoch_us"] - ordered[start]["ts_epoch_us"] > R3_WINDOW_MICROSECONDS:
                start += 1
            window = ordered[start:end + 1]
            if len(window) >= R3_THRESHOLD:
                origin = f"from {source_ip}" if source_ip else "with source unavailable"
                incidents.append({
                    "rule": "R3_repeated_logon_failures",
                    "host": host,
                    "pid": None,
                    "title": f"Repeated logon failures on {host} {origin}",
                    "severity": "high",
                    "event_ids": [event["id"] for event in window],
                })
                break
    return incidents


def detect(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return a list of proposed incidents. Each incident:
       {rule, host, pid, title, severity, event_ids}
    """
    incidents: List[Dict[str, Any]] = []

    # R1
    for ev in events:
        if _r1_check(ev):
            incidents.append({
                "rule": "R1_encoded_powershell",
                "host": ev["host"],
                "pid": ev.get("pid"),
                "title": f"Encoded PowerShell on {ev['host']} (pid {ev.get('pid')})",
                "severity": "high",
                "event_ids": [ev["id"]],
            })

    # R2 — group by (host, pid)
    grouped: Dict[Tuple[str, Any], List[Dict[str, Any]]] = defaultdict(list)
    for ev in events:
        if ev.get("pid") is not None:
            grouped[(ev["host"], ev["pid"])].append(ev)

    for (host, pid), group in grouped.items():
        if _r2_check_group(group):
            incidents.append({
                "rule": "R2_suspicious_process_outbound",
                "host": host,
                "pid": pid,
                "title": f"Suspicious process + outbound network on {host} (pid {pid})",
                "severity": "medium",
                "event_ids": [e["id"] for e in group],
            })

    incidents.extend(_r3_incidents(events))

    return incidents

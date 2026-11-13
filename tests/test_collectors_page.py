"""Collector health view and template safety tests."""
from pathlib import Path

import markupsafe
from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.telemetry.health_page import build_collector_health

TEMPLATES = Path(__file__).resolve().parents[1] / "app" / "templates"


def row(**overrides):
    value = {
        "display_name": "Windows Lab", "host_label": "MALWARE", "status": "active",
        "collector_version": "1.0.0", "last_seen_ts": "2026-11-13T10:00:00+00:00",
        "last_heartbeat_ts": "2026-11-13T10:00:00+00:00", "queue_state": "empty",
        "clock_skew_flag": 0, "sources": [{"source": "sysmon", "state": "ok"}],
    }
    value.update(overrides)
    return value


def render(collectors):
    env = Environment(loader=FileSystemLoader(str(TEMPLATES)),
                      autoescape=select_autoescape(["html"]))
    return env.get_template("collectors.html").render(user="analyst", collectors=collectors)


def test_health_classification_is_closed_and_read_only():
    healthy = build_collector_health([row()])[0]
    assert (healthy.health, healthy.health_class) == ("healthy", "health-ok")
    degraded = build_collector_health([row(queue_state="high")])[0]
    assert (degraded.health, degraded.health_class) == ("degraded", "health-warning")
    offline = build_collector_health([row(status="disabled")])[0]
    assert (offline.health, offline.health_class) == ("offline", "health-offline")
    unknown = build_collector_health([row(status="HOSTILE", sources=[{"source": "x", "state": "evil"}])])[0]
    assert unknown.status == "unknown" and unknown.status_class == "health-unknown"
    assert unknown.sources[0].state == "unknown"


def test_hostile_names_are_escaped_and_secrets_never_enter_the_view():
    hostile = '<script>alert(1)</script>"&'
    view = build_collector_health([row(display_name=hostile, host_label=hostile)])[0]
    html = render((view,))
    assert str(markupsafe.escape(hostile)) in html and hostile not in html
    for forbidden in ("token_hash", "prev_token", "collector_id", "192.0.2.55"):
        assert forbidden not in html


def test_empty_collectors_page_has_a_fixed_message():
    html = render(())
    assert "No collectors enrolled" in html

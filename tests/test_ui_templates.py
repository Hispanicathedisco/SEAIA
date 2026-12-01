"""Narrow UI tests: local-only assets, accessibility hooks, safe CSS, route wiring.

Jinja-only (FastAPI is not installed in the offline test environment), plus
source/AST checks of app/main.py.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

import markupsafe
import pytest
from jinja2 import Environment, FileSystemLoader, select_autoescape

import app.incident_page as ip
from tests.test_incident_page import (ALLOWED_CLASS_TOKENS, class_tokens,
                                      incident_dict, page_for, render_incident)

APP = Path(__file__).resolve().parents[1] / "app"
TEMPLATES = APP / "templates"
CSS = APP / "static" / "seaia.css"
INVESTIGATION_JS = APP / "static" / "investigation.js"
MAIN = APP / "main.py"
TEMPLATE_NAMES = ("base.html", "index.html", "upload.html", "incident.html", "collectors.html",
                  "ai_service.html")


def env():
    return Environment(loader=FileSystemLoader(str(TEMPLATES)),
                       autoescape=select_autoescape(["html"]))


def render(name, **context):
    return env().get_template(name).render(**context)


def read(name):
    return (TEMPLATES / name).read_text(encoding="utf-8")


# ----------------------------- assets stay local ---------------------------

def test_local_assets_exist_and_are_linked_only_where_needed():
    assert CSS.is_file()
    assert INVESTIGATION_JS.is_file()
    html = render("upload.html", user="u")
    assert html.count('<link rel="stylesheet" href="/static/seaia.css">') == 1
    assert len(re.findall(r"<link\b", html)) == 1
    assert "investigation.js" not in html
    incident = render_incident(page_for("open"))
    assert incident.count('<script src="/static/investigation.js" defer></script>') == 1


@pytest.mark.parametrize("name", TEMPLATE_NAMES)
def test_templates_have_no_external_or_inline_assets(name):
    text = read(name)
    assert not re.search(r"https?://|(?<![:\w])//[A-Za-z]", text)
    for forbidden in ("<style", "<img", "<iframe", "<object", "<embed",
                      "@import", "srcset", "<svg"):
        assert forbidden not in text.lower(), forbidden
    scripts = re.findall(r'<script\s+src="([^"]+)"\s+defer></script>', text)
    assert scripts == (["/static/investigation.js"] if name == "incident.html" else [])
    assert not re.search(r"<script(?!\s+src=)", text, re.IGNORECASE)
    assert not re.search(r"\sstyle\s*=", text)
    assert not re.search(r"\bon[a-z]+\s*=", text)


def test_css_is_presentation_only_and_loads_nothing_remote():
    css = CSS.read_text(encoding="utf-8")
    assert not re.search(r"https?:|//[A-Za-z]|@import|@font-face|url\(|expression\(|javascript:",
                         css, re.IGNORECASE)
    assert "<" not in css
    for secretish in ("password", "api_key", "token", "SEAIA_"):
        assert secretish.lower() not in css.lower()


def test_css_defines_every_class_the_templates_use_as_a_literal():
    css = CSS.read_text(encoding="utf-8")
    defined = set(re.findall(r"\.([A-Za-z][A-Za-z0-9_-]*)", css))
    used = set()
    for name in TEMPLATE_NAMES:
        for value in re.findall(r'class="([^"{]*)"', read(name)):
            used.update(value.split())
    missing = {c for c in used if c not in defined}
    # Helper classes are styled through element/attribute rules instead.
    assert missing <= {"nav"}, missing
    for token in ("sev-high", "sev-medium", "sev-low", "sev-info", "sev-unknown",
                  "status-open", "status-investigated", "status-error", "status-other"):
        assert token in defined


def test_css_is_responsive_and_has_focus_and_skip_link_rules():
    css = CSS.read_text(encoding="utf-8")
    assert "@media (max-width: 860px)" in css and "@media (max-width: 480px)" in css
    assert ":focus-visible" in css and ".skip-link:focus" in css
    assert "overflow-x: auto" in css and "minmax(0, 1fr)" in css
    assert "system-ui" in css


# ------------------------------ accessibility ------------------------------

def test_base_has_viewport_skip_link_landmarks_and_branding():
    html = render("upload.html", user="analyst")
    assert '<meta name="viewport" content="width=device-width, initial-scale=1">' in html
    assert '<a class="skip-link" href="#main">' in html and 'id="main"' in html
    assert 'aria-label="Primary"' in html
    assert "SEAIA" in html and "Security Endpoint AI Agent" in html
    assert html.index('class="skip-link"') < html.index("<nav")


@pytest.mark.parametrize("template,current", [
    ("index.html", "Incidents"), ("collectors.html", "Collectors"),
    ("upload.html", "Upload Telemetry"), ("ai_service.html", "AI service")])
def test_active_navigation_uses_aria_current(template, current):
    html = render(template, user="u", incidents=[], collectors=[], ai_service=None)
    links = re.findall(r'<a class="nav-link" href="([^"]*)"([^>]*)>([^<]*)</a>', html)
    assert [t for _, _, t in links] == ["Incidents", "Collectors", "AI service", "Upload Telemetry"]
    flagged = [t for _, attrs, t in links if 'aria-current="page"' in attrs]
    assert flagged == [current]


def test_incident_page_marks_incidents_navigation_current():
    html = render_incident(page_for("open"))
    assert re.search(r'href="/" aria-current="page">Incidents</a>', html)


def test_scrollable_regions_are_keyboard_reachable_and_named():
    from tests.test_incident_page import report_text, row
    html = render_incident(page_for("investigated", rows=[row(report_text())]))
    regions = re.findall(r'<div class="table-scroll"[^>]*>', html)
    assert len(regions) >= 3          # timeline, evidence, telemetry
    for region in regions:
        assert 'tabindex="0"' in region and 'role="region"' in region and "aria-label=" in region
    assert 'scope="col"' in html


# --------------------------------- upload page ------------------------------

def test_upload_page_content_and_form():
    html = render("upload.html", user="u", csrf_token="token")
    assert re.search(r'<label class="field-label" for="payload">Telemetry JSON</label>', html)
    assert re.search(r'<textarea id="payload" name="payload"', html)
    assert '<form class="card" method="post" action="/upload">' in html
    assert 'name="csrf_token" value="token"' in html
    assert "Import Telemetry</button>" in html
    assert "The default request limit is 2 MiB; deployments may configure a different limit." in html
    assert "events" in html and "list of events" in html
    lowered = html.lower()
    for word in ("secrets", "credentials", "api keys"):
        assert word in lowered
    assert html.count("<form") == 1 and "method=\"get\"" not in lowered


# ---------------------------- index and incident pages ----------------------

def test_index_empty_state_has_an_upload_action():
    html = render("index.html", user="u", incidents=())
    assert "No incidents yet." in html
    assert '<a class="button button-primary" href="/upload">Upload Telemetry</a>' in html
    assert "<table" not in html


def test_index_rows_link_id_and_title_and_show_badges_only_from_fixed_fields():
    rows = ip.build_index_rows([
        {"id": 7, "rule": "R1", "host": "H", "pid": None, "severity": "high",
         "status": "open", "title": "Encoded PowerShell"}])
    html = render("index.html", user="u", incidents=rows)
    assert html.count('href="/incident/7"') == 2
    assert '<span class="badge sev-high">high</span>' in html
    assert '<span class="badge status-open">open</span>' in html
    assert "None" not in html
    assert class_tokens(html) <= ALLOWED_CLASS_TOKENS


def test_index_does_not_invent_counts_or_statistics():
    html = render("index.html", user="u", incidents=ip.build_index_rows([incident_dict()]))
    lowered = html.lower()
    for word in ("total", "statistic", "trend", "uptime"):
        assert word not in lowered
    assert not re.search(r"\b\d+\s+(open|incidents?|high|alerts?)\b", lowered)


def test_incident_page_structure_and_primary_action():
    html = render_incident(page_for("open"))
    assert '<a class="back-link" href="/">' in html and "Back to incidents" in html
    assert 'class="meta-grid"' in html
    assert re.search(r'<form method="post" action="/incident/1/investigate" data-investigation-form>\s*'
                     r'<button type="submit" class="button button-primary" data-investigation-submit>'
                     r'Run agent investigation</button>', html)
    assert "approved read-only tools" in html
    assert html.count("<form") == 1


def test_investigation_progress_dialog_is_accessible_and_script_is_safe():
    html = render_incident(page_for("open"))
    assert 'data-investigation-overlay hidden' in html
    assert 'role="dialog" aria-modal="true"' in html
    assert 'aria-labelledby="investigation-running-title"' in html
    assert "Agent is running" in html
    assert 'class="investigation-dots"' in html
    assert 'class="investigation-progress"' in html
    source = INVESTIGATION_JS.read_text(encoding="utf-8")
    assert 'form.addEventListener("submit"' in source
    assert "overlay.hidden = false" in source
    assert "submit.disabled = true" in source
    for forbidden in ("innerHTML", "outerHTML", "eval(", "document.write", "fetch("):
        assert forbidden not in source


def test_current_failed_and_historical_panels_are_distinct():
    from tests.test_incident_page import failure_view, report_text, row
    current = render_incident(page_for("investigated", rows=[row(report_text())]))
    assert "panel panel-current" in current and "panel-historical" not in current
    failed = render_incident(page_for("error", failure=failure_view(), rows=[row(report_text())]))
    assert "panel panel-error" in failed and "panel panel-historical" in failed
    assert "panel-current" not in failed


def test_report_sections_keep_their_order():
    from tests.test_incident_page import report_text, row
    html = render_incident(page_for("investigated", rows=[row(report_text())]))
    order = ["Summary.", "Observations (facts)", "Interpretations (model reasoning)",
             "Timeline", "Evidence", "Recommended next steps", "Uncertainty note:",
             "Telemetry for this incident", "Tool-call audit"]
    positions = [html.index(marker) for marker in order]
    assert positions == sorted(positions)


def test_hostile_text_stays_escaped_in_the_new_markup():
    bad = "<b>x</b>"
    html = render("upload.html", user=bad)
    assert str(markupsafe.escape(bad)) in html and bad not in html


# ---------------------------------- main.py wiring --------------------------

def test_static_mount_and_route_authentication_are_wired():
    source = MAIN.read_text(encoding="utf-8")
    assert 'app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")' in source
    tree = ast.parse(source)
    routes = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for deco in node.decorator_list:
                if (isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute)
                        and isinstance(deco.func.value, ast.Name) and deco.func.value.id == "app"
                        and deco.func.attr in ("get", "post")):
                    routes[(deco.func.attr, deco.args[0].value)] = ast.get_source_segment(source, node)
    assert set(routes) == {("get", "/healthz"), ("get", "/"), ("get", "/upload"),
                           ("get", "/collectors"), ("get", "/ai-service"),
                           ("post", "/upload"), ("get", "/incident/{incident_id}"),
                           ("post", "/incident/{incident_id}/investigate"),
                           ("post", "/incident/{incident_id}/chat")}
    for key, body in routes.items():
        if key != ("get", "/healthz"):
            assert "Depends(require_auth)" in body, key
    assert (CSS.parent / "seaia.css").is_file()


def test_route_inventory_is_the_analyst_routes_plus_exactly_one_included_collector_router():
    """Task 18: the analyst decorators above are unchanged; the collector prefix arrives only through
    the single ``app.include_router(collector_router)`` call (its four POST routes and fixed-404 sink
    are pinned in tests/test_collector_isolation.py and tests/test_collector_api_static.py)."""
    tree = ast.parse(MAIN.read_text(encoding="utf-8"))
    includes = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr == "include_router"]
    assert len(includes) == 1 and ast.unparse(includes[0].args[0]) == "collector_router"
    decorated = [d for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                 for d in n.decorator_list]
    assert len(decorated) == 9                                     # + AI service, collector health, incident chat POST

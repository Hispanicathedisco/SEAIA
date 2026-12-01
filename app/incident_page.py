"""Framework-independent presentation models for the incident pages.

Nothing here imports FastAPI/Starlette, a model client, or the network. The
route hands templates ONLY these view models:

* ``FailureView``  - the only failure data a template can see. It is built
  only from a successfully revalidated ``StoredFailure`` and carries a fixed,
  server-chosen message, the fixed category code, the 12-character reference,
  a fixed retry sentence and a formatted UTC time. It never carries the
  reason code, details, model identifier, ids, or the original objects.
* ``ReportView``   - ``InvestigationReport.model_dump(mode="json")`` of a
  stored report that passed revalidation, plus a bounded model label.
* CSS class names come only from fixed server-side mappings; untrusted values
  (severity, status, ...) are shown as escaped text and never become classes.

Stored assessment rows are untrusted: legacy, corrupt or oversized content
turns into a fixed "unavailable" message and no parse or validation error text
is ever exposed. Stored rows are never modified here.
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from pydantic import ValidationError

from . import db
from .models import InvestigationReport
from .report_validation import FailureCategory

# ------------------------------- fixed wording ------------------------------

CATEGORY_MESSAGES: Dict[FailureCategory, str] = {
    FailureCategory.EMPTY_OUTPUT:
        "The model returned no report.",
    FailureCategory.OVERSIZED_OUTPUT:
        "The model's report was too large to accept.",
    FailureCategory.INVALID_JSON:
        "The model's report was not valid JSON.",
    FailureCategory.NOT_AN_OBJECT:
        "The model's report was not in the expected format.",
    FailureCategory.SCHEMA_INVALID:
        "The model's report did not match the required structure.",
    FailureCategory.CITATION_INVALID:
        "The model's report cited evidence that was not available to it.",
    FailureCategory.EVIDENCE_POLICY:
        "The model's report did not cite the evidence that is required.",
    FailureCategory.MODEL_PROTOCOL:
        "The model did not follow the investigation protocol.",
    FailureCategory.MODEL_CLIENT:
        "The model service could not complete the request.",
}
if set(CATEGORY_MESSAGES) != set(FailureCategory):          # exhaustive, at import
    raise RuntimeError("CATEGORY_MESSAGES must cover every FailureCategory")

RETRY_MAY_HELP = "Retrying may succeed."
RETRY_UNLIKELY = "Retrying is unlikely to help unless the data or configuration changes."
GENERIC_FAILURE_TEXT = ("The last investigation attempt did not complete. "
                        "No further diagnostic is available.")
REPORT_UNAVAILABLE_TEXT = "The stored report cannot be displayed."
NOTE_AFTER_FAILURE = ("This report was saved before the failed attempt above. "
                      "It is not the result of that attempt.")
NOTE_NOT_REINVESTIGATED = ("This incident has not been investigated since this "
                           "report was saved. It is not a current result.")
NOTE_CURRENT_UNAVAILABLE = ("The current stored report is unavailable. This is "
                            "an earlier report and is not the current result.")

# Fixed CSS-class mappings: the ONLY source of class-attribute values.
SEVERITY_CLASSES = {"high": "sev-high", "medium": "sev-medium",
                    "low": "sev-low", "info": "sev-info"}
SEVERITY_CLASS_UNKNOWN = "sev-unknown"
STATUS_CLASSES = {db.STATUS_OPEN: "status-open",
                  db.STATUS_INVESTIGATED: "status-investigated",
                  db.STATUS_ERROR: "status-error",
                  db.STATUS_ERROR_UNRECORDED: "status-error"}
STATUS_CLASS_UNKNOWN = "status-other"

MAX_TEXT_CHARS = 1000
MAX_PREVIEW_CHARS = 400
_REFERENCE_RE = re.compile(r"[0-9a-f]{12}")
_MODEL_LABEL_RE = re.compile(r"[A-Za-z0-9._:/-]{1,128}")

KIND_OPEN = "open"
KIND_INVESTIGATED = "investigated"
KIND_ERROR = "error"
KIND_ERROR_UNRECORDED = "error_unrecorded"
KIND_OTHER = "other"


# ------------------------------- view models --------------------------------

@dataclass(frozen=True, slots=True)
class FailureView:
    message: str
    category: str
    reference: str
    retry_note: str
    occurred_at: Optional[str]


@dataclass(frozen=True, slots=True)
class ReportView:
    report: Dict[str, Any]
    model_label: Optional[str]
    recorded_at: Optional[str]


@dataclass(frozen=True, slots=True)
class AuditRowView:
    id: str
    tool_name: str
    args: str
    result: str
    error: str
    ts: str


@dataclass(frozen=True, slots=True)
class IncidentHeaderView:
    id: int
    title: str
    rule: str
    host: str
    pid: Optional[int]
    severity: str
    severity_class: str
    status: str
    status_class: str
    status_kind: str


@dataclass(frozen=True, slots=True)
class IncidentPageView:
    header: IncidentHeaderView
    failure: Optional[FailureView]
    failure_is_generic: bool
    current_report: Optional[ReportView]
    current_report_unavailable: bool
    previous_report: Optional[ReportView]
    previous_report_note: str
    events: Tuple[Dict[str, Any], ...]
    tool_calls: Tuple[AuditRowView, ...]


@dataclass(frozen=True, slots=True)
class IndexRowView:
    id: int
    rule: str
    rule_label: str
    host: str
    pid: Optional[int]
    severity: str
    severity_class: str
    status: str
    status_class: str
    title: str


# --------------------------------- helpers ----------------------------------

def status_kind(status: Any) -> str:
    return {db.STATUS_OPEN: KIND_OPEN, db.STATUS_INVESTIGATED: KIND_INVESTIGATED,
            db.STATUS_ERROR: KIND_ERROR,
            db.STATUS_ERROR_UNRECORDED: KIND_ERROR_UNRECORDED}.get(status, KIND_OTHER) \
        if isinstance(status, str) else KIND_OTHER


def severity_class(severity: Any) -> str:
    if isinstance(severity, str):
        return SEVERITY_CLASSES.get(severity, SEVERITY_CLASS_UNKNOWN)
    return SEVERITY_CLASS_UNKNOWN


def status_class(status: Any) -> str:
    if isinstance(status, str):
        return STATUS_CLASSES.get(status, STATUS_CLASS_UNKNOWN)
    return STATUS_CLASS_UNKNOWN


def _text(value: Any, limit: int = MAX_TEXT_CHARS) -> str:
    """Plain, bounded text. Never interpreted; escaping is the template's job."""
    if value is None:
        return ""
    return str(value)[:limit]


def _int_or_none(value: Any) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def format_utc(value: Any) -> Optional[str]:
    """Format a stored ISO-8601 timestamp as UTC, or None if it isn't one."""
    if not isinstance(value, str) or not 1 <= len(value) <= 40:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _model_label(model: Any) -> Optional[str]:
    if isinstance(model, str) and _MODEL_LABEL_RE.fullmatch(model):
        return model
    return None


# ------------------------------- failure view --------------------------------

def build_failure_view(stored: Any) -> Optional[FailureView]:
    """Build the narrow failure view from a revalidated ``StoredFailure``.

    Returns None (callers then show the GENERIC panel) for anything that is not
    a fully valid stored failure; no reference is ever invented.
    """
    if not isinstance(stored, db.StoredFailure):
        return None
    failure = stored.failure
    category = getattr(failure, "category", None)
    if not isinstance(category, FailureCategory):
        return None                       # unknown category strings are never accepted
    message = CATEGORY_MESSAGES.get(category)
    reference = getattr(failure, "correlation_id", None)
    retryable = getattr(failure, "retryable", None)
    if (message is None or not isinstance(reference, str)
            or not _REFERENCE_RE.fullmatch(reference)
            or not isinstance(retryable, bool)):
        return None
    return FailureView(
        message=message,
        category=category.value,
        reference=reference,
        retry_note=RETRY_MAY_HELP if retryable else RETRY_UNLIKELY,
        occurred_at=format_utc(stored.created_ts),
    )


def load_failure_view(incident_id: int) -> Optional[FailureView]:
    """The latest stored typed failure for the incident, or None (generic)."""
    try:
        stored = db.latest_failure(incident_id)
    except Exception:  # noqa: BLE001 - corrupt/unreadable => generic, nothing exposed
        return None
    if stored is None or stored.incident_id != incident_id:
        return None
    return build_failure_view(stored)


# ------------------------------- report view ---------------------------------

def _strict_loads(text: str) -> Any:
    def reject_duplicates(pairs):
        result: Dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    def reject_constant(_name):
        raise ValueError("non-finite number")

    def parse_float(text_value):
        number = float(text_value)
        if not math.isfinite(number):
            raise ValueError("non-finite number")
        return number

    return json.loads(text, object_pairs_hook=reject_duplicates,
                      parse_constant=reject_constant, parse_float=parse_float)


def build_report_view(row: Any) -> Optional[ReportView]:
    """Revalidate one raw stored assessment row; None if it cannot be shown.

    Only ``InvestigationReport.model_dump(mode="json")`` ever leaves this
    function. Parse and validation problems are swallowed, never exposed.
    """
    if not isinstance(row, Mapping):
        return None
    raw = row.get("report_json")
    if not isinstance(raw, str):
        return None
    try:
        if len(raw.encode("utf-8")) > db.MAX_REPORT_JSON_BYTES:
            return None
        parsed = _strict_loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None
    try:
        report = InvestigationReport.model_validate(parsed)
    except ValidationError:
        return None
    return ReportView(report=report.model_dump(mode="json"),
                      model_label=_model_label(row.get("model")),
                      recorded_at=format_utc(row.get("ts")))


def _first_valid_report(rows: Iterable[Mapping]) -> Optional[ReportView]:
    for row in rows:
        view = build_report_view(row)
        if view is not None:
            return view
    return None


# --------------------------------- the page -----------------------------------

def _audit_row(row: Mapping) -> AuditRowView:
    return AuditRowView(
        id=_text(row.get("id"), 20),
        tool_name=_text(row.get("tool_name"), 128),
        args=_text(row.get("args"), MAX_PREVIEW_CHARS),
        result=_text(row.get("result"), MAX_PREVIEW_CHARS),
        error=_text(row.get("error"), MAX_PREVIEW_CHARS),
        ts=_text(row.get("ts"), 40),
    )


def build_incident_page(incident: Mapping, events: Iterable[Mapping],
                        tool_calls: Iterable[Mapping],
                        failure: Optional[FailureView],
                        assessment_rows: Iterable[Mapping]) -> IncidentPageView:
    """Pure assembly of the page from already-fetched data.

    ``failure`` is honoured ONLY for status ``error``; for ``error_unrecorded``
    (and everything else) any supplied failure is ignored, so an older stored
    failure can never stand in for a newer unrecorded error.
    """
    status = incident.get("status")
    kind = status_kind(status)
    rows = list(assessment_rows)[:db.MAX_RECENT_ASSESSMENTS]

    shown_failure: Optional[FailureView] = None
    generic = False
    current: Optional[ReportView] = None
    unavailable = False
    previous: Optional[ReportView] = None
    note = ""

    if kind == KIND_INVESTIGATED:
        # The newest row is the current report only if it validates.
        current = build_report_view(rows[0]) if rows else None
        unavailable = current is None
        if unavailable:
            previous = _first_valid_report(rows[1:])
            note = NOTE_CURRENT_UNAVAILABLE
    elif kind == KIND_ERROR:
        shown_failure = failure if isinstance(failure, FailureView) else None
        generic = shown_failure is None
        previous = _first_valid_report(rows)
        note = NOTE_AFTER_FAILURE
    elif kind == KIND_ERROR_UNRECORDED:
        generic = True
        previous = _first_valid_report(rows)
        note = NOTE_AFTER_FAILURE
    else:                                  # open or unknown: no current result
        previous = _first_valid_report(rows)
        note = NOTE_NOT_REINVESTIGATED

    if previous is None:
        note = ""

    header = IncidentHeaderView(
        id=_int_or_none(incident.get("id")) or 0,
        title=_text(incident.get("title")),
        rule=_text(incident.get("rule")),
        host=_text(incident.get("host")),
        pid=_int_or_none(incident.get("pid")),
        severity=_text(incident.get("severity"), 64),
        severity_class=severity_class(incident.get("severity")),
        status=_text(status, 64),
        status_class=status_class(status),
        status_kind=kind,
    )
    return IncidentPageView(
        header=header,
        failure=shown_failure,
        failure_is_generic=generic,
        current_report=current,
        current_report_unavailable=unavailable,
        previous_report=previous,
        previous_report_note=note,
        events=tuple(dict(e) for e in events),
        tool_calls=tuple(_audit_row(t) for t in tool_calls),
    )


def load_incident_page(incident_id: int) -> Optional[IncidentPageView]:
    """Fetch everything for one incident page; None if the incident is missing."""
    incident = db.get_incident(incident_id)
    if not incident:
        return None
    kind = status_kind(incident.get("status"))
    try:
        events = db.get_events_for_incident(incident_id)
    except (ValueError, TypeError):
        events = []
    failure = load_failure_view(incident_id) if kind == KIND_ERROR else None
    return build_incident_page(
        incident, events, db.list_tool_calls(incident_id), failure,
        db.recent_assessment_rows(incident_id, db.MAX_RECENT_ASSESSMENTS))


def build_index_rows(incidents: Iterable[Mapping]) -> Tuple[IndexRowView, ...]:
    rule_labels = {
        "R1_encoded_powershell": "Encoded PowerShell",
        "R2_suspicious_process_outbound": "Suspicious process with outbound connection",
        "R3_repeated_logon_failures": "Repeated logon failures",
    }
    rows: List[IndexRowView] = []
    for item in incidents:
        rule = _text(item.get("rule"))
        rows.append(IndexRowView(
            id=_int_or_none(item.get("id")) or 0,
            rule=rule,
            rule_label=rule_labels.get(rule, "Detection rule"),
            host=_text(item.get("host")),
            pid=_int_or_none(item.get("pid")),
            severity=_text(item.get("severity"), 64),
            severity_class=severity_class(item.get("severity")),
            status=_text(item.get("status"), 64),
            status_class=status_class(item.get("status")),
            title=_text(item.get("title")),
        ))
    return tuple(rows)

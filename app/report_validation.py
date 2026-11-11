"""Typed investigation outcomes and strict final-report validation.

``validate_final_report`` turns the model's final text into EXACTLY one of:

* ``InvestigationSuccess`` - a validated ``InvestigationReport`` whose every
  citation is a telemetry id the model was actually shown; or
* ``InvestigationFailure`` - a typed failure with fixed vocabularies only.

Nothing is repaired or extracted from bad output, and no successful-looking
report is ever manufactured. Failure objects hold no model text, telemetry,
prompt, provider state, Pydantic message/input, model-chosen key names, or
(for citation failures) the offending ids.

Validation order:
  1 missing/blank text -> 2 UTF-8 size (<= 64 KiB) -> 3 strict JSON ->
  4 JSON object -> 5 InvestigationReport schema -> 6 citation membership ->
  7 evidence-required policy.
"""
from __future__ import annotations

import json
import math
import re
import secrets
from dataclasses import dataclass
from enum import Enum
from typing import AbstractSet, Any, ClassVar, Optional, Tuple, Union

from pydantic import ValidationError

from .model_client import ModelClientError
from .models import InvestigationReport

MAX_REPORT_JSON_BYTES = 64 * 1024
MAX_FAILURE_DETAILS = 20
MAX_PATH_INDEX = 999

_REASON_RE = re.compile(r"[a-z0-9_]{1,64}")
_CODE_RE = re.compile(r"[a-z0-9_]{1,64}")
_PATH_RE = re.compile(r"[A-Za-z0-9_.\[\]<>?$]{1,120}")
_CORRELATION_RE = re.compile(r"[0-9a-f]{12}")
_PYDANTIC_TYPE_RE = re.compile(r"[a-z_]{1,40}")


class FailureCategory(str, Enum):
    EMPTY_OUTPUT = "empty_output"
    OVERSIZED_OUTPUT = "oversized_output"
    INVALID_JSON = "invalid_json"
    NOT_AN_OBJECT = "not_an_object"
    SCHEMA_INVALID = "schema_invalid"
    CITATION_INVALID = "citation_invalid"
    EVIDENCE_POLICY = "evidence_policy"
    MODEL_PROTOCOL = "model_protocol"
    MODEL_CLIENT = "model_client"


@dataclass(frozen=True)
class FailureDetail:
    """One bounded diagnostic from fixed vocabularies. ``number`` is a small
    count or HTTP status (0-999), never an identifier."""
    path: str
    code: str
    number: Optional[int] = None

    def __post_init__(self) -> None:
        if not (isinstance(self.path, str) and _PATH_RE.fullmatch(self.path)):
            raise ValueError("invalid failure-detail path")
        if not (isinstance(self.code, str) and _CODE_RE.fullmatch(self.code)):
            raise ValueError("invalid failure-detail code")
        if self.number is not None and (
                isinstance(self.number, bool) or not isinstance(self.number, int)
                or not 0 <= self.number <= 999):
            raise ValueError("invalid failure-detail number")


@dataclass(frozen=True)
class InvestigationSuccess:
    """A validated report plus the sorted ids the model could see (for audit)."""
    report: InvestigationReport
    evidence_ids: Tuple[int, ...]

    ok: ClassVar[bool] = True

    def __post_init__(self) -> None:
        if not isinstance(self.report, InvestigationReport):
            raise TypeError("report must be an InvestigationReport")
        ids = self.evidence_ids
        if not isinstance(ids, tuple) or any(
                isinstance(i, bool) or not isinstance(i, int) or i <= 0
                for i in ids) or list(ids) != sorted(set(ids)):
            raise ValueError("evidence_ids must be a sorted tuple of unique "
                             "positive ints")


@dataclass(frozen=True)
class InvestigationFailure:
    """A typed failure. Safe to persist or show: fixed vocabularies only."""
    category: FailureCategory
    reason: str
    correlation_id: str
    retryable: bool = False
    details: Tuple[FailureDetail, ...] = ()

    ok: ClassVar[bool] = False

    def __post_init__(self) -> None:
        if not isinstance(self.category, FailureCategory):
            raise TypeError("category must be a FailureCategory")
        if not (isinstance(self.reason, str) and _REASON_RE.fullmatch(self.reason)):
            raise ValueError("invalid failure reason code")
        if not (isinstance(self.correlation_id, str)
                and _CORRELATION_RE.fullmatch(self.correlation_id)):
            raise ValueError("invalid correlation id")
        if not isinstance(self.retryable, bool):
            raise TypeError("retryable must be a bool")
        if (not isinstance(self.details, tuple)
                or len(self.details) > MAX_FAILURE_DETAILS
                or not all(isinstance(d, FailureDetail) for d in self.details)):
            raise ValueError("details must be a bounded tuple of FailureDetail")

    @property
    def public_message(self) -> str:
        """The only text intended for users: category and reference."""
        return f"{self.category.value} (ref {self.correlation_id})"


InvestigationOutcome = Union[InvestigationSuccess, InvestigationFailure]


def new_failure(category: FailureCategory, reason: str, *,
                details: Tuple[FailureDetail, ...] = (),
                retryable: bool = False,
                correlation_id: Optional[str] = None) -> InvestigationFailure:
    return InvestigationFailure(
        category=category, reason=reason,
        correlation_id=correlation_id or secrets.token_hex(6),
        retryable=retryable, details=details)


def failure_from_model_error(exc: ModelClientError) -> InvestigationFailure:
    """Keep only the client error's safe category, reason code, status,
    correlation id and retryable flag. Provider text never exists on it."""
    if not isinstance(exc, ModelClientError):
        raise TypeError("expected a ModelClientError")
    details = []
    if exc.reason:
        details.append(FailureDetail("model", exc.reason))
    if exc.status_code is not None:
        details.append(FailureDetail("model", "http_status", exc.status_code))
    return new_failure(FailureCategory.MODEL_CLIENT, f"model_{exc.category}",
                       details=tuple(details), retryable=exc.retryable,
                       correlation_id=exc.correlation_id)


# ------------------------------ strict JSON ---------------------------------

class _StrictJSONError(ValueError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise _StrictJSONError("duplicate_key")
        result[key] = value
    return result


def _reject_constant(_name):
    raise _StrictJSONError("non_finite_number")


def _parse_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise _StrictJSONError("non_finite_number")
    return value


_JSON_TYPE_REASONS = (
    (list, "json_array"), (str, "json_string"), (bool, "json_boolean"),
    (int, "json_number"), (float, "json_number"), (type(None), "json_null"),
)


def _parse_strict(text: str):
    """Return (value, None) or (None, failure_reason). No repair, no extraction."""
    if text.startswith("\ufeff"):
        return None, "bom_prefixed"
    stripped = text.lstrip()
    if stripped.startswith("```") or stripped.startswith("~~~"):
        return None, "code_fence"
    try:
        value = json.loads(text, object_pairs_hook=_reject_duplicate_keys,
                           parse_constant=_reject_constant,
                           parse_float=_parse_float)
    except _StrictJSONError as exc:
        return None, exc.reason
    except json.JSONDecodeError:
        return None, "syntax_error"
    except RecursionError:
        return None, "nesting_too_deep"
    except ValueError:                  # e.g. integer digit-limit errors
        return None, "integer_too_large"
    return value, None


# --------------------------- schema diagnostics -----------------------------

_TOP_FIELDS = frozenset(InvestigationReport.model_fields)
_CHILD_FIELDS = {
    "timeline": frozenset({"ts", "event"}),
    "evidence": frozenset({"telemetry_id", "why"}),
}
_NO_FIELDS: frozenset = frozenset()


def safe_error_path(loc) -> str:
    """Allowlisted path: known field names and bounded list indexes only.
    Any model-controlled component becomes the fixed placeholder."""
    allowed = _TOP_FIELDS
    parts = []
    for component in loc:
        if isinstance(component, int) and not isinstance(component, bool):
            token = f"[{component}]" if 0 <= component <= MAX_PATH_INDEX else "[?]"
            parts.append(token)
            continue
        if isinstance(component, str) and component in allowed:
            parts.append(component)
            allowed = _CHILD_FIELDS.get(component, _NO_FIELDS)
        else:
            parts.append("<unknown>")
            allowed = _NO_FIELDS
    path = ""
    for token in parts:
        path += token if token.startswith("[") or not path else "." + token
    return path or "$"


def _schema_details(exc: ValidationError) -> Tuple[FailureDetail, ...]:
    details = []
    for error in exc.errors(include_url=False, include_context=False,
                            include_input=False):
        if len(details) >= MAX_FAILURE_DETAILS:
            break
        code = error.get("type")
        if not (isinstance(code, str) and _PYDANTIC_TYPE_RE.fullmatch(code)):
            code = "invalid"
        details.append(FailureDetail(safe_error_path(error.get("loc", ())), code))
    return tuple(details)


# ------------------------------- validation --------------------------------

def validate_final_report(text: Optional[str],
                          visible_ids: AbstractSet[int]) -> InvestigationOutcome:
    """Validate the model's final text. See the module docstring for the order."""
    if text is not None and not isinstance(text, str):
        raise TypeError("final text must be a str or None")

    # 1. missing / blank
    if text is None:
        return new_failure(FailureCategory.EMPTY_OUTPUT, "missing_text")
    if not text.strip():
        return new_failure(FailureCategory.EMPTY_OUTPUT, "blank_text")

    # 2. UTF-8 size
    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        return new_failure(FailureCategory.INVALID_JSON, "not_utf8")
    if size > MAX_REPORT_JSON_BYTES:
        return new_failure(FailureCategory.OVERSIZED_OUTPUT, "output_too_large")

    # 3. strict JSON
    value, bad_reason = _parse_strict(text)
    if bad_reason is not None:
        return new_failure(FailureCategory.INVALID_JSON, bad_reason)

    # 4. must be an object
    if not isinstance(value, dict):
        reason = next((r for t, r in _JSON_TYPE_REASONS if isinstance(value, t)),
                      "json_other")
        return new_failure(FailureCategory.NOT_AN_OBJECT, reason)

    # 5. schema
    try:
        report = InvestigationReport.model_validate(value)
    except ValidationError as exc:
        return new_failure(FailureCategory.SCHEMA_INVALID, "schema_violation",
                           details=_schema_details(exc))

    # 6. citation membership (ids are never echoed)
    invalid = sum(1 for c in report.evidence if c.telemetry_id not in visible_ids)
    if invalid:
        return new_failure(
            FailureCategory.CITATION_INVALID, "citation_not_visible",
            details=(FailureDetail("evidence", "invalid_citations", invalid),))

    # 7. evidence-required policy (no text sentinel, no low-confidence escape)
    if not visible_ids:
        return new_failure(FailureCategory.EVIDENCE_POLICY, "no_visible_evidence")
    if not report.evidence:
        return new_failure(FailureCategory.EVIDENCE_POLICY, "evidence_required")

    return InvestigationSuccess(report=report,
                                evidence_ids=tuple(sorted(set(visible_ids))))

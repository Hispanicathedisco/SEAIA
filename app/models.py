"""Pydantic schemas: telemetry input + tool argument validation.

Tool arguments are re-validated by Pydantic before execution — this is one of
the security checks described in section 3 of the Phase 2 report.
"""
from __future__ import annotations
import math
from datetime import datetime
from typing import Annotated, Any, List, Literal, Optional
from pydantic import (
    AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field,
    StringConstraints, create_model, field_validator, model_validator,
)
from pydantic_core import PydanticCustomError

from .telemetry.schema import FIELD_TYPES, UPLOAD_EXTENSION_FIELDS
from .telemetry.vocab import SERVER_OWNED_FIELDS


class _UploadEventCore(BaseModel):
    """The original analyst-upload fields, exactly as before (lenient types,
    naive timestamps accepted, ordinary unknown keys ignored). Server-owned
    field names are rejected up front."""

    @model_validator(mode="before")
    @classmethod
    def _reject_server_owned_fields(cls, data):
        if isinstance(data, dict) and any(
                isinstance(key, str) and key in SERVER_OWNED_FIELDS for key in data):
            raise PydanticCustomError("server_owned_field", "server_owned_field")
        return data

    timestamp: datetime
    host: str = Field(..., min_length=1, max_length=128)
    event_id: int
    event_type: str = Field(default="process")  # process|powershell|network|eventlog
    process: Optional[str] = Field(default=None, max_length=256)
    pid: Optional[int] = Field(default=None, ge=0, le=10_000_000)
    parent_pid: Optional[int] = Field(default=None, ge=0, le=10_000_000)
    parent_process: Optional[str] = Field(default=None, max_length=256)
    command_line: Optional[str] = Field(default="", max_length=8192)
    user: Optional[str] = Field(default=None, max_length=128)
    dest_ip: Optional[str] = Field(default=None, max_length=64)
    dest_port: Optional[int] = Field(default=None, ge=0, le=65535)


# PM1 Task 2: the analyst-upload model gains the same OPTIONAL, bounded live-telemetry
# fields as the collector contract (single source: app.telemetry.schema.FIELD_SPECS).
# Compatibility is deliberate and documented:
#   * every pre-existing input still validates exactly as before (naive timestamps
#     included); the new fields are all optional;
#   * ordinary unknown keys are still IGNORED (extra="ignore", the Pydantic default)
#     because analysts paste arbitrary exports; but a SERVER-OWNED field
#     (collector_id, batch_id, received_ts, ingest_source, ingest_batch_pk,
#     event_sha256, ts_epoch_us, ts_zone) is REJECTED, never silently dropped
#     (R-SCH-3), by a narrow pre-validation check on the upload base class;
#   * the new fields are not yet persisted or shown to the LLM tools/incident view.
TelemetryEvent = create_model(
    "TelemetryEvent",
    __base__=_UploadEventCore,
    __module__=__name__,
    **{name: (Optional[FIELD_TYPES[name]], None) for name in UPLOAD_EXTENSION_FIELDS},
)


# --- Tool argument schemas (validated server side) ---

class ProcessContextArgs(BaseModel):
    host: str = Field(..., min_length=1, max_length=128)
    pid: int = Field(..., ge=0, le=10_000_000)


MAX_SOURCE_EVENT_IDS = 100
MAX_SOURCE_EVENT_NUMBER = 65535
# Strict integer: rejects bool, float (even 1.0), numeric strings and null.
SourceEventNumber = Annotated[
    int, Field(strict=True, ge=0, le=MAX_SOURCE_EVENT_NUMBER)]


class RelatedEventsArgs(BaseModel):
    # Unknown arguments are rejected (not ignored) so a call using the retired
    # ambiguous name ``event_ids`` fails safely instead of silently running an
    # unfiltered, broader query.
    model_config = ConfigDict(extra="forbid")

    host: str = Field(..., min_length=1, max_length=128)
    start_time: datetime
    end_time: datetime
    # Windows/Sysmon/Event Log event NUMBERS (not SQLite telemetry IDs): a real
    # list of at most 100 strict integers in 0..65535. Nothing is truncated or
    # normalized; out-of-bounds input is rejected before any query runs.
    source_event_ids: List[SourceEventNumber] = Field(default_factory=list)

    @field_validator("source_event_ids", mode="before")
    @classmethod
    def _source_event_ids_is_a_bounded_list(cls, value):
        if not isinstance(value, list):
            raise ValueError("source_event_ids must be a JSON array")
        if len(value) > MAX_SOURCE_EVENT_IDS:
            raise ValueError(
                f"source_event_ids has more than {MAX_SOURCE_EVENT_IDS} entries")
        return value


class NetworkConnArgs(BaseModel):
    host: str = Field(..., min_length=1, max_length=128)
    pid: int = Field(..., ge=0, le=10_000_000)
    time_window_minutes: int = Field(default=30, ge=1, le=1440)


# --- Investigation report schemas (Task 2: strict LLM-output validation) ---
#
# The model's final report is UNTRUSTED. These schemas validate shape, types,
# and size only. They do NOT check that cited evidence IDs were actually
# retrieved during the investigation (that is Task 4), and they never strip,
# escape, or interpret text: HTML and prompt-injection strings are ordinary
# data and remain byte-for-byte intact. Display safety is Jinja autoescaping.
#
# Field names are the contract with templates/incident.html and must not change.

# Size ceilings (approved bounds).
MAX_SUMMARY_CHARS = 2000
MAX_UNCERTAINTY_CHARS = 1000
MAX_OBSERVATIONS = 30
MAX_OBSERVATION_CHARS = 1000
MAX_INTERPRETATIONS = 20
MAX_INTERPRETATION_CHARS = 1500
MAX_NEXT_STEPS = 20
MAX_NEXT_STEP_CHARS = 500
MAX_TIMELINE_ENTRIES = 100
MAX_TIMELINE_EVENT_CHARS = 1000
MAX_EVIDENCE_ENTRIES = 100          # limit AFTER de-duplication
MAX_EVIDENCE_RAW_ENTRIES = 200      # limit BEFORE de-duplication
MAX_EVIDENCE_WHY_CHARS = 1000
MAX_TIMESTAMP_INPUT_CHARS = 64      # raw ts strings only; ISO-8601 is far shorter
MAX_SQLITE_INTEGER = 2**63 - 1      # telemetry ids are SQLite INTEGER rowids


def _nonblank(value: str) -> str:
    """Reject whitespace-only text. Accepted values are returned UNCHANGED
    (no trimming, normalization, or escaping)."""
    if not value.strip():
        raise ValueError("must not be blank or whitespace-only")
    return value


def _text(max_length: int):
    """Strict, nonblank string type with a length ceiling.

    No int/float/bool/list -> str coercion. A value is nonblank only when
    ``value.strip()`` is non-empty; the stored value is never modified.
    """
    return Annotated[
        str,
        StringConstraints(strict=True, min_length=1, max_length=max_length),
        AfterValidator(_nonblank),
    ]


def _require_list(value: Any, max_raw: Optional[int] = None) -> Any:
    """Accept only a real list (not tuple/set/str/dict) for deterministic order.

    When ``max_raw`` is given, the raw length is checked here, BEFORE any
    item/nested validation runs, so an oversized list never costs per-item work.
    """
    if not isinstance(value, list):
        raise ValueError("must be a JSON array")
    if max_raw is not None and len(value) > max_raw:
        raise ValueError(f"has more than {max_raw} raw entries")
    return value


class TimelineEntry(BaseModel):
    """One timeline row. ``ts`` must be a timezone-aware timestamp.

    Naive datetimes, date-only strings, numbers (e.g. epoch seconds), and
    unparseable strings are rejected. In JSON mode (``model_dump(mode="json")``)
    ``ts`` serializes to an ISO-8601 string, which is what the template renders
    and what JSON persistence must store.
    """
    model_config = ConfigDict(extra="forbid")

    ts: AwareDatetime
    event: _text(MAX_TIMELINE_EVENT_CHARS)

    @field_validator("ts", mode="before")
    @classmethod
    def _ts_is_string_or_datetime(cls, value: Any) -> Any:
        if isinstance(value, datetime):
            return value
        if isinstance(value, str):
            if len(value) > MAX_TIMESTAMP_INPUT_CHARS:
                raise ValueError(
                    f"timestamp string exceeds {MAX_TIMESTAMP_INPUT_CHARS} characters")
            return value
        raise ValueError("ts must be a timezone-aware ISO-8601 timestamp string")


class EvidenceCitation(BaseModel):
    """A citation of one SQLite telemetry row.

    ``telemetry_id`` is ``telemetry.id`` and the ONLY citable identity. The
    Windows event number is ``source_event_id`` and is never citable. The
    retired key ``event_id`` is rejected as an unknown field.
    """
    model_config = ConfigDict(extra="forbid")

    # strict int: rejects bool, float (even 1.0), and numeric strings.
    telemetry_id: Annotated[int, Field(strict=True, gt=0, le=MAX_SQLITE_INTEGER)]
    why: _text(MAX_EVIDENCE_WHY_CHARS)


class InvestigationReport(BaseModel):
    """Validated LLM investigation report. Every field is required.

    Evidence de-duplication (documented behavior):
      * The raw ``evidence`` input may contain at most
        ``MAX_EVIDENCE_RAW_ENTRIES`` (200) entries; more is rejected before any
        normalization, so an oversized duplicate list cannot be used as a
        cheap resource-exhaustion vector.
      * Entries are de-duplicated by ``telemetry_id``. First-seen order is kept and
        the FIRST ``why`` wins; later duplicates are discarded even when their
        explanation differs (explanations are never merged or concatenated).
      * The de-duplicated list may contain at most ``MAX_EVIDENCE_ENTRIES``
        (100) unique entries; more is rejected.
    """
    model_config = ConfigDict(extra="forbid")

    summary: _text(MAX_SUMMARY_CHARS)
    severity: Literal["high", "medium", "low", "info"]
    confidence: float
    observations: Annotated[
        List[_text(MAX_OBSERVATION_CHARS)], Field(max_length=MAX_OBSERVATIONS)]
    interpretations: Annotated[
        List[_text(MAX_INTERPRETATION_CHARS)], Field(max_length=MAX_INTERPRETATIONS)]
    timeline: Annotated[List[TimelineEntry], Field(max_length=MAX_TIMELINE_ENTRIES)]
    evidence: List[EvidenceCitation]  # bounded by validators below (raw, then unique)
    recommended_next_steps: Annotated[
        List[_text(MAX_NEXT_STEP_CHARS)], Field(max_length=MAX_NEXT_STEPS)]
    uncertainty_note: _text(MAX_UNCERTAINTY_CHARS)

    @field_validator("confidence", mode="before")
    @classmethod
    def _confidence_is_finite_unit_number(cls, value: Any) -> float:
        # bool is a subclass of int, so it must be rejected explicitly first.
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("confidence must be a JSON number")
        try:
            number = float(value)
        except OverflowError as exc:  # absurdly large int
            raise ValueError("confidence is out of range") from exc
        if not math.isfinite(number):
            raise ValueError("confidence must be finite")
        if not 0.0 <= number <= 1.0:
            raise ValueError("confidence must be between 0.0 and 1.0 inclusive")
        return number

    # Raw-length guards (mode="before"): require a real list and enforce the
    # ceiling before any item/nested validation. The Field(max_length=...)
    # bounds on the annotations remain as defense in depth.
    @field_validator("observations", mode="before")
    @classmethod
    def _observations_raw_limit(cls, value: Any) -> Any:
        return _require_list(value, MAX_OBSERVATIONS)

    @field_validator("interpretations", mode="before")
    @classmethod
    def _interpretations_raw_limit(cls, value: Any) -> Any:
        return _require_list(value, MAX_INTERPRETATIONS)

    @field_validator("recommended_next_steps", mode="before")
    @classmethod
    def _next_steps_raw_limit(cls, value: Any) -> Any:
        return _require_list(value, MAX_NEXT_STEPS)

    @field_validator("timeline", mode="before")
    @classmethod
    def _timeline_raw_limit(cls, value: Any) -> Any:
        return _require_list(value, MAX_TIMELINE_ENTRIES)

    @field_validator("evidence", mode="before")
    @classmethod
    def _evidence_raw_limit(cls, value: Any) -> Any:
        # Raw ceiling (200) is higher than the post-dedup ceiling (100).
        return _require_list(value, MAX_EVIDENCE_RAW_ENTRIES)

    @field_validator("evidence", mode="after")
    @classmethod
    def _evidence_dedupe_and_limit(
            cls, value: List[EvidenceCitation]) -> List[EvidenceCitation]:
        seen = set()
        unique: List[EvidenceCitation] = []
        for citation in value:
            if citation.telemetry_id in seen:
                continue  # first-seen entry (and its explanation) wins
            seen.add(citation.telemetry_id)
            unique.append(citation)
        if len(unique) > MAX_EVIDENCE_ENTRIES:
            raise ValueError(
                f"evidence has more than {MAX_EVIDENCE_ENTRIES} unique entries")
        return unique

"""Strict live-telemetry contract (PM1 Tasks 2-3).

Part 1 - ``CollectorEvent``: the strict, bounded event schema (design 4).
Part 2 - wire models: batch envelope, acknowledgment, heartbeat, enrollment,
         rotation, with closed vocabularies (design 6).

Principles:

* Every collected value is UNTRUSTED. The collector contract is strict
  (``extra="forbid"``, strict types, bounded sizes, closed enums). Accepted
  text is stored exactly as sent.
* Errors exposed to callers are a fixed ``RejectionCode`` plus (at most) the
  name of a CONTRACT field. Pydantic messages and input values never leave
  this module, and attacker-chosen key names are never echoed.
* Server-owned fields can never be supplied by a client.
* Response models carry only bounded identifiers, counts, fixed enums and
  timestamps: no commands, configuration, rules, scripts, free text, or any
  checkpoint / cursor / offset / range / record-id / read-position field.

Pure Python + Pydantic; no framework, network, or application imports.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from enum import Enum
from typing import (Annotated, Any, Dict, List, Mapping, Optional, Sequence,
                    Tuple)

from pydantic import (AfterValidator, BaseModel, ConfigDict, Field,
                      ValidationError, create_model, field_validator,
                      model_validator)
from pydantic.types import Strict
from pydantic_core import PydanticCustomError

from . import normalize as nz
from .jsonstrict import StrictJsonError, parse_strict_json
from .normalize import NormalizationError
from .vocab import (SERVER_OWNED_FIELDS, AckOutcome, AnomalyKind, AuthResult,
                    Channel, CoverageState, DetectionState, Direction,
                    EventType, FileAction, HeartbeatCounter, Protocol,
                    QueueState, RegistryAction, RejectionCode, SignatureStatus,
                    Source, values)

SCHEMA_VERSION = 1
MAX_EVENT_CANONICAL_BYTES = 32 * 1024
MAX_PID = 10_000_000
MAX_PORT = 65_535
MAX_RECORD_ID = 2 ** 63 - 1
SCRIPT_TEXT_MAX_CHARS = 4096

# ============================================================================
# Part 1: events
# ============================================================================


@dataclass(frozen=True)
class FieldSpec:
    """One field of the collector event contract (the single source of truth
    for the model, ``contract_fields()``, and the analyst-upload extension)."""
    name: str
    kind: str                       # ts int text basename regex enum ip guid hex prefixed_hex bool channel
    required: bool = False
    low: Optional[int] = None
    high: Optional[int] = None
    max_chars: Optional[int] = None
    min_chars: int = 0
    ws: bool = False                # TAB / CR / LF allowed
    nonblank: bool = False
    values: Optional[Tuple[str, ...]] = None
    pattern: Optional[str] = None
    length: Optional[int] = None    # exact hex length


def _int(name, high, low=0, required=False):
    return FieldSpec(name, "int", required=required, low=low, high=high)


def _text(name, max_chars, min_chars=1, ws=False, nonblank=False):
    return FieldSpec(name, "text", max_chars=max_chars, min_chars=min_chars,
                     ws=ws, nonblank=nonblank)


def _enum(name, enum_cls, required=False):
    return FieldSpec(name, "enum", required=required,
                     values=tuple(sorted(values(enum_cls))))


_PROVIDER_PATTERN = r"[A-Za-z0-9 ._-]{1,128}"
_DETAIL_PATTERN = r"[A-Za-z0-9 ._:-]{1,64}"

FIELD_SPECS: Tuple[FieldSpec, ...] = (
    FieldSpec("ts", "ts", required=True),
    FieldSpec("host", "text", required=True, max_chars=128, min_chars=1, nonblank=True),
    _int("source_event_id", 65_535, required=True),
    _enum("event_type", EventType, required=True),
    FieldSpec("channel", "channel", required=True,
              values=tuple(sorted(values(Channel)))),
    FieldSpec("provider", "regex", pattern=_PROVIDER_PATTERN, max_chars=128),
    _int("source_record_id", MAX_RECORD_ID, required=True),
    FieldSpec("process", "basename", max_chars=256, min_chars=1),
    _text("image_path", 2048),
    _int("pid", MAX_PID),
    FieldSpec("process_guid", "guid"),
    _int("parent_pid", MAX_PID),
    FieldSpec("parent_process", "basename", max_chars=256, min_chars=1),
    _text("parent_image_path", 2048),
    FieldSpec("parent_process_guid", "guid"),
    _text("command_line", 8192, min_chars=0, ws=True),
    _text("user", 256),
    FieldSpec("sha256", "hex", length=64),
    FieldSpec("md5", "hex", length=32),
    FieldSpec("imphash", "hex", length=32),
    _enum("signature_status", SignatureStatus),
    _text("signer", 256),
    FieldSpec("src_ip", "ip"),
    _int("src_port", MAX_PORT),
    FieldSpec("dest_ip", "ip"),
    _int("dest_port", MAX_PORT),
    _enum("protocol", Protocol),
    _enum("direction", Direction),
    _text("dns_query", 253),
    _text("dns_result", 2048),
    _int("dns_status", 65_535),
    _text("file_path", 2048),
    _enum("file_action", FileAction),
    _text("registry_key", 2048),
    _text("registry_value", 1024, min_chars=0),
    _enum("registry_action", RegistryAction),
    _int("target_pid", MAX_PID),
    FieldSpec("target_process_guid", "guid"),
    _text("target_image_path", 2048),
    FieldSpec("granted_access", "prefixed_hex"),
    _int("logon_type", 20),
    _enum("auth_result", AuthResult),
    FieldSpec("auth_status", "prefixed_hex"),
    FieldSpec("detail_code", "regex", pattern=_DETAIL_PATTERN, max_chars=64),
    FieldSpec("script_block_id", "guid"),
    _text("script_path", 1024),
    _int("script_length", 100_000_000),
    FieldSpec("script_sha256", "hex", length=64),
    _text("script_text", SCRIPT_TEXT_MAX_CHARS, min_chars=0, ws=True),
    FieldSpec("script_text_truncated", "bool"),
)

CONTRACT_FIELD_NAMES = frozenset(spec.name for spec in FIELD_SPECS)
REQUIRED_FIELDS = tuple(spec.name for spec in FIELD_SPECS if spec.required)
_SPEC_BY_NAME = {spec.name: spec for spec in FIELD_SPECS}
assert not CONTRACT_FIELD_NAMES & SERVER_OWNED_FIELDS

# Fields TelemetryEvent (analyst upload) already defines with its own, lenient types.
_LEGACY_UPLOAD_FIELDS = frozenset({
    "ts", "host", "source_event_id", "event_type", "process", "pid", "parent_pid",
    "parent_process", "command_line", "user", "dest_ip", "dest_port"})
UPLOAD_EXTENSION_FIELDS = tuple(
    spec.name for spec in FIELD_SPECS if spec.name not in _LEGACY_UPLOAD_FIELDS)


def _guard(fn):
    """Turn a NormalizationError into a Pydantic custom error whose TYPE is
    the fixed rejection code (no message text, no input)."""
    def check(value):
        try:
            return fn(value)
        except NormalizationError as exc:
            raise PydanticCustomError(exc.code.value, exc.code.value) from None
    return check


def _annotation(spec: FieldSpec):
    kind = spec.kind
    if kind == "int":
        return Annotated[int, Field(strict=True, ge=spec.low, le=spec.high)]
    if kind == "bool":
        return Annotated[bool, Strict()]
    if kind == "ts":
        return Annotated[str, AfterValidator(_guard(lambda v: nz.normalize_timestamp(v).ts))]
    if kind == "text":
        return Annotated[str, AfterValidator(_guard(
            lambda v: nz.validate_text(v, max_chars=spec.max_chars, min_chars=spec.min_chars,
                                       allow_ws_controls=spec.ws, nonblank=spec.nonblank)))]
    if kind == "basename":
        def basename(v):
            nz.validate_text(v, max_chars=spec.max_chars, min_chars=spec.min_chars)
            if "\\" in v or "/" in v:
                raise NormalizationError(RejectionCode.INVALID_TEXT)
            return v
        return Annotated[str, AfterValidator(_guard(basename))]
    if kind == "regex":
        compiled = re.compile(spec.pattern)

        def pattern(v):
            nz.validate_text(v, max_chars=spec.max_chars, min_chars=1)
            if compiled.fullmatch(v) is None:
                raise NormalizationError(RejectionCode.INVALID_TEXT)
            return v
        return Annotated[str, AfterValidator(_guard(pattern))]
    if kind == "enum":
        allowed = frozenset(spec.values)
        return Annotated[str, AfterValidator(_guard(lambda v: nz.validate_enum(v, allowed)))]
    if kind == "channel":
        allowed = frozenset(spec.values)

        def channel(v):
            if v not in allowed:
                raise NormalizationError(RejectionCode.CHANNEL_NOT_ALLOWED)
            return v
        return Annotated[str, AfterValidator(_guard(channel))]
    if kind == "ip":
        return Annotated[str, AfterValidator(_guard(nz.normalize_ip))]
    if kind == "guid":
        return Annotated[str, AfterValidator(_guard(nz.normalize_guid))]
    if kind == "hex":
        return Annotated[str, AfterValidator(_guard(lambda v: nz.normalize_hex(v, spec.length)))]
    if kind == "prefixed_hex":
        return Annotated[str, AfterValidator(_guard(nz.validate_prefixed_hex))]
    raise AssertionError(f"unknown field kind {kind}")


FIELD_TYPES: Dict[str, Any] = {spec.name: _annotation(spec) for spec in FIELD_SPECS}


def _field_error(code: RejectionCode, field: str) -> PydanticCustomError:
    return PydanticCustomError(code.value, code.value, {"field": field})


class _EventBase(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    @model_validator(mode="before")
    @classmethod
    def _derive_basenames(cls, data):
        """``process`` / ``parent_process`` are derived from the full image
        path when the sender omitted them (a deterministic derived field)."""
        if isinstance(data, dict):
            data = dict(data)
            for base, path in (("process", "image_path"),
                               ("parent_process", "parent_image_path")):
                if base not in data and isinstance(data.get(path), str):
                    try:
                        data[base] = nz.image_basename(data[path])
                    except NormalizationError:
                        pass                      # the path field reports its own error
        return data

    @model_validator(mode="after")
    def _cross_field_rules(self):
        for base, path in (("process", "image_path"),
                           ("parent_process", "parent_image_path")):
            name, full = getattr(self, base), getattr(self, path)
            if name is not None and full is not None:
                try:
                    expected = nz.image_basename(full)
                except NormalizationError:
                    expected = None
                if expected != name:
                    raise _field_error(RejectionCode.INVALID_TEXT, base)
        # Legacy dest_ip means "remote endpoint of an OUTBOUND connection" only
        # (R-SCH-7); R2 reads it as such.
        if self.dest_ip is not None and not (
                self.event_type == EventType.NETWORK.value
                and self.direction == Direction.OUTBOUND.value):
            raise _field_error(RejectionCode.INVALID_ENUM, "dest_ip")
        # PowerShell script-block events (4104) always carry the block's metadata.
        if (self.channel == Channel.POWERSHELL.value and self.source_event_id == 4104):
            for name in ("script_block_id", "script_length", "script_sha256"):
                if getattr(self, name) is None:
                    raise _field_error(RejectionCode.MISSING_FIELD, name)
        # Script text is the only intentional prefix; its metadata describes the whole block.
        if self.script_text is not None:
            if (self.script_length is None or self.script_sha256 is None
                    or self.script_text_truncated is None):
                raise _field_error(RejectionCode.MISSING_FIELD, "script_text")
            if len(self.script_text) > self.script_length or \
                    self.script_text_truncated != (len(self.script_text) < self.script_length):
                raise _field_error(RejectionCode.VALUE_OUT_OF_RANGE, "script_text_truncated")
            # A complete text must hash to script_sha256 (SHA-256 of its UTF-8 bytes). A
            # truncated prefix is never hashed as if it were the whole script.
            if not self.script_text_truncated and \
                    hashlib.sha256(self.script_text.encode("utf-8")).hexdigest() != self.script_sha256:
                raise _field_error(RejectionCode.INVALID_HASH, "script_sha256")
        elif self.script_text_truncated is not None:
            raise _field_error(RejectionCode.UNKNOWN_FIELD, "script_text_truncated")
        return self

    @property
    def ts_epoch_us(self) -> int:
        return nz.normalize_timestamp(self.ts).epoch_us


def _model_fields():
    fields: Dict[str, Any] = {}
    for spec in FIELD_SPECS:
        annotation = FIELD_TYPES[spec.name]
        fields[spec.name] = (annotation, ...) if spec.required else (Optional[annotation], None)
    return fields


CollectorEvent = create_model("CollectorEvent", __base__=_EventBase,
                              __module__=__name__, **_model_fields())


class EventRejected(ValueError):
    """An event failed validation. Carries ONLY a fixed code and (optionally)
    the name of a contract field; never a value, key, or Pydantic text."""

    def __init__(self, code: RejectionCode, field: Optional[str] = None) -> None:
        super().__init__(code.value)
        self.code = code
        self.field = field if field in CONTRACT_FIELD_NAMES or field in SERVER_OWNED_FIELDS else None

    def __reduce__(self):
        return (EventRejected, (self.code, self.field))


_CODES = values(RejectionCode)
_BUILTIN_CODES = {
    "missing": RejectionCode.MISSING_FIELD,
    "extra_forbidden": RejectionCode.UNKNOWN_FIELD,
    "string_too_long": RejectionCode.FIELD_TOO_LONG,
    "greater_than": RejectionCode.VALUE_OUT_OF_RANGE,
    "greater_than_equal": RejectionCode.VALUE_OUT_OF_RANGE,
    "less_than": RejectionCode.VALUE_OUT_OF_RANGE,
    "less_than_equal": RejectionCode.VALUE_OUT_OF_RANGE,
}


def _map_validation_error(exc: ValidationError) -> EventRejected:
    errors = exc.errors(include_url=False, include_context=True, include_input=False)
    for err in errors:                                   # server-owned keys win
        loc = err.get("loc") or ()
        if err["type"] == "extra_forbidden" and loc and loc[0] in SERVER_OWNED_FIELDS:
            return EventRejected(RejectionCode.SERVER_OWNED_FIELD, loc[0])
    err = errors[0]
    loc = err.get("loc") or ()
    field = loc[0] if loc and isinstance(loc[0], str) else None
    ctx = err.get("ctx")
    if isinstance(ctx, dict) and isinstance(ctx.get("field"), str):
        field = ctx["field"]
    etype = err["type"]
    code = RejectionCode(etype) if etype in _CODES else _BUILTIN_CODES.get(
        etype, RejectionCode.INVALID_TYPE)
    return EventRejected(code, field)


@dataclass(frozen=True)
class ParsedEvent:
    event: Any                      # a CollectorEvent
    canonical_json: str
    event_sha256: str
    ts_epoch_us: int
    canonical_bytes: int


def canonical_event_dict(event: Any) -> Dict[str, Any]:
    """The normalized, client-supplied fields only (None omitted). Server-owned
    fields are never part of it."""
    return event.model_dump(mode="json", exclude_none=True)


def canonical_json_text(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def event_sha256_of(canonical_json: str) -> str:
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def parse_collector_event(raw: Any) -> ParsedEvent:
    """Validate one collector event. Raises ``EventRejected`` (fixed code only)."""
    if not isinstance(raw, dict):
        raise EventRejected(RejectionCode.INVALID_TYPE)
    if any(not isinstance(key, str) for key in raw):
        raise EventRejected(RejectionCode.INVALID_TYPE)
    rejected: Optional[EventRejected] = None
    event = None
    try:
        event = CollectorEvent.model_validate(raw)
    except ValidationError as exc:
        rejected = _map_validation_error(exc)
    if rejected is not None:                # raised outside the handler: nothing chained
        raise rejected
    text = canonical_json_text(canonical_event_dict(event))
    size = len(text.encode("utf-8"))
    if size > MAX_EVENT_CANONICAL_BYTES:
        raise EventRejected(RejectionCode.EVENT_TOO_LARGE)
    return ParsedEvent(event=event, canonical_json=text,
                       event_sha256=event_sha256_of(text),
                       ts_epoch_us=event.ts_epoch_us, canonical_bytes=size)


def contract_fields() -> List[Dict[str, Any]]:
    """Machine-readable field list for collector/server drift tests."""
    out: List[Dict[str, Any]] = []
    for spec in FIELD_SPECS:
        item: Dict[str, Any] = {"name": spec.name, "kind": spec.kind,
                                "required": spec.required}
        for key in ("low", "high", "max_chars", "length", "pattern"):
            value = getattr(spec, key)
            if value is not None:
                item[key] = value
        if spec.kind in ("text", "basename"):
            item["min_chars"] = spec.min_chars
            item["ws_controls"] = spec.ws
        if spec.values is not None:
            item["values"] = list(spec.values)
        out.append(item)
    return out


def contract_document() -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "max_event_canonical_bytes": MAX_EVENT_CANONICAL_BYTES,
        "server_owned_fields": sorted(SERVER_OWNED_FIELDS),
        "rejection_codes": sorted(_CODES),
        "fields": contract_fields(),
    }


# ============================================================================
# Part 2: wire models (batch, acknowledgment, heartbeat, enrollment, rotation)
# ============================================================================

MAX_BATCH_EVENTS_HARD_LIMIT = 1000          # upper bound of SEAIA_COLLECTOR_MAX_BATCH_EVENTS
MAX_ACK_BYTES = 256 * 1024
ENROLL_MAX_BODY_BYTES = 1024                 # enforced at the API boundary (Tasks 16-17)
ENROLL_MAX_CODE_CHARS = 64
MAX_HEARTBEAT_SOURCES = 8
MAX_HEARTBEAT_COUNTERS = 12
MAX_COUNTER_VALUE = 2 ** 53
MAX_BATCH_SEQ = 2 ** 53
API_VERSION = 1

_BATCH_ID_RE = r"[a-z0-9][a-z0-9-]{15,63}"
_COLLECTOR_VERSION_RE = r"[0-9]{1,3}(?:\.[0-9]{1,3}){1,3}"
_COLLECTOR_ID_RE = r"col_[a-z2-7]{26}"
_TOKEN_RE = r"col_[a-z2-7]{26}\.[A-Za-z0-9_-]{43}"
_SHA16_RE = r"[0-9a-f]{16}"


class WireErrorCode(str, Enum):
    INVALID_ENVELOPE = "invalid_envelope"
    INVALID_HEARTBEAT = "invalid_heartbeat"
    INVALID_ENROLLMENT = "invalid_enrollment"
    INVALID_ROTATION = "invalid_rotation"
    INVALID_ACK = "invalid_ack"
    ACK_TOO_LARGE = "ack_too_large"


class WireError(ValueError):
    """A wire message failed validation. Carries only a fixed code."""

    def __init__(self, code: WireErrorCode) -> None:
        super().__init__(code.value)
        self.code = code

    def __reduce__(self):
        return (WireError, (self.code,))


def _sint(low: int, high: int):
    return Annotated[int, Field(strict=True, ge=low, le=high)]


def _pattern(pattern: str, max_chars: int):
    compiled = re.compile(pattern)

    def check(value: str) -> str:
        if len(value) > max_chars or compiled.fullmatch(value) is None:
            raise PydanticCustomError("invalid_text", "invalid_text")
        return value
    return Annotated[str, Strict(), AfterValidator(check)]


def _closed(enum_cls):
    allowed = values(enum_cls)
    return Annotated[str, Strict(), AfterValidator(
        _guard(lambda v: nz.validate_enum(v, allowed)))]


_TS = Annotated[str, Strict(), AfterValidator(
    _guard(lambda v: nz.normalize_timestamp(v).ts))]
_VERSION = _sint(SCHEMA_VERSION, SCHEMA_VERSION)
_BATCH_ID = _pattern(_BATCH_ID_RE, 64)
_COLLECTOR_VERSION = _pattern(_COLLECTOR_VERSION_RE, 15)
_COLLECTOR_ID = _pattern(_COLLECTOR_ID_RE, 30)
_TOKEN = _pattern(_TOKEN_RE, 80)
_RECORD_ID = _sint(0, MAX_RECORD_ID)
_WIRE = ConfigDict(extra="forbid", frozen=True)


def _validate_wire(model, obj: Any, code: WireErrorCode):
    result = None
    if isinstance(obj, dict):
        try:
            result = model.model_validate(obj)
        except ValidationError:
            result = None
    if result is None:                        # raised outside the handler: nothing chained
        raise WireError(code)
    return result


# ------------------------------- batch envelope ------------------------------

class BatchEnvelope(BaseModel):
    """A collector batch. ``events`` holds 0..max_batch_events RAW items; each
    item is validated individually (partial acceptance, design 6.4). A batch
    with zero events is an ordinary batch (design 8.5.1)."""
    model_config = _WIRE

    schema_version: _VERSION
    batch_id: _BATCH_ID
    batch_seq: _sint(1, MAX_BATCH_SEQ)
    sent_ts: _TS
    collector_version: _COLLECTOR_VERSION
    events: List[Any]

    @field_validator("events", mode="before")
    @classmethod
    def _events_is_a_bounded_list(cls, value):
        if not isinstance(value, list) or len(value) > MAX_BATCH_EVENTS_HARD_LIMIT:
            raise PydanticCustomError("invalid_type", "invalid_type")
        return value


def parse_batch_envelope(obj: Any, *, max_events: int) -> BatchEnvelope:
    """Validate a parsed batch body. ``max_events`` is the configured maximum
    (1..1000); the number of events may be 0 through ``max_events`` inclusive."""
    if (isinstance(max_events, bool) or not isinstance(max_events, int)
            or not 1 <= max_events <= MAX_BATCH_EVENTS_HARD_LIMIT):
        raise ValueError("max_events must be an integer from 1 to 1000")
    envelope = _validate_wire(BatchEnvelope, obj, WireErrorCode.INVALID_ENVELOPE)
    if len(envelope.events) > max_events:
        raise WireError(WireErrorCode.INVALID_ENVELOPE)
    return envelope


# -------------------------------- acknowledgment -----------------------------

_REJECTION_ONLY_CODES = frozenset(values(RejectionCode)) - {RejectionCode.EVENT_CONFLICT.value}


class AckResult(BaseModel):
    """One NON-accepted event outcome. ``i`` is the position inside the batch
    the collector itself built; it is not a source record id or any position."""
    model_config = _WIRE

    i: _sint(0, MAX_BATCH_EVENTS_HARD_LIMIT - 1)
    o: _closed(AckOutcome)
    c: Optional[_closed(RejectionCode)] = None
    sha: Optional[_pattern(_SHA16_RE, 16)] = None

    @model_validator(mode="after")
    def _outcome_shape(self):
        if self.o == AckOutcome.DUPLICATE.value:
            ok = self.c is None and self.sha is None
        elif self.o == AckOutcome.CONFLICT.value:
            ok = self.c == RejectionCode.EVENT_CONFLICT.value and self.sha is not None
        else:
            ok = self.c in _REJECTION_ONLY_CODES and self.sha is not None
        if not ok:
            raise PydanticCustomError("invalid_type", "invalid_type")
        return self


class Ack(BaseModel):
    """The IMMUTABLE batch acknowledgment. It records what was stored and
    nothing else: detection status is deliberately NOT part of it, and it never
    carries a checkpoint, cursor, offset, range, record id or read position."""
    model_config = _WIRE

    v: _VERSION
    batch_id: _BATCH_ID
    received_ts: _TS
    event_count: _sint(0, MAX_BATCH_EVENTS_HARD_LIMIT)
    accepted: _sint(0, MAX_BATCH_EVENTS_HARD_LIMIT)
    duplicate: _sint(0, MAX_BATCH_EVENTS_HARD_LIMIT)
    conflicting: _sint(0, MAX_BATCH_EVENTS_HARD_LIMIT)
    rejected: _sint(0, MAX_BATCH_EVENTS_HARD_LIMIT)
    results: Tuple[AckResult, ...]

    @field_validator("results", mode="before")
    @classmethod
    def _results_is_a_list(cls, value):
        if not isinstance(value, (list, tuple)) or len(value) > MAX_BATCH_EVENTS_HARD_LIMIT:
            raise PydanticCustomError("invalid_type", "invalid_type")
        return tuple(value)

    @model_validator(mode="after")
    def _consistent(self):
        counts = {AckOutcome.DUPLICATE.value: self.duplicate,
                  AckOutcome.CONFLICT.value: self.conflicting,
                  AckOutcome.REJECTED.value: self.rejected}
        seen = {key: 0 for key in counts}
        previous = -1
        for item in self.results:
            if item.i <= previous or item.i >= self.event_count:
                raise PydanticCustomError("invalid_type", "invalid_type")
            previous = item.i
            seen[item.o] += 1
        if (seen != counts or len(self.results) != sum(counts.values())
                or self.accepted + sum(counts.values()) != self.event_count):
            raise PydanticCustomError("invalid_type", "invalid_type")
        return self


def build_ack(batch_id: str, received_ts: Any, event_count: int,
              results: Sequence[AckResult] = ()) -> Ack:
    """Build an acknowledgment. ``accepted`` is derived (every event that is not
    in ``results`` was accepted)."""
    ts = nz.normalize_timestamp(received_ts).ts
    results = tuple(results)
    tally = {outcome.value: 0 for outcome in AckOutcome}
    for item in results:
        tally[item.o] += 1
    return Ack(v=SCHEMA_VERSION, batch_id=batch_id, received_ts=ts, event_count=event_count,
               accepted=event_count - len(results), duplicate=tally["duplicate"],
               conflicting=tally["conflict"], rejected=tally["rejected"], results=results)


def zero_event_ack(batch_id: str, received_ts: Any) -> Ack:
    """The acknowledgment of a zero-event batch: every count is 0, no results."""
    return build_ack(batch_id, received_ts, 0, ())


def serialize_ack(ack: Ack, *, max_bytes: int = MAX_ACK_BYTES) -> bytes:
    """Deterministic canonical bytes (sorted keys, compact, UTF-8), bounded."""
    payload = ack.model_dump(mode="json", exclude_none=True)
    data = canonical_json_text(payload).encode("utf-8")
    if len(data) > max_bytes:
        raise WireError(WireErrorCode.ACK_TOO_LARGE)
    return data


def load_ack(stored: bytes) -> Ack:
    """Parse stored acknowledgment bytes. They must be valid, strict, canonical."""
    ack = None
    try:
        ack = Ack.model_validate(parse_strict_json(stored, max_bytes=MAX_ACK_BYTES))
    except (StrictJsonError, ValidationError):
        ack = None
    if ack is None or serialize_ack(ack) != bytes(stored):
        raise WireError(WireErrorCode.INVALID_ACK)
    return ack


def replay_ack_bytes(stored: bytes) -> bytes:
    """A replay returns the stored acknowledgment UNCHANGED (after verifying it
    is a valid canonical ack). The same bytes, every time."""
    load_ack(stored)
    return stored


class BatchResponse(BaseModel):
    """The HTTP response shape of ``POST /batches``. Only ``detection`` is live;
    ``ack`` is the immutable stored acknowledgment."""
    model_config = _WIRE

    ack: Ack
    detection: _closed(DetectionState)


def render_batch_response(ack_bytes: bytes, detection: DetectionState) -> bytes:
    """``{"ack": <stored ack bytes verbatim>, "detection": "<state>"}``."""
    replay_ack_bytes(ack_bytes)
    if not isinstance(detection, DetectionState):
        raise TypeError("detection must be a DetectionState")
    return b'{"ack":' + bytes(ack_bytes) + b',"detection":"' + detection.value.encode("ascii") + b'"}'


# ----------------------------------- heartbeat -------------------------------

_CHANNEL_SOURCE = {Channel.SYSMON.value: Source.SYSMON.value,
                   Channel.POWERSHELL.value: Source.POWERSHELL.value,
                   Channel.SECURITY.value: Source.SECURITY.value}


class HeartbeatQueue(BaseModel):
    model_config = _WIRE

    state: _closed(QueueState)
    depth_bucket: _sint(0, 4)
    oldest_age_bucket: _sint(0, 4)


class HeartbeatSource(BaseModel):
    """Coverage of one source. The record ids are the COLLECTOR's own probe
    results (request direction only); no response ever carries one."""
    model_config = _WIRE

    source: _closed(Source)
    channel: _closed(Channel)
    state: _closed(CoverageState)
    oldest_record_id: Optional[_RECORD_ID] = None
    newest_record_id: Optional[_RECORD_ID] = None
    checkpoint_record_id: Optional[_RECORD_ID] = None

    @model_validator(mode="after")
    def _source_matches_channel(self):
        if _CHANNEL_SOURCE.get(self.channel) != self.source:
            raise PydanticCustomError("invalid_enum", "invalid_enum")
        return self


class HeartbeatRequest(BaseModel):
    model_config = _WIRE

    schema_version: _VERSION
    sent_ts: _TS
    collector_version: _COLLECTOR_VERSION
    queue: HeartbeatQueue
    sources: List[HeartbeatSource]
    counters: Dict[str, _sint(0, MAX_COUNTER_VALUE)]

    @field_validator("sources", mode="after")
    @classmethod
    def _sources_bounded_and_unique(cls, value):
        channels = [item.channel for item in value]
        if len(value) > MAX_HEARTBEAT_SOURCES or len(set(channels)) != len(channels):
            raise PydanticCustomError("invalid_type", "invalid_type")
        return value

    @field_validator("counters", mode="before")
    @classmethod
    def _counters_closed_and_bounded(cls, value):
        allowed = values(HeartbeatCounter)
        if (not isinstance(value, dict) or len(value) > MAX_HEARTBEAT_COUNTERS
                or any(not isinstance(key, str) or key not in allowed for key in value)):
            raise PydanticCustomError("invalid_type", "invalid_type")
        return value


class HeartbeatResponse(BaseModel):
    """Fixed, allowlisted data. It cannot carry an instruction."""
    model_config = _WIRE

    ok: Annotated[bool, Strict()]
    server_time: _TS
    api_version: _sint(API_VERSION, API_VERSION)


def parse_heartbeat(obj: Any) -> HeartbeatRequest:
    return _validate_wire(HeartbeatRequest, obj, WireErrorCode.INVALID_HEARTBEAT)


def heartbeat_response(server_time: Any) -> HeartbeatResponse:
    return HeartbeatResponse(ok=True, server_time=nz.normalize_timestamp(server_time).ts,
                             api_version=API_VERSION)


# ----------------------------- enrollment and rotation -----------------------

def _code_candidate(value: str) -> str:
    """Any string of at most 64 characters that can be hashed (UTF-8 encodable,
    no NUL). Whether it is a REAL code is decided later, in constant time, and
    a wrong-format code is a credential failure (401), not an envelope error."""
    try:
        value.encode("utf-8")
        encodable = True
    except UnicodeEncodeError:
        encodable = False
    if len(value) > ENROLL_MAX_CODE_CHARS or not encodable or "\x00" in value:
        raise PydanticCustomError("invalid_type", "invalid_type")
    return value


class EnrollRequest(BaseModel):
    model_config = _WIRE

    schema_version: _VERSION
    enrollment_code: Annotated[str, Strict(), AfterValidator(_code_candidate)] = Field(repr=False)
    collector_version: _COLLECTOR_VERSION

    def __repr__(self) -> str:                 # the code must never reach a log line
        return "EnrollRequest(...)"

    __str__ = __repr__


def parse_enroll_request(obj: Any) -> EnrollRequest:
    return _validate_wire(EnrollRequest, obj, WireErrorCode.INVALID_ENROLLMENT)


class EnrollResponse(BaseModel):
    """Returned ONCE. Deliberately carries no ``limits`` or any other server-side
    configuration: the collector uses only its own local limits (SI-1)."""
    model_config = _WIRE

    collector_id: _COLLECTOR_ID
    token: _TOKEN = Field(repr=False)
    host_label: Annotated[str, Strict(), AfterValidator(_guard(
        lambda v: nz.validate_text(v, max_chars=128, min_chars=1, nonblank=True)))]
    api_version: _sint(API_VERSION, API_VERSION)

    def __repr__(self) -> str:
        return "EnrollResponse(...)"

    __str__ = __repr__


class RotateRequest(BaseModel):
    model_config = _WIRE

    schema_version: _VERSION
    collector_version: _COLLECTOR_VERSION


def parse_rotate_request(obj: Any) -> RotateRequest:
    return _validate_wire(RotateRequest, obj, WireErrorCode.INVALID_ROTATION)


class RotateResponse(BaseModel):
    model_config = _WIRE

    token: _TOKEN = Field(repr=False)
    api_version: _sint(API_VERSION, API_VERSION)

    def __repr__(self) -> str:
        return "RotateResponse(...)"

    __str__ = __repr__


RESPONSE_MODELS = (Ack, AckResult, BatchResponse, HeartbeatResponse, EnrollResponse, RotateResponse)
# Substrings no response field name may contain (positions, control, configuration).
FORBIDDEN_RESPONSE_NAME_PARTS = (
    "checkpoint", "cursor", "offset", "range", "record", "position", "command", "config",
    "rule", "script", "instruction", "exec", "shell", "limit", "setting", "url", "path")

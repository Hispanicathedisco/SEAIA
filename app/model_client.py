"""Provider-neutral model-client contract (Task 3).

This module is SEAIA-owned and SDK-independent: it imports no provider SDK and
no application settings. The investigation loop talks only to the types here;
provider adapters (see ``openai_adapter.py``) translate to and from them.

Trust model
-----------
Everything a provider returns is UNTRUSTED. The types below validate shape,
type, and size at construction so every current and future client obeys the
same limits. They never interpret text.

Opaque provider state
---------------------
Some providers (e.g. Gemini 3 function calling) require provider-specific data
from an assistant turn to be sent back verbatim on the next request.
``OpaqueState`` carries that data without letting core logic read it:

* it is sealed (validated, size-limited, serialized) before it can enter
  conversation history;
* only the adapter instance that created it can reveal it;
* core code may move the reference between a response and a message but must
  never inspect, authorize from, log, persist, render, hash, or compare it.

Future provider failover MUST NOT send provider A's opaque state to provider B.
A provider switch starts a fresh provider conversation built only from
SEAIA-controlled neutral context.
"""
from __future__ import annotations

import json
import math
import re
import secrets
from dataclasses import dataclass, field
from typing import (Any, ClassVar, Literal, Mapping, Optional, Protocol,
                    Sequence, Tuple, final, runtime_checkable)

# ----------------------------- size ceilings ------------------------------

MAX_ID_CHARS = 256
MAX_TOOL_NAME_CHARS = 128
MAX_SPEC_DESCRIPTION_CHARS = 1000
MAX_ARGUMENT_BYTES = 16 * 1024            # UTF-8 bytes
MAX_TEXT_BYTES = 64 * 1024                # UTF-8 bytes (text and message content)
MAX_OPAQUE_STATE_BYTES = 64 * 1024        # compact serialized UTF-8 bytes
MAX_SPEC_PARAMETER_BYTES = 8 * 1024       # compact serialized UTF-8 bytes
MAX_TOOL_CALLS_PER_RESPONSE = 32
MAX_JSON_DEPTH = 16
MAX_MODEL_CHARS = 128

# ------------------------------- exceptions -------------------------------

_REASON_RE = re.compile(r"[a-z0-9_]{1,64}")
_CORRELATION_RE = re.compile(r"[0-9a-f]{12}")


def _rebuild_error(cls, reason, status_code, correlation_id):
    return cls(reason=reason, status_code=status_code,
               correlation_id=correlation_id)


class ModelClientError(RuntimeError):
    """Base class. Messages are assembled ONLY from a SEAIA category, an
    optional SEAIA reason code, an optional safe HTTP status, and a generated
    correlation id. Provider text, bodies, prompts, telemetry, tool arguments,
    and credentials can never appear in them."""

    category: ClassVar[str] = "error"
    retryable: ClassVar[bool] = False

    def __init__(self, *, reason: Optional[str] = None,
                 status_code: Optional[int] = None,
                 correlation_id: Optional[str] = None) -> None:
        if reason is not None and not (
                isinstance(reason, str) and _REASON_RE.fullmatch(reason)):
            raise ValueError("invalid reason code")
        if (isinstance(status_code, int) and not isinstance(status_code, bool)
                and 100 <= status_code <= 599):
            safe_status: Optional[int] = status_code
        else:
            safe_status = None
        if not (isinstance(correlation_id, str)
                and _CORRELATION_RE.fullmatch(correlation_id)):
            correlation_id = secrets.token_hex(6)
        self.reason = reason
        self.status_code = safe_status
        self.correlation_id = correlation_id
        parts = [f"category={self.category}"]
        if reason:
            parts.append(f"reason={reason}")
        if safe_status is not None:
            parts.append(f"status={safe_status}")
        parts.append(f"correlation_id={correlation_id}")
        super().__init__("model client error: " + " ".join(parts))

    def __reduce__(self):
        return (_rebuild_error, (type(self), self.reason, self.status_code,
                                 self.correlation_id))


class ModelConfigurationError(ModelClientError):
    category = "configuration"
    retryable = False


class ModelTimeoutError(ModelClientError):
    category = "timeout"
    retryable = True


class ModelAuthenticationError(ModelClientError):
    category = "authentication"
    retryable = False


class ModelRateLimitError(ModelClientError):
    category = "rate_limit"
    retryable = True


class ModelResponseError(ModelClientError):
    category = "response"
    retryable = False


class ModelProviderError(ModelClientError):
    category = "provider"
    retryable = True


class ModelStateError(ModelClientError):
    """Opaque state was foreign, inconsistent, or otherwise unusable."""
    category = "state"
    retryable = False


@dataclass(frozen=True)
class ModelAttempt:
    """Sanitized audit metadata for one outbound model request.

    It contains no prompt, response, provider message, tool arguments, or
    credentials and is therefore safe to persist with an investigation.
    """
    model: str
    outcome: Literal["success", "failure"]
    category: Optional[str] = None
    status_code: Optional[int] = None

    def __post_init__(self) -> None:
        _check_str("model_attempt.model", self.model,
                   max_chars=MAX_MODEL_CHARS, nonblank=True)
        if self.outcome not in ("success", "failure"):
            raise ValueError("model_attempt.outcome is invalid")
        if self.category is not None and not _REASON_RE.fullmatch(self.category):
            raise ValueError("model_attempt.category is invalid")
        if self.outcome == "success" and self.category is not None:
            raise ValueError("successful model attempts cannot have a category")
        if self.status_code is not None and not (
                isinstance(self.status_code, int)
                and not isinstance(self.status_code, bool)
                and 100 <= self.status_code <= 599):
            raise ValueError("model_attempt.status_code is invalid")


# ------------------------------ validation --------------------------------

def _check_str(name: str, value: Any, *, max_chars: Optional[int] = None,
               max_bytes: Optional[int] = None, nonblank: bool = False) -> None:
    """Strict string check: only real ``str`` (no bool/bytes/object coercion).
    The value is never modified."""
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    if max_chars is not None and len(value) > max_chars:
        raise ValueError(f"{name} exceeds {max_chars} characters")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValueError(f"{name} is not valid UTF-8") from None
    if max_bytes is not None and size > max_bytes:
        raise ValueError(f"{name} exceeds {max_bytes} bytes")
    if nonblank and not value.strip():
        raise ValueError(f"{name} must not be blank")


def _validate_json(value: Any, name: str, depth: int = 0) -> None:
    """Allow only None/bool/int/finite float/str/list/dict[str, ...]."""
    if depth > MAX_JSON_DEPTH:
        raise ValueError(f"{name} is nested too deeply")
    if value is None or isinstance(value, (bool, str, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{name} contains a non-finite number")
        return
    if isinstance(value, list):
        for item in value:
            _validate_json(item, name, depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"{name} contains a non-string key")
            _validate_json(item, name, depth + 1)
        return
    raise TypeError(f"{name} is not JSON-compatible")


def _canonical_json(name: str, payload: Any, max_bytes: int) -> str:
    """Validate then serialize compactly with sorted keys; enforce the size."""
    _validate_json(payload, name)
    try:
        blob = json.dumps(payload, ensure_ascii=False, separators=(",", ":"),
                          sort_keys=True, allow_nan=False)
        size = len(blob.encode("utf-8"))
    except (UnicodeEncodeError, RecursionError, ValueError, OverflowError):
        raise ValueError(f"{name} is not serializable") from None
    if size > max_bytes:
        raise ValueError(f"{name} exceeds {max_bytes} bytes")
    return blob


# ------------------------------ opaque state ------------------------------

@final
class OpaqueState:
    """Sealed provider state. See the module docstring for the rules."""

    __slots__ = ("_owner", "_blob")

    def __init__(self, owner: object, payload: Mapping[str, Any]) -> None:
        if owner is None:
            raise TypeError("state owner is required")
        if not isinstance(payload, dict):
            raise TypeError("state payload must be a JSON object")
        blob = _canonical_json("state", payload, MAX_OPAQUE_STATE_BYTES)
        object.__setattr__(self, "_owner", owner)
        object.__setattr__(self, "_blob", blob)

    def reveal(self, requester: object) -> dict:
        """Return a fresh copy of the payload to the creating adapter only."""
        if requester is not self._owner:
            raise ModelStateError(reason="foreign_state")
        return json.loads(self._blob)

    def __setattr__(self, name, value):
        raise AttributeError("OpaqueState is immutable")

    def __delattr__(self, name):
        raise AttributeError("OpaqueState is immutable")

    def __repr__(self) -> str:
        return "<OpaqueState redacted>"

    def __reduce_ex__(self, protocol):
        raise TypeError("OpaqueState cannot be pickled or serialized")

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self  # immutable and sealed: sharing the reference is safe


# --------------------------------- types -----------------------------------

@dataclass(frozen=True)
class ToolCall:
    """A model-proposed tool call. All fields are untrusted provider output."""
    id: str
    name: str
    arguments: str          # raw JSON text; may be empty

    def __post_init__(self) -> None:
        _check_str("tool_call.id", self.id, max_chars=MAX_ID_CHARS,
                   nonblank=True)
        _check_str("tool_call.name", self.name, max_chars=MAX_TOOL_NAME_CHARS,
                   nonblank=True)
        _check_str("tool_call.arguments", self.arguments,
                   max_bytes=MAX_ARGUMENT_BYTES)


def _check_tool_calls(name: str, tool_calls: Any) -> None:
    if not isinstance(tool_calls, tuple):
        raise TypeError(f"{name} must be a tuple")
    if len(tool_calls) > MAX_TOOL_CALLS_PER_RESPONSE:
        raise ValueError(
            f"{name} exceeds {MAX_TOOL_CALLS_PER_RESPONSE} tool calls")
    seen = set()
    for call in tool_calls:
        if not isinstance(call, ToolCall):
            raise TypeError(f"{name} must contain only ToolCall items")
        if call.id in seen:
            raise ValueError(f"{name} contains duplicate tool-call ids")
        seen.add(call.id)


@dataclass(frozen=True)
class ModelResponse:
    """One assistant turn: optional text plus zero or more proposed calls."""
    text: Optional[str]
    tool_calls: Tuple[ToolCall, ...] = ()
    state: Optional[OpaqueState] = field(default=None, compare=False,
                                         repr=False)

    def __post_init__(self) -> None:
        if self.text is not None:
            _check_str("response.text", self.text, max_bytes=MAX_TEXT_BYTES)
        _check_tool_calls("response.tool_calls", self.tool_calls)
        if self.state is not None and not isinstance(self.state, OpaqueState):
            raise TypeError("response.state must be an OpaqueState")


@final
class ToolSpec:
    """Provider-neutral tool description.

    ``parameters`` (a JSON Schema) is stored only as a canonical compact JSON
    string. The caller's dictionary is never retained, and every access to
    ``parameters`` returns a fresh copy, so neither callers nor adapters can
    mutate a spec after construction.
    """

    __slots__ = ("_name", "_description", "_parameters_json")

    def __init__(self, name: str, description: str,
                 parameters: Mapping[str, Any]) -> None:
        _check_str("tool_spec.name", name, max_chars=MAX_TOOL_NAME_CHARS,
                   nonblank=True)
        _check_str("tool_spec.description", description,
                   max_chars=MAX_SPEC_DESCRIPTION_CHARS, nonblank=True)
        if not isinstance(parameters, Mapping):
            raise TypeError("tool_spec.parameters must be a mapping")
        blob = _canonical_json("tool_spec.parameters", dict(parameters),
                               MAX_SPEC_PARAMETER_BYTES)
        object.__setattr__(self, "_name", name)
        object.__setattr__(self, "_description", description)
        object.__setattr__(self, "_parameters_json", blob)

    @property
    def name(self) -> str:
        return self._name

    @property
    def description(self) -> str:
        return self._description

    @property
    def parameters(self) -> dict:
        return json.loads(self._parameters_json)  # fresh copy every access

    @property
    def parameters_json(self) -> str:
        return self._parameters_json

    def __setattr__(self, name, value):
        raise AttributeError("ToolSpec is immutable")

    def __delattr__(self, name):
        raise AttributeError("ToolSpec is immutable")

    def __eq__(self, other):
        if not isinstance(other, ToolSpec):
            return NotImplemented
        return ((self._name, self._description, self._parameters_json)
                == (other._name, other._description, other._parameters_json))

    def __hash__(self) -> int:
        return hash((self._name, self._description, self._parameters_json))

    def __repr__(self) -> str:
        return f"ToolSpec(name={self._name!r})"

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self


_ROLES = frozenset({"system", "user", "assistant", "tool"})


@dataclass(frozen=True)
class ModelMessage:
    """One conversation message in SEAIA's neutral form."""
    role: Literal["system", "user", "assistant", "tool"]
    content: Optional[str] = None
    tool_calls: Tuple[ToolCall, ...] = ()
    tool_call_id: Optional[str] = None
    state: Optional[OpaqueState] = field(default=None, compare=False,
                                         repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.role, str) or self.role not in _ROLES:
            raise ValueError("message.role is invalid")
        if self.role == "assistant":
            if self.content is not None:
                _check_str("message.content", self.content,
                           max_bytes=MAX_TEXT_BYTES)
        else:
            if self.content is None:
                raise TypeError("message.content is required for this role")
            _check_str("message.content", self.content,
                       max_bytes=MAX_TEXT_BYTES)
        _check_tool_calls("message.tool_calls", self.tool_calls)
        if self.tool_calls and self.role != "assistant":
            raise ValueError("only assistant messages may carry tool calls")
        if self.role == "tool":
            _check_str("message.tool_call_id", self.tool_call_id,
                       max_chars=MAX_ID_CHARS, nonblank=True)
        elif self.tool_call_id is not None:
            raise ValueError("only tool messages may carry a tool_call_id")
        if self.state is not None:
            if not isinstance(self.state, OpaqueState):
                raise TypeError("message.state must be an OpaqueState")
            if self.role != "assistant":
                raise ValueError("only assistant messages may carry state")


@runtime_checkable
class ModelClient(Protocol):
    """The only surface the investigation loop uses to reach a model."""

    def generate(self, messages: Sequence[ModelMessage], *,
                 tools: Sequence[ToolSpec] = (),
                 json_output: bool = False,
                 temperature: float = 0.0) -> ModelResponse: ...

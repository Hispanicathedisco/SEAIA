"""Production adapter for OpenAI-compatible chat-completions endpoints.

This is the ONLY module that may import the ``openai`` package, and it does so
lazily inside :func:`load_openai_bindings`. Importing this module never imports
the SDK and never constructs a client. SDK objects never leave this module:
responses are translated into the SEAIA-owned types in ``model_client.py``.

No provider is claimed to work until it has been tested. The SDK is created
with ``max_retries=0`` so SEAIA owns a narrow, explicit same-provider model
fallback policy. The timeout is a per-request, per-phase httpx timeout, not a hard
wall-clock deadline (a total deadline belongs to a later milestone).

Error handling: only the provider request call sits inside the ``try`` block.
Provider failures become sanitized ``ModelClientError`` subclasses carrying
only a category, a safe HTTP status, and a generated correlation id.
"""
from __future__ import annotations

import dataclasses
import math
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .config import (MAX_LLM_TIMEOUT_SECONDS, MIN_LLM_TIMEOUT_SECONDS,
                     ConfigError, settings, validate_llm_endpoint)
from .model_client import (
    MAX_TOOL_CALLS_PER_RESPONSE, ModelAttempt, ModelClientError, ModelConfigurationError,
    ModelAuthenticationError, ModelMessage, ModelProviderError,
    ModelRateLimitError, ModelResponse, ModelResponseError, ModelStateError,
    ModelTimeoutError, OpaqueState, ToolCall, ToolSpec,
)


@dataclass(frozen=True)
class SdkBindings:
    """The SDK client plus the exception classes used to classify failures.

    Production gets the real classes from :func:`load_openai_bindings`.
    Offline tests pass stubs, so no SDK import is needed.
    """
    client: Any                                   # exposes chat.completions.create(**kw)
    timeout_error: type
    rate_limit_error: type
    auth_errors: Tuple[type, ...]
    status_error: type                            # instances expose .status_code
    connection_error: type


def load_openai_bindings(*, api_key: str, base_url: str) -> SdkBindings:
    """Import the SDK (lazily) and build real bindings. Never called at import
    time and never called when bindings are injected."""
    try:
        import openai  # noqa: WPS433 - deliberate lazy import
    except ImportError:
        raise ModelConfigurationError(reason="sdk_not_installed") from None
    try:
        client = openai.OpenAI(api_key=api_key, base_url=base_url,
                               max_retries=0)
    except Exception:  # noqa: BLE001 - never echo SDK text
        raise ModelConfigurationError(reason="sdk_init_failed") from None
    return SdkBindings(
        client=client,
        timeout_error=openai.APITimeoutError,
        rate_limit_error=openai.RateLimitError,
        auth_errors=(openai.AuthenticationError, openai.PermissionDeniedError),
        status_error=openai.APIStatusError,
        connection_error=openai.APIConnectionError,
    )


def _nonblank_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


class OpenAICompatibleClient:
    """``ModelClient`` implementation for one OpenAI-compatible endpoint."""

    def __init__(self, *, model: str, timeout_seconds: float,
                 fallback_model: Optional[str] = None,
                 bindings: Optional[SdkBindings] = None,
                 api_key: Optional[str] = None,
                 base_url: Optional[str] = None) -> None:
        if not _nonblank_str(model):
            raise ModelConfigurationError(reason="missing_model")
        if fallback_model is not None and not _nonblank_str(fallback_model):
            raise ModelConfigurationError(reason="invalid_fallback_model")
        if fallback_model == model:
            raise ModelConfigurationError(reason="duplicate_fallback_model")
        if (isinstance(timeout_seconds, bool)
                or not isinstance(timeout_seconds, (int, float))
                or not math.isfinite(timeout_seconds)
                or not (MIN_LLM_TIMEOUT_SECONDS <= timeout_seconds
                        <= MAX_LLM_TIMEOUT_SECONDS)):
            raise ModelConfigurationError(reason="invalid_timeout")
        if bindings is None:
            if not _nonblank_str(api_key):
                raise ModelConfigurationError(reason="missing_api_key")
            if not _nonblank_str(base_url):
                raise ModelConfigurationError(reason="missing_base_url")
            bindings = load_openai_bindings(api_key=api_key,
                                            base_url=base_url)
        self._model = model
        self._fallback_model = fallback_model
        self._active_model = model
        self._last_successful_model: Optional[str] = None
        self._attempts: List[ModelAttempt] = []
        self._timeout = float(timeout_seconds)
        self._bindings = bindings
        # Per-instance ownership token for OpaqueState replay.
        self._token = object()

    # ------------------------------ public API ------------------------------

    def generate(self, messages: Sequence[ModelMessage], *,
                 tools: Sequence[ToolSpec] = (),
                 json_output: bool = False,
                 temperature: float = 0.0) -> ModelResponse:
        request = self._build_request(messages, tools, json_output,
                                      temperature)
        raw = self._send_with_fallback(request)
        return self._translate_response(raw)

    @property
    def last_successful_model(self) -> Optional[str]:
        return self._last_successful_model

    @property
    def attempts(self) -> Tuple[ModelAttempt, ...]:
        return tuple(self._attempts)

    # ------------------------------- outbound -------------------------------

    def _build_request(self, messages, tools, json_output,
                       temperature) -> Dict[str, Any]:
        if (isinstance(temperature, bool)
                or not isinstance(temperature, (int, float))
                or not math.isfinite(temperature)
                or not 0.0 <= temperature <= 2.0):
            raise ValueError("temperature must be a finite number in [0, 2]")
        request: Dict[str, Any] = {
            "model": self._active_model,
            "messages": [self._to_wire(m) for m in messages],
            "temperature": float(temperature),
            "timeout": self._timeout,
        }
        if tools:
            wrapped: List[Dict[str, Any]] = []
            for spec in tools:
                if not isinstance(spec, ToolSpec):
                    raise TypeError("tools must be ToolSpec instances")
                wrapped.append({
                    "type": "function",
                    "function": {
                        "name": spec.name,
                        "description": spec.description,
                        "parameters": spec.parameters,   # fresh copy
                    },
                })
            request["tools"] = wrapped
            request["tool_choice"] = "auto"
        if json_output:
            request["response_format"] = {"type": "json_object"}
        return request

    def _to_wire(self, message: ModelMessage) -> Dict[str, Any]:
        if not isinstance(message, ModelMessage):
            raise TypeError("messages must be ModelMessage instances")
        if message.role == "assistant":
            if message.state is not None:
                return self._replay_wire(message)
            wire: Dict[str, Any] = {"role": "assistant"}
            if message.content is not None:
                wire["content"] = message.content
            elif not message.tool_calls:
                wire["content"] = ""
            if message.tool_calls:
                wire["tool_calls"] = [{
                    "id": tc.id,
                    "type": "function",
                    "function": {"name": tc.name, "arguments": tc.arguments},
                } for tc in message.tool_calls]
            return wire
        if message.role == "tool":
            return {"role": "tool", "tool_call_id": message.tool_call_id,
                    "content": message.content}
        return {"role": message.role, "content": message.content}

    def _replay_wire(self, message: ModelMessage) -> Dict[str, Any]:
        """Replay the original assistant wire message from sealed state.
        Only this adapter instance can reveal it."""
        wire = message.state.reveal(self._token)       # ModelStateError if foreign
        if not isinstance(wire, dict) or wire.get("role") != "assistant":
            raise ModelStateError(reason="state_not_assistant")
        if _wire_call_ids(wire) != [tc.id for tc in message.tool_calls]:
            raise ModelStateError(reason="state_tool_call_mismatch")
        return wire

    # ------------------------------ the request -----------------------------

    def _send_with_fallback(self, request: Dict[str, Any]) -> Any:
        model = request["model"]
        try:
            raw = self._send(request)
        except ModelClientError as error:
            self._attempts.append(ModelAttempt(
                model=model, outcome="failure", category=error.category,
                status_code=error.status_code))
            if not (model == self._model and self._fallback_model
                    and self._allows_fallback(error)):
                raise
            fallback_request = dict(request)
            fallback_request["model"] = self._fallback_model
            try:
                raw = self._send(fallback_request)
            except ModelClientError as fallback_error:
                self._attempts.append(ModelAttempt(
                    model=self._fallback_model, outcome="failure",
                    category=fallback_error.category,
                    status_code=fallback_error.status_code))
                raise
            self._active_model = self._fallback_model
            model = self._fallback_model
        self._last_successful_model = model
        self._attempts.append(ModelAttempt(model=model, outcome="success"))
        return raw

    @staticmethod
    def _allows_fallback(error: ModelClientError) -> bool:
        if isinstance(error, ModelTimeoutError):
            return True
        if isinstance(error, ModelRateLimitError):
            return error.status_code == 429
        if isinstance(error, ModelProviderError):
            return (error.reason == "connection"
                    or (error.reason == "http_status"
                        and error.status_code in {500, 502, 503, 504}))
        return False

    def _send(self, request: Dict[str, Any]) -> Any:
        """The ONLY code inside the SDK-exception translation boundary."""
        try:
            return self._bindings.client.chat.completions.create(**request)
        except Exception as exc:  # noqa: BLE001 - classified, never echoed
            error = self._classify(exc)
        # Raised outside the handler: no __cause__ and no __context__, so the
        # SDK exception (and any text in it) is not reachable from the error.
        raise error

    def _classify(self, exc: BaseException) -> ModelClientError:
        b = self._bindings
        status = getattr(exc, "status_code", None)
        if isinstance(exc, b.timeout_error):
            return ModelTimeoutError()
        if isinstance(exc, b.rate_limit_error):
            return ModelRateLimitError(status_code=status)
        if isinstance(exc, b.auth_errors):
            return ModelAuthenticationError(status_code=status)
        if isinstance(exc, b.status_error):
            return ModelProviderError(reason="http_status", status_code=status)
        if isinstance(exc, b.connection_error):
            return ModelProviderError(reason="connection")
        return ModelProviderError(reason="unexpected")

    # ------------------------------- inbound --------------------------------

    def _translate_response(self, raw: Any) -> ModelResponse:
        choices = getattr(raw, "choices", None)
        if not isinstance(choices, (list, tuple)) or not choices:
            raise ModelResponseError(reason="no_choices")
        message = getattr(choices[0], "message", None)
        if message is None:
            raise ModelResponseError(reason="no_message")
        content = getattr(message, "content", None)
        if content is not None and not isinstance(content, str):
            raise ModelResponseError(reason="invalid_content")
        raw_calls = getattr(message, "tool_calls", None)
        if raw_calls is None:
            raw_calls = ()
        elif not isinstance(raw_calls, (list, tuple)):
            raise ModelResponseError(reason="invalid_tool_calls")
        if len(raw_calls) > MAX_TOOL_CALLS_PER_RESPONSE:
            raise ModelResponseError(reason="too_many_tool_calls")

        tool_calls = tuple(self._translate_tool_call(rc) for rc in raw_calls)
        try:
            response = ModelResponse(text=content, tool_calls=tool_calls)
        except (TypeError, ValueError):
            raise ModelResponseError(reason="invalid_response") from None

        state = self._seal_state(message, tool_calls)
        return dataclasses.replace(response, state=state)

    @staticmethod
    def _translate_tool_call(raw_call: Any) -> ToolCall:
        function = getattr(raw_call, "function", None)
        arguments = getattr(function, "arguments", None)
        # A real string is required: None, bytes, objects, arrays, numbers and
        # booleans are rejected. "" is a genuine (if useless) provider value.
        if not isinstance(arguments, str):
            raise ModelResponseError(reason="invalid_tool_arguments")
        try:
            return ToolCall(id=getattr(raw_call, "id", None),
                            name=getattr(function, "name", None),
                            arguments=arguments)
        except (TypeError, ValueError):
            raise ModelResponseError(reason="invalid_tool_call") from None

    def _seal_state(self, message: Any,
                    tool_calls: Tuple[ToolCall, ...]) -> OpaqueState:
        """Validate and seal the complete assistant wire message BEFORE it can
        enter agent history."""
        dump = getattr(message, "model_dump", None)
        if not callable(dump):
            raise ModelResponseError(reason="unserializable_message")
        try:
            wire = dump(mode="json", exclude_none=True)
        except Exception:  # noqa: BLE001 - never echo SDK text
            raise ModelResponseError(reason="unserializable_message") from None
        if not isinstance(wire, dict):
            raise ModelResponseError(reason="invalid_state")
        if wire.get("role") != "assistant":
            raise ModelResponseError(reason="state_not_assistant")
        if _wire_call_ids(wire) != [tc.id for tc in tool_calls]:
            raise ModelResponseError(reason="state_tool_call_mismatch")
        try:
            return OpaqueState(self._token, wire)
        except (TypeError, ValueError):
            raise ModelResponseError(reason="invalid_state") from None


def _wire_call_ids(wire: Dict[str, Any]) -> list:
    calls = wire.get("tool_calls")
    if calls is None:
        return []
    if not isinstance(calls, list):
        return [object()]            # can never equal a list of real ids
    return [c.get("id") if isinstance(c, dict) else object() for c in calls]


def build_default_client() -> OpenAICompatibleClient:
    """Build the production client from settings, at call time only.

    Uses the provider-neutral ``llm_*`` settings. The model and API key are
    required only here, when a real client is constructed (a missing value
    becomes a sanitized ``ModelConfigurationError``). The endpoint transport
    policy is re-checked as a defense in depth. Gemini is the intended initial
    provider, but no provider or model is claimed to work until tested.
    """
    try:
        validate_llm_endpoint(settings.llm_base_url, settings.env,
                              settings.allow_local_llm_http)
    except ConfigError:
        raise ModelConfigurationError(reason="insecure_endpoint") from None
    return OpenAICompatibleClient(
        model=settings.llm_model,
        fallback_model=settings.llm_fallback_model,
        timeout_seconds=settings.llm_timeout_seconds,
        api_key=settings.llm_api_key.reveal(),
        base_url=settings.llm_base_url,
    )

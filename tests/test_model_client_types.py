"""Tests for the provider-neutral core types, OpaqueState, and exceptions."""
from __future__ import annotations

import copy
import dataclasses
import pickle
import types

import pytest

from app.model_client import (
    MAX_ARGUMENT_BYTES, MAX_ID_CHARS, MAX_OPAQUE_STATE_BYTES,
    MAX_SPEC_DESCRIPTION_CHARS, MAX_SPEC_PARAMETER_BYTES, MAX_TEXT_BYTES,
    MAX_TOOL_CALLS_PER_RESPONSE, MAX_TOOL_NAME_CHARS,
    ModelAuthenticationError, ModelClient, ModelClientError,
    ModelConfigurationError, ModelMessage, ModelProviderError,
    ModelRateLimitError, ModelResponse, ModelResponseError, ModelStateError,
    ModelTimeoutError, OpaqueState, ToolCall, ToolSpec,
)

NOT_STRINGS = [None, 1, 1.5, True, False, b"x", ["a"], {"a": 1}, object()]


def wrap(n, leaf="x"):
    value = leaf
    for _ in range(n):
        value = {"a": value}
    return value


def call(i=1, name="tool", args="{}"):
    return ToolCall(id=f"id{i}", name=name, arguments=args)


# ------------------------------- ToolCall ---------------------------------

def test_tool_call_valid_and_unchanged():
    tc = ToolCall(id="  c 1 ", name=" get_x ", arguments=' {"a": 1}\n')
    assert (tc.id, tc.name, tc.arguments) == ("  c 1 ", " get_x ", ' {"a": 1}\n')


def test_tool_call_has_only_neutral_fields():
    assert [f.name for f in dataclasses.fields(ToolCall)] == [
        "id", "name", "arguments"]


@pytest.mark.parametrize("n,ok", [(1, True), (256, True), (257, False)])
def test_tool_call_id_length(n, ok):
    if ok:
        assert len(ToolCall(id="a" * n, name="t", arguments="").id) == n
    else:
        with pytest.raises(ValueError):
            ToolCall(id="a" * n, name="t", arguments="")


@pytest.mark.parametrize("blank", ["", " ", "\t\n"])
def test_tool_call_id_and_name_must_be_nonblank(blank):
    with pytest.raises(ValueError):
        ToolCall(id=blank, name="t", arguments="")
    with pytest.raises(ValueError):
        ToolCall(id="i", name=blank, arguments="")


@pytest.mark.parametrize("n,ok", [(1, True), (128, True), (129, False)])
def test_tool_call_name_length(n, ok):
    if ok:
        assert len(ToolCall(id="i", name="n" * n, arguments="").name) == n
    else:
        with pytest.raises(ValueError):
            ToolCall(id="i", name="n" * n, arguments="")


def test_tool_call_arguments_bounds_in_utf8_bytes():
    assert ToolCall(id="i", name="t", arguments="").arguments == ""
    assert len(ToolCall(id="i", name="t",
                        arguments="a" * MAX_ARGUMENT_BYTES).arguments) == 16384
    with pytest.raises(ValueError):
        ToolCall(id="i", name="t", arguments="a" * (MAX_ARGUMENT_BYTES + 1))
    # 2-byte characters: 8192 chars == 16384 bytes (ok); 8193 chars is over.
    ToolCall(id="i", name="t", arguments="\u00e9" * 8192)
    with pytest.raises(ValueError):
        ToolCall(id="i", name="t", arguments="\u00e9" * 8193)


@pytest.mark.parametrize("bad", NOT_STRINGS)
def test_tool_call_rejects_non_strings(bad):
    with pytest.raises(TypeError):
        ToolCall(id=bad, name="t", arguments="")
    with pytest.raises(TypeError):
        ToolCall(id="i", name=bad, arguments="")
    with pytest.raises(TypeError):
        ToolCall(id="i", name="t", arguments=bad)


def test_tool_call_rejects_lone_surrogate():
    with pytest.raises(ValueError):
        ToolCall(id="i", name="t", arguments="\ud800")


def test_tool_call_is_frozen():
    tc = call()
    with pytest.raises(dataclasses.FrozenInstanceError):
        tc.name = "other"


# ----------------------------- ModelResponse ------------------------------

def test_response_defaults():
    r = ModelResponse(text=None)
    assert r.text is None and r.tool_calls == () and r.state is None


def test_response_text_bounds():
    assert ModelResponse(text="").text == ""
    assert len(ModelResponse(text="a" * MAX_TEXT_BYTES).text) == 65536
    with pytest.raises(ValueError):
        ModelResponse(text="a" * (MAX_TEXT_BYTES + 1))
    ModelResponse(text="\u00e9" * 32768)                  # exactly 65536 bytes
    with pytest.raises(ValueError):
        ModelResponse(text="\u00e9" * 32769)


@pytest.mark.parametrize("bad", [1, True, b"x", ["a"], {"a": 1}, object()])
def test_response_text_rejects_non_strings(bad):
    with pytest.raises(TypeError):
        ModelResponse(text=bad)


def test_response_tool_call_count_bounds():
    ok = tuple(call(i) for i in range(MAX_TOOL_CALLS_PER_RESPONSE))
    assert len(ModelResponse(text=None, tool_calls=ok).tool_calls) == 32
    too_many = tuple(call(i) for i in range(MAX_TOOL_CALLS_PER_RESPONSE + 1))
    with pytest.raises(ValueError):
        ModelResponse(text=None, tool_calls=too_many)


def test_response_duplicate_tool_call_ids_rejected():
    with pytest.raises(ValueError):
        ModelResponse(text=None, tool_calls=(call(1), call(1, name="other")))


@pytest.mark.parametrize("container", [[call(1)], {call(1)}, "abc", None, 5])
def test_response_tool_calls_must_be_a_tuple(container):
    with pytest.raises(TypeError):
        ModelResponse(text=None, tool_calls=container)


@pytest.mark.parametrize("bad", [{"id": "a"}, "x", None, 1])
def test_response_tool_calls_must_contain_tool_calls(bad):
    with pytest.raises(TypeError):
        ModelResponse(text=None, tool_calls=(bad,))


def test_response_state_must_be_opaque_state():
    with pytest.raises(TypeError):
        ModelResponse(text=None, state={"role": "assistant"})


def test_response_equality_and_repr_exclude_state():
    owner = object()
    s1 = OpaqueState(owner, {"secret": "SENTINEL-ONE"})
    s2 = OpaqueState(owner, {"secret": "SENTINEL-TWO"})
    a, b = ModelResponse(text="t", state=s1), ModelResponse(text="t", state=s2)
    assert a == b and hash(a) == hash(b)
    assert "SENTINEL" not in repr(a) and "state" not in repr(a)


# ------------------------------ ModelMessage ------------------------------

def test_message_role_rules():
    assert ModelMessage(role="system", content="s").role == "system"
    assert ModelMessage(role="user", content="u").role == "user"
    assert ModelMessage(role="assistant").content is None
    assert ModelMessage(role="tool", content="r", tool_call_id="c1").tool_call_id == "c1"
    for bad_role in ("admin", "", None, 1, "USER"):
        with pytest.raises(ValueError):
            ModelMessage(role=bad_role, content="x")


@pytest.mark.parametrize("role", ["system", "user", "tool"])
def test_message_content_required_for_non_assistant(role):
    kwargs = {"tool_call_id": "c"} if role == "tool" else {}
    with pytest.raises(TypeError):
        ModelMessage(role=role, **kwargs)


def test_message_content_bounds_and_types():
    ModelMessage(role="user", content="a" * MAX_TEXT_BYTES)
    with pytest.raises(ValueError):
        ModelMessage(role="user", content="a" * (MAX_TEXT_BYTES + 1))
    for bad in (1, True, b"x", ["a"], object()):
        with pytest.raises(TypeError):
            ModelMessage(role="user", content=bad)
    padded = "  keep  me \n"
    assert ModelMessage(role="user", content=padded).content == padded


def test_message_tool_call_id_rules():
    with pytest.raises(TypeError):
        ModelMessage(role="tool", content="r")                       # missing
    with pytest.raises(ValueError):
        ModelMessage(role="tool", content="r", tool_call_id=" ")     # blank
    with pytest.raises(ValueError):
        ModelMessage(role="tool", content="r", tool_call_id="a" * 257)
    with pytest.raises(ValueError):
        ModelMessage(role="user", content="u", tool_call_id="c")     # wrong role


def test_message_tool_calls_only_on_assistant_and_validated():
    ModelMessage(role="assistant", tool_calls=(call(1), call(2)))
    with pytest.raises(ValueError):
        ModelMessage(role="user", content="u", tool_calls=(call(1),))
    with pytest.raises(ValueError):
        ModelMessage(role="assistant", tool_calls=(call(1), call(1)))
    with pytest.raises(TypeError):
        ModelMessage(role="assistant", tool_calls=[call(1)])


def test_message_state_only_on_assistant():
    state = OpaqueState(object(), {"role": "assistant"})
    assert ModelMessage(role="assistant", state=state).state is state
    with pytest.raises(ValueError):
        ModelMessage(role="user", content="u", state=state)
    with pytest.raises(TypeError):
        ModelMessage(role="assistant", state={"role": "assistant"})


# -------------------------------- ToolSpec --------------------------------

PARAMS = {"type": "object", "properties": {"host": {"type": "string"}},
          "required": ["host"], "additionalProperties": False}


def test_toolspec_basic():
    spec = ToolSpec(name="t", description="d", parameters=PARAMS)
    assert (spec.name, spec.description) == ("t", "d")
    assert spec.parameters == PARAMS


def test_toolspec_name_and_description_bounds():
    ToolSpec(name="n" * MAX_TOOL_NAME_CHARS, description="d", parameters={})
    ToolSpec(name="n", description="d" * MAX_SPEC_DESCRIPTION_CHARS, parameters={})
    for kwargs in (
        {"name": "n" * (MAX_TOOL_NAME_CHARS + 1), "description": "d"},
        {"name": "n", "description": "d" * (MAX_SPEC_DESCRIPTION_CHARS + 1)},
        {"name": "", "description": "d"}, {"name": " ", "description": "d"},
        {"name": "n", "description": ""}, {"name": "n", "description": "  "},
    ):
        with pytest.raises(ValueError):
            ToolSpec(parameters={}, **kwargs)
    for bad in NOT_STRINGS:
        with pytest.raises(TypeError):
            ToolSpec(name=bad, description="d", parameters={})
        with pytest.raises(TypeError):
            ToolSpec(name="n", description=bad, parameters={})


def test_toolspec_parameters_size_bounds():
    # compact JSON of {"k":"<n a's>"} is n + 8 bytes
    n = MAX_SPEC_PARAMETER_BYTES - 8
    ToolSpec(name="n", description="d", parameters={"k": "a" * n})
    with pytest.raises(ValueError):
        ToolSpec(name="n", description="d", parameters={"k": "a" * (n + 1)})


@pytest.mark.parametrize("bad", [
    {"a": (1, 2)}, {"a": {1, 2}}, {"a": b"x"}, {1: "a"}, {"a": {2: "b"}},
    {"a": float("nan")}, {"a": float("inf")}, {"a": object()},
    {"a": {"b": object()}}, wrap(17),
])
def test_toolspec_rejects_non_json_parameters(bad):
    with pytest.raises((TypeError, ValueError)):
        ToolSpec(name="n", description="d", parameters=bad)


def test_toolspec_depth_boundary():
    ToolSpec(name="n", description="d", parameters=wrap(16))
    with pytest.raises(ValueError):
        ToolSpec(name="n", description="d", parameters=wrap(17))


@pytest.mark.parametrize("bad", [None, [], "x", 5, ("a",)])
def test_toolspec_parameters_must_be_a_mapping(bad):
    with pytest.raises(TypeError):
        ToolSpec(name="n", description="d", parameters=bad)


def test_toolspec_accepts_read_only_mapping():
    spec = ToolSpec(name="n", description="d",
                    parameters=types.MappingProxyType({"type": "object"}))
    assert spec.parameters == {"type": "object"}


def test_toolspec_caller_mutation_after_construction_has_no_effect():
    params = {"type": "object", "properties": {"host": {"type": "string"}},
              "required": ["host"]}
    expected = copy.deepcopy(params)
    spec = ToolSpec(name="n", description="d", parameters=params)
    params["injected"] = True
    params["properties"]["host"]["type"] = "HACKED"
    params["required"].append("evil")
    assert spec.parameters == expected


def test_toolspec_each_access_returns_a_fresh_copy():
    spec = ToolSpec(name="n", description="d", parameters=PARAMS)
    first, second = spec.parameters, spec.parameters
    assert first == second and first is not second
    assert first["properties"] is not second["properties"]
    first["properties"]["host"]["type"] = "HACKED"
    first["new"] = 1
    assert spec.parameters == PARAMS


def test_toolspec_is_immutable_and_copyable():
    spec = ToolSpec(name="n", description="d", parameters=PARAMS)
    for attr in ("name", "description", "parameters", "_name", "extra"):
        with pytest.raises(AttributeError):
            setattr(spec, attr, "x")
    with pytest.raises(AttributeError):
        del spec._name
    assert copy.deepcopy(spec) == spec and copy.copy(spec) == spec
    assert spec == ToolSpec(name="n", description="d",
                            parameters=copy.deepcopy(PARAMS))
    assert hash(spec) == hash(ToolSpec(name="n", description="d", parameters=PARAMS))
    assert spec != ToolSpec(name="n2", description="d", parameters=PARAMS)


# ------------------------------- OpaqueState ------------------------------

def test_opaque_state_roundtrip_and_owner():
    owner = object()
    payload = {"role": "assistant", "n": [1, 2.5, None, True, "é"]}
    state = OpaqueState(owner, payload)
    assert state.reveal(owner) == payload


def test_opaque_state_requires_owner_and_dict():
    with pytest.raises(TypeError):
        OpaqueState(None, {"a": 1})
    for bad in ([], "x", 5, None, ("a",), object()):
        with pytest.raises(TypeError):
            OpaqueState(object(), bad)


def test_opaque_state_size_boundary_ascii():
    n = MAX_OPAQUE_STATE_BYTES - 8            # {"k":"<n>"} is n + 8 bytes
    OpaqueState(object(), {"k": "a" * n})
    with pytest.raises(ValueError):
        OpaqueState(object(), {"k": "a" * (n + 1)})


def test_opaque_state_size_counts_utf8_bytes():
    n = (MAX_OPAQUE_STATE_BYTES - 8) // 2     # 2-byte chars
    OpaqueState(object(), {"k": "\u00e9" * n})
    with pytest.raises(ValueError):
        OpaqueState(object(), {"k": "\u00e9" * (n + 1)})


@pytest.mark.parametrize("bad", [
    {"a": (1, 2)}, {"a": {1, 2}}, {"a": b"x"}, {1: "a"}, {"a": {2: "b"}},
    {None: "a"}, {"a": float("nan")}, {"a": float("inf")},
    {"a": float("-inf")}, {"a": object()}, {"a": {"b": [object()]}},
    {"a": "\ud800"}, wrap(17),
])
def test_opaque_state_rejects_invalid_payloads(bad):
    with pytest.raises((TypeError, ValueError)):
        OpaqueState(object(), bad)


def test_opaque_state_depth_boundary():
    OpaqueState(object(), wrap(16))
    with pytest.raises(ValueError):
        OpaqueState(object(), wrap(17))


def test_opaque_state_payload_is_defensively_copied():
    owner, payload = object(), {"a": {"b": [1, 2]}}
    state = OpaqueState(owner, payload)
    payload["a"]["b"].append(99)
    payload["new"] = 1
    assert state.reveal(owner) == {"a": {"b": [1, 2]}}
    revealed = state.reveal(owner)
    revealed["a"]["b"].append(7)
    revealed["x"] = 1
    assert state.reveal(owner) == {"a": {"b": [1, 2]}}


def test_opaque_state_wrong_owner_is_rejected():
    state = OpaqueState(object(), {"a": 1})
    with pytest.raises(ModelStateError):
        state.reveal(object())
    with pytest.raises(ModelStateError):
        state.reveal(None)


def test_opaque_state_is_sealed():
    owner = object()
    state = OpaqueState(owner, {"secret": "SENTINEL-VALUE"})
    assert "SENTINEL" not in repr(state) and "SENTINEL" not in str(state)
    with pytest.raises(TypeError):
        pickle.dumps(state)
    with pytest.raises(AttributeError):
        state._blob = "{}"
    with pytest.raises(AttributeError):
        state.anything = 1
    with pytest.raises(AttributeError):
        del state._blob
    assert copy.deepcopy(state) is state and copy.copy(state) is state


# ------------------------------- exceptions -------------------------------

ALL_ERRORS = [
    (ModelConfigurationError, "configuration", False),
    (ModelTimeoutError, "timeout", True),
    (ModelAuthenticationError, "authentication", False),
    (ModelRateLimitError, "rate_limit", True),
    (ModelResponseError, "response", False),
    (ModelProviderError, "provider", True),
    (ModelStateError, "state", False),
]


@pytest.mark.parametrize("cls,category,retryable", ALL_ERRORS)
def test_exception_taxonomy(cls, category, retryable):
    assert issubclass(cls, ModelClientError) and issubclass(cls, RuntimeError)
    assert cls.category == category and cls.retryable is retryable
    err = cls()
    assert f"category={category}" in str(err)
    assert err.correlation_id in str(err)


def test_exception_message_contains_only_safe_parts():
    err = ModelProviderError(reason="http_status", status_code=503)
    assert str(err) == (
        f"model client error: category=provider reason=http_status "
        f"status=503 correlation_id={err.correlation_id}")


@pytest.mark.parametrize("status", [99, 600, 0, -1, True, False, "429", 4.5, None])
def test_exception_drops_unsafe_status(status):
    err = ModelProviderError(status_code=status)
    assert err.status_code is None and "status=" not in str(err)


@pytest.mark.parametrize("status", [100, 429, 599])
def test_exception_keeps_safe_status(status):
    assert ModelProviderError(status_code=status).status_code == status


@pytest.mark.parametrize("reason", [
    "Bad", "has space", "", "x" * 65, "semi;colon", "key=sk-123", "a\nb", 5,
])
def test_exception_rejects_free_text_reason(reason):
    with pytest.raises(ValueError):
        ModelProviderError(reason=reason)


def test_exception_correlation_ids():
    a, b = ModelTimeoutError(), ModelTimeoutError()
    assert a.correlation_id != b.correlation_id
    assert len(a.correlation_id) == 12
    assert ModelTimeoutError(correlation_id="abcdef012345").correlation_id == "abcdef012345"
    replaced = ModelTimeoutError(correlation_id="not valid sk-SECRET")
    assert "sk-SECRET" not in str(replaced) and len(replaced.correlation_id) == 12


@pytest.mark.parametrize("cls,category,retryable", ALL_ERRORS)
def test_exceptions_survive_copy_and_pickle(cls, category, retryable):
    err = cls(reason="some_reason", status_code=500)
    for clone in (copy.copy(err), copy.deepcopy(err),
                  pickle.loads(pickle.dumps(err))):
        assert type(clone) is cls and str(clone) == str(err)


def test_protocol_is_runtime_checkable():
    class Good:
        def generate(self, messages, *, tools=(), json_output=False,
                     temperature=0.0): ...

    assert isinstance(Good(), ModelClient)
    assert not isinstance(object(), ModelClient)

"""Scripted ModelClient test double (test support only; not shipped in app/).

Plays back a fixed script in order. It never reads environment variables or
application settings, never touches the network, and never sets opaque state
unless a test constructs a response that does.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple, Union

from app.model_client import (ModelClientError, ModelMessage, ModelResponse,
                              ToolCall, ToolSpec)


class ScriptExhausted(AssertionError):
    """The code under test asked for more responses than were scripted."""


@dataclass(frozen=True)
class RecordedRequest:
    messages: Tuple[ModelMessage, ...]
    tools: Tuple[ToolSpec, ...]
    json_output: bool
    temperature: float


ScriptItem = Union[ModelResponse, ModelClientError]


class ScriptedClient:
    def __init__(self, script: Sequence[ScriptItem]) -> None:
        self._script: List[ScriptItem] = list(script)
        self._index = 0
        self.requests: List[RecordedRequest] = []

    def generate(self, messages: Sequence[ModelMessage], *,
                 tools: Sequence[ToolSpec] = (),
                 json_output: bool = False,
                 temperature: float = 0.0) -> ModelResponse:
        # Defensive copies: later mutation of the caller's list cannot change
        # what was recorded.
        self.requests.append(RecordedRequest(
            messages=copy.deepcopy(tuple(messages)),
            tools=copy.deepcopy(tuple(tools)),
            json_output=json_output,
            temperature=temperature,
        ))
        if self._index >= len(self._script):
            raise ScriptExhausted(
                f"script exhausted after {len(self._script)} response(s)")
        item = self._script[self._index]
        self._index += 1
        if isinstance(item, ModelClientError):
            raise item
        return item

    @property
    def remaining(self) -> int:
        return len(self._script) - self._index

    def assert_all_consumed(self) -> None:
        if self.remaining:
            raise AssertionError(
                f"{self.remaining} scripted response(s) were never consumed")


# ------------------------------- helpers ----------------------------------

def respond_text(text: str) -> ModelResponse:
    return ModelResponse(text=text)


def tool_call(name: str, arguments: str = "{}", id: str = "call_1") -> ToolCall:
    return ToolCall(id=id, name=name, arguments=arguments)


def respond_tools(*calls: ToolCall, text: Optional[str] = None) -> ModelResponse:
    return ModelResponse(text=text, tool_calls=tuple(calls))

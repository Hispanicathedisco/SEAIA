"""Strict, bounded JSON parsing for the collector API (PM1 Task 3).

Rejects, with a fixed code and a fixed message (never any request content):

* empty or oversized input, a UTF-8 BOM, NUL bytes, invalid UTF-8;
* duplicate object keys at EVERY nesting level;
* ``NaN`` / ``Infinity`` / ``-Infinity`` and floats that overflow to infinity;
* nesting deeper than ``max_depth`` (checked before parsing, so a deeply nested
  body can never recurse the parser);
* integers with more than ``max_int_digits`` digits;
* a top-level value that is not an object (when ``require_object``).

Standard library only.
"""
from __future__ import annotations

import json
import math
import re
from enum import Enum
from typing import Any

DEFAULT_MAX_DEPTH = 16
DEFAULT_MAX_INT_DIGITS = 20


class JsonErrorCode(str, Enum):
    EMPTY = "empty"
    TOO_LARGE = "too_large"
    NOT_UTF8 = "not_utf8"
    BOM = "bom"
    NUL = "nul"
    INVALID_JSON = "invalid_json"
    DUPLICATE_KEY = "duplicate_key"
    NON_FINITE_NUMBER = "non_finite_number"
    TOO_DEEP = "too_deep"
    INTEGER_TOO_LARGE = "integer_too_large"
    NOT_AN_OBJECT = "not_an_object"


_MESSAGES = {
    JsonErrorCode.EMPTY: "request body is empty",
    JsonErrorCode.TOO_LARGE: "request body is too large",
    JsonErrorCode.NOT_UTF8: "request body is not valid UTF-8",
    JsonErrorCode.BOM: "request body starts with a byte order mark",
    JsonErrorCode.NUL: "request body contains a NUL byte",
    JsonErrorCode.INVALID_JSON: "request body is not valid JSON",
    JsonErrorCode.DUPLICATE_KEY: "request body contains a duplicate key",
    JsonErrorCode.NON_FINITE_NUMBER: "request body contains a non-finite number",
    JsonErrorCode.TOO_DEEP: "request body is nested too deeply",
    JsonErrorCode.INTEGER_TOO_LARGE: "request body contains an oversized integer",
    JsonErrorCode.NOT_AN_OBJECT: "request body is not a JSON object",
}


class StrictJsonError(ValueError):
    """Fixed code and fixed message; never any part of the input."""

    def __init__(self, code: JsonErrorCode) -> None:
        super().__init__(_MESSAGES[code])
        self.code = code

    def __reduce__(self):
        return (StrictJsonError, (self.code,))


class _HookError(Exception):
    def __init__(self, code: JsonErrorCode) -> None:
        super().__init__(code.value)
        self.code = code


# Whole JSON strings (so brackets inside strings are not counted) or a bracket.
_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|[\[\]{}]', re.DOTALL)


def _too_deep(text: str, max_depth: int) -> bool:
    depth = 0
    for match in _TOKEN.finditer(text):
        token = match.group()
        if token == "[" or token == "{":
            depth += 1
            if depth > max_depth:
                return True
        elif token == "]" or token == "}":
            depth -= 1
    return False


def parse_strict_json(data: Any, *, max_bytes: int,
                      max_depth: int = DEFAULT_MAX_DEPTH,
                      max_int_digits: int = DEFAULT_MAX_INT_DIGITS,
                      require_object: bool = True) -> Any:
    """Parse ``data`` (bytes) strictly. Raises ``StrictJsonError`` only."""
    if not isinstance(data, (bytes, bytearray)):
        raise StrictJsonError(JsonErrorCode.INVALID_JSON)
    raw = bytes(data)
    if len(raw) > max_bytes:
        raise StrictJsonError(JsonErrorCode.TOO_LARGE)
    if not raw.strip():
        raise StrictJsonError(JsonErrorCode.EMPTY)
    if raw.startswith(b"\xef\xbb\xbf"):
        raise StrictJsonError(JsonErrorCode.BOM)
    if b"\x00" in raw:
        raise StrictJsonError(JsonErrorCode.NUL)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None:
        raise StrictJsonError(JsonErrorCode.NOT_UTF8)
    if text.startswith("\ufeff"):
        raise StrictJsonError(JsonErrorCode.BOM)
    if _too_deep(text, max_depth):
        raise StrictJsonError(JsonErrorCode.TOO_DEEP)

    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise _HookError(JsonErrorCode.DUPLICATE_KEY)
            result[key] = value
        return result

    def reject_constant(_name):
        raise _HookError(JsonErrorCode.NON_FINITE_NUMBER)

    def parse_float(token):
        number = float(token)
        if not math.isfinite(number):
            raise _HookError(JsonErrorCode.NON_FINITE_NUMBER)
        return number

    def parse_int(token):
        if len(token.lstrip("-")) > max_int_digits:
            raise _HookError(JsonErrorCode.INTEGER_TOO_LARGE)
        return int(token)

    failure = None
    value = None
    try:
        value = json.loads(text, object_pairs_hook=object_pairs,
                           parse_constant=reject_constant,
                           parse_float=parse_float, parse_int=parse_int)
    except _HookError as exc:
        failure = exc.code
    except RecursionError:
        failure = JsonErrorCode.TOO_DEEP
    except ValueError:                       # includes json.JSONDecodeError
        failure = JsonErrorCode.INVALID_JSON
    if failure is not None:                  # raised outside the handler: nothing chained
        raise StrictJsonError(failure)
    if require_object and not isinstance(value, dict):
        raise StrictJsonError(JsonErrorCode.NOT_AN_OBJECT)
    return value

"""Evidence identity, the seen-only ledger, and row-aware model-visible rendering.

Identity names used at EVERY model/tool/report boundary:

* ``telemetry_id``    - SQLite ``telemetry.id``. The only citable evidence id.
* ``source_event_id`` - the Windows/Sysmon/Event Log event number. Never
                        citable. The database columns keep their old names
                        (``id`` / ``event_id``); the distinction is made here
                        and in the tool SELECT aliases.

The ledger records ONLY telemetry ids the model was actually shown:

* rows of the initial incident evidence that fit the byte budget,
* a successful ``get_process_context`` result with ``found`` true,
* rows of a successful ``get_related_events`` / ``get_network_connections``
  result that fit the byte budget.

Ids are read from structured values by strict per-tool extraction. They are
never recovered from rendered text, never searched for recursively in
arbitrary dictionaries, and never taken from free-text fields, so telemetry
text such as ``"telemetry_id": 999`` cannot forge evidence.

Rendering never emits partial JSON: whole rows are kept or omitted, measured in
UTF-8 bytes of the complete payload, and omission is reported with bounded
``truncated`` / ``omitted_rows`` metadata.

NOTE: ledger membership proves only "this id was shown in this investigation".
It is not authorization; scoping tool reads to the incident is Milestone 2.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple

MODEL_VISIBLE_BUDGET_BYTES = 12_000
MAX_TELEMETRY_ID = 2**63 - 1

_MALFORMED_TEXT = '{"error":"malformed tool result"}'
_TOO_LARGE_TEXT = '{"error":"result too large"}'


def is_valid_telemetry_id(value: Any) -> bool:
    """A positive, non-bool int within SQLite's INTEGER range."""
    return (isinstance(value, int) and not isinstance(value, bool)
            and 0 < value <= MAX_TELEMETRY_ID)


class EvidenceLedger:
    """Per-investigation set of telemetry ids that were shown to the model."""

    def __init__(self) -> None:
        self._ids: set = set()

    def add_visible(self, ids: Iterable[int]) -> None:
        for value in ids:
            if not is_valid_telemetry_id(value):
                raise ValueError("ledger accepts only valid telemetry ids")
            self._ids.add(value)

    def snapshot(self) -> FrozenSet[int]:
        return frozenset(self._ids)

    def sorted_ids(self) -> Tuple[int, ...]:
        return tuple(sorted(self._ids))

    def __len__(self) -> int:
        return len(self._ids)

    def __contains__(self, value: object) -> bool:
        return value in self._ids


@dataclass(frozen=True)
class RenderedPayload:
    """Model-visible JSON text plus the ids of the rows it actually contains."""
    text: str
    visible_ids: Tuple[int, ...]


# ------------------------------- rendering ---------------------------------

def _dumps(value: Any) -> str:
    # Keep wrapper-like text inside untrusted values from terminating the
    # model-facing data block.  ``\\u003c`` remains ordinary valid JSON.
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"),
                      default=str).replace("<", "\\u003c")


def _size(text: str) -> int:
    return len(text.encode("utf-8"))


def _row_ids(rows: Iterable[Mapping[str, Any]]) -> Tuple[int, ...]:
    ordered: List[int] = []
    seen: set = set()
    for row in rows:
        value = row.get("telemetry_id") if isinstance(row, Mapping) else None
        if is_valid_telemetry_id(value) and value not in seen:
            seen.add(value)
            ordered.append(value)
    return tuple(ordered)


def render_rows(envelope: Mapping[str, Any], rows_key: str,
                rows: Sequence[Mapping[str, Any]], *,
                budget: int = MODEL_VISIBLE_BUDGET_BYTES) -> RenderedPayload:
    """Render ``{**envelope, rows_key: rows}`` within ``budget`` UTF-8 bytes.

    * If everything fits, nothing is omitted and no metadata is added.
    * Otherwise whole rows are kept in order until the budget is exhausted,
      and ``"truncated": true, "omitted_rows": N`` is added. The metadata is
      reserved for in the budget, so the complete payload always fits.
    * A row that cannot fit even alone (or cannot be encoded) is skipped
      without blocking later rows and contributes no id.
    * Linear in the number of rows: each row is serialized once.
    """
    rows = list(rows)
    count = len(rows)
    sizes: List[Optional[int]] = []
    for row in rows:
        try:
            sizes.append(_size(_dumps(row)))
        except (UnicodeEncodeError, TypeError, ValueError, RecursionError):
            sizes.append(None)

    base_plain = _size(_dumps({**envelope, rows_key: []}))
    if all(s is not None for s in sizes):
        total = base_plain + sum(sizes) + max(count - 1, 0)
        if total <= budget:
            return RenderedPayload(_dumps({**envelope, rows_key: rows}),
                                   _row_ids(rows))

    # Reserve the worst-case metadata (omitted_rows <= count => digits bounded).
    base_meta = _size(_dumps({**envelope, rows_key: [],
                              "truncated": True, "omitted_rows": count}))
    if base_meta > budget:
        return RenderedPayload(_TOO_LARGE_TEXT, ())

    kept: List[Mapping[str, Any]] = []
    used = base_meta
    for row, size in zip(rows, sizes):
        if size is None or size > budget - base_meta:
            continue                        # can never fit alone: omit, don't block
        extra = size + (1 if kept else 0)   # +1 for the separating comma
        if used + extra > budget:
            break
        kept.append(row)
        used += extra

    def build() -> str:
        return _dumps({**envelope, rows_key: kept, "truncated": True,
                       "omitted_rows": count - len(kept)})

    text = build()
    while kept and _size(text) > budget:    # defensive; arithmetic above is exact
        kept.pop()
        text = build()
    return RenderedPayload(text, _row_ids(kept))


def _render_single(result: Mapping[str, Any], *, budget: int) -> RenderedPayload:
    """Render one self-contained row (the process-context result)."""
    found = result.get("found") is True
    try:
        text = _dumps(result)
        fits = _size(text) <= budget
    except (UnicodeEncodeError, TypeError, ValueError, RecursionError):
        fits = False
    if fits:
        ids = _row_ids([result]) if found else ()
        return RenderedPayload(text, ids)
    omitted = {"found": found, "host": result.get("host"),
               "pid": result.get("pid"), "truncated": True, "omitted_rows": 1}
    try:
        text = _dumps(omitted)
        if _size(text) <= budget:
            return RenderedPayload(text, ())
    except (UnicodeEncodeError, TypeError, ValueError, RecursionError):
        pass
    return RenderedPayload(_TOO_LARGE_TEXT, ())


_ROW_LIST_KEYS = {
    "get_related_events": "events",
    "get_network_connections": "connections",
}


def render_tool_result(tool_name: str, result: Any, *,
                       budget: int = MODEL_VISIBLE_BUDGET_BYTES) -> RenderedPayload:
    """Render a SUCCESSFUL tool result for the model and report visible ids.

    Strict per-tool extraction: only the documented row list of each tool is
    read, and only its ``telemetry_id`` values are counted.
    """
    if tool_name == "get_process_context":
        if not isinstance(result, Mapping):
            return RenderedPayload(_MALFORMED_TEXT, ())
        return _render_single(result, budget=budget)
    rows_key = _ROW_LIST_KEYS.get(tool_name)
    if rows_key is None:
        raise ValueError("unknown tool for evidence rendering")
    if not isinstance(result, Mapping):
        return RenderedPayload(_MALFORMED_TEXT, ())
    rows = result.get(rows_key)
    if not isinstance(rows, list):
        return RenderedPayload(_MALFORMED_TEXT, ())
    envelope = {k: v for k, v in result.items() if k != rows_key}
    return render_rows(envelope, rows_key, rows, budget=budget)


# --------------------------- initial incident rows --------------------------

def initial_row_view(row: Mapping[str, Any]) -> Dict[str, Any]:
    """Map a raw telemetry DB row to the model-visible naming.

    ``id`` -> ``telemetry_id`` (citable), ``event_id`` -> ``source_event_id``,
    ``username`` -> ``user``. The legacy keys are not exposed.
    """
    return {
        "telemetry_id": row.get("id"),
        "source_event_id": row.get("event_id"),
        "ts": row.get("ts"),
        "host": row.get("host"),
        "event_type": row.get("event_type"),
        "process": row.get("process"),
        "pid": row.get("pid"),
        "parent_pid": row.get("parent_pid"),
        "parent_process": row.get("parent_process"),
        "command_line": row.get("command_line"),
        "user": row.get("username"),
        "dest_ip": row.get("dest_ip"),
        "dest_port": row.get("dest_port"),
    }


def render_initial_evidence(rows: Sequence[Mapping[str, Any]], *,
                            budget: int = MODEL_VISIBLE_BUDGET_BYTES
                            ) -> RenderedPayload:
    views = [initial_row_view(r) for r in rows]
    return render_rows({}, "rows", views, budget=budget)

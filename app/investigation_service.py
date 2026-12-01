"""Framework-independent investigation workflow for the route.

Fetches the incident, runs the investigation, persists the typed outcome, and
returns ONE fixed ``ServiceResult``. It never raises for expected outcomes and
never returns, stores, logs or exposes an exception, its type, its message, or
a traceback. Unexpected errors produce fixed server-side messages only.

Status semantics (see ``db.STATUS_*``):
  investigated      a validated report was persisted
  error             a typed InvestigationFailure was atomically persisted
  error_unrecorded  an unexpected error occurred; NO typed failure was persisted
                    (the page must show the generic panel, never an older
                    stored failure)

This module must not import FastAPI/Starlette.
"""
from __future__ import annotations

import logging
from enum import Enum
from typing import Any, Optional

from . import agent as agent_module
from . import db
from . import inflight
from .db import PersistenceError
from .model_client import ModelClient

logger = logging.getLogger("seaia.investigation")


class ServiceResult(str, Enum):
    NOT_FOUND = "not_found"
    COMPLETED = "completed"                  # validated report persisted
    FAILED_RECORDED = "failed_recorded"      # typed failure persisted
    UNEXPECTED_ERROR = "unexpected_error"    # marked error_unrecorded (best effort)
    PERSISTENCE_FAILED = "persistence_failed"
    BUSY = "busy"


def _mark_error_unrecorded(incident_id: int) -> None:
    """Best effort. A failure here must neither raise nor replace the original
    error, and nothing about it is returned."""
    try:
        db.set_incident_status(incident_id, db.STATUS_ERROR_UNRECORDED)
    except Exception:  # noqa: BLE001 - deliberately swallowed
        logger.warning("could not mark incident %s as %s", incident_id,
                       db.STATUS_ERROR_UNRECORDED)


def run_investigation(incident_id: int, *, model: Any = None,
                      client: Optional[ModelClient] = None) -> ServiceResult:
    """Run one investigation attempt and persist its typed outcome."""
    incident = db.get_incident(incident_id)
    if not incident:
        return ServiceResult.NOT_FOUND
    if not inflight.acquire(incident_id):
        return ServiceResult.BUSY

    try:
        try:
            events = db.get_events_for_incident(incident_id)
            if client is None:
                from .openai_adapter import build_default_client
                client = build_default_client()
            outcome = agent_module.investigate(incident, events, client=client)
        except Exception:  # noqa: BLE001 - unexpected; server-log only
            logger.error("incident investigation failed unexpectedly for incident %s",
                         incident_id)
            _mark_error_unrecorded(incident_id)
            return ServiceResult.UNEXPECTED_ERROR

        try:
            actual_model = getattr(client, "last_successful_model", None) or model
            attempts = getattr(client, "attempts", ())
            failure = agent_module.apply_outcome(
                incident_id, outcome, model=actual_model, attempts=attempts)
        except PersistenceError:
            logger.error("could not persist the investigation outcome for incident %s",
                         incident_id)
            _mark_error_unrecorded(incident_id)
            return ServiceResult.PERSISTENCE_FAILED
        except Exception:  # noqa: BLE001 - unexpected; server-log only
            logger.error("unexpected error while saving the outcome for incident %s",
                         incident_id)
            _mark_error_unrecorded(incident_id)
            return ServiceResult.UNEXPECTED_ERROR

        return (ServiceResult.COMPLETED if failure is None
                else ServiceResult.FAILED_RECORDED)
    finally:
        inflight.release(incident_id)

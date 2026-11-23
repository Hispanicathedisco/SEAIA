"""Process-local exclusion for model work on one incident.

The application documents a single-process, in-memory rate limiter.  This
guard follows the same deployment model and prevents parallel chat and
investigation requests from multiplying model calls for the same incident.
"""
from __future__ import annotations

import threading

_lock = threading.Lock()
_active: set[int] = set()


def acquire(incident_id: int) -> bool:
    """Claim an incident without waiting; false means another request owns it."""
    with _lock:
        if incident_id in _active:
            return False
        _active.add(incident_id)
        return True


def release(incident_id: int) -> None:
    """Release a claim. Discard keeps cleanup safe after exceptional paths."""
    with _lock:
        _active.discard(incident_id)

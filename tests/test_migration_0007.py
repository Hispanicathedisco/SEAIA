"""Migration 0007: incident trigger recency and ordering support."""
from __future__ import annotations

import sqlite3

from app.db import MIGRATIONS, _apply_migrations


def test_migration_backfills_existing_incidents_and_creates_index(tmp_path):
    path = tmp_path / "before_0007.db"
    pre7 = tuple(m for m in MIGRATIONS if m.version < 7)
    _apply_migrations(path, pre7)
    with sqlite3.connect(str(path)) as conn:
        conn.execute(
            "INSERT INTO incidents "
            "(rule, host, pid, title, severity, status, created_ts, event_ids) "
            "VALUES ('R3', 'H', NULL, 'old', 'high', 'open', ?, '[]')",
            ("2026-11-10T10:00:00+00:00",))

    _apply_migrations(path, MIGRATIONS)
    with sqlite3.connect(str(path)) as conn:
        assert conn.execute(
            "SELECT last_triggered_ts FROM incidents").fetchone()[0] == \
            "2026-11-10T10:00:00+00:00"
        index = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='index' "
            "AND name='ix_incidents_last_triggered'").fetchone()
        assert index is not None and "last_triggered_ts DESC" in index[0]

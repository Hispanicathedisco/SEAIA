"""Schema for the incident-scoped follow-up chat (migration 0006).

Standard library only and import-free so ``db.py`` (the migration list) and
``telemetry/admin.py`` (restore-check object inventory) can both use it without
an import cycle. Every table is additive; nothing existing is altered.

Isolation is enforced by the database itself, not only by the service:

* a conversation belongs to exactly one incident and exactly one SAVED
  assessment of that incident (trigger ``trg_chat_conv_assessment_scope``);
* every message, tool-call audit row and failure row repeats the incident id,
  and a trigger rejects any row whose incident id differs from its
  conversation's, so a row can never be attached across incidents;
* message content and audit fields are length-bounded by CHECK constraints;
* all chat tables are append-only (UPDATE and DELETE are refused).
"""
from __future__ import annotations

MIGRATION_NAME = "0006_incident_chat"

MAX_STORED_MESSAGE_BYTES = 8192        # hard DB ceiling; the service limits are lower
MAX_STORED_ARGS_BYTES = 1024
MAX_STORED_IDS_BYTES = 4096

CHAT_TABLES = (
    ("chat_conversations", """CREATE TABLE chat_conversations (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id   INTEGER NOT NULL REFERENCES incidents(id),
    assessment_id INTEGER NOT NULL REFERENCES assessments(id),
    created_ts    TEXT NOT NULL,
    UNIQUE (incident_id, assessment_id)
)"""),
    ("chat_messages", f"""CREATE TABLE chat_messages (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id INTEGER NOT NULL REFERENCES chat_conversations(id),
    incident_id     INTEGER NOT NULL REFERENCES incidents(id),
    role            TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
    content         TEXT NOT NULL CHECK (length(CAST(content AS BLOB)) BETWEEN 1 AND {MAX_STORED_MESSAGE_BYTES}),
    citations_json  TEXT NOT NULL DEFAULT '[]'
        CHECK (length(citations_json) <= {MAX_STORED_IDS_BYTES}),
    created_ts      TEXT NOT NULL
)"""),
    ("chat_tool_calls", f"""CREATE TABLE chat_tool_calls (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id INTEGER NOT NULL REFERENCES chat_conversations(id),
    incident_id     INTEGER NOT NULL REFERENCES incidents(id),
    tool_name       TEXT NOT NULL CHECK (length(tool_name) BETWEEN 1 AND 64),
    args_json       TEXT NOT NULL CHECK (length(CAST(args_json AS BLOB)) <= {MAX_STORED_ARGS_BYTES}),
    outcome         TEXT NOT NULL CHECK (outcome IN
        ('ok', 'rejected_unknown_tool', 'rejected_arguments', 'rejected_scope',
         'rejected_budget', 'tool_error')),
    row_count       INTEGER NOT NULL DEFAULT 0 CHECK (row_count >= 0),
    withheld_count  INTEGER NOT NULL DEFAULT 0 CHECK (withheld_count >= 0),
    telemetry_ids_json TEXT NOT NULL DEFAULT '[]'
        CHECK (length(telemetry_ids_json) <= {MAX_STORED_IDS_BYTES}),
    created_ts      TEXT NOT NULL
)"""),
    ("chat_failures", """CREATE TABLE chat_failures (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id INTEGER NOT NULL REFERENCES chat_conversations(id),
    incident_id     INTEGER NOT NULL REFERENCES incidents(id),
    correlation_id  TEXT NOT NULL UNIQUE
        CHECK (length(correlation_id) = 12 AND correlation_id NOT GLOB '*[^0-9a-f]*'),
    category        TEXT NOT NULL CHECK (category IN
        ('model_client', 'model_protocol', 'output_invalid', 'output_too_large',
         'citation_invalid', 'unexpected')),
    created_ts      TEXT NOT NULL
)"""),
)

CHAT_INDEXES = (
    ("ix_chat_msg_conv", "CREATE INDEX ix_chat_msg_conv ON chat_messages(conversation_id, id)"),
    ("ix_chat_tc_conv", "CREATE INDEX ix_chat_tc_conv ON chat_tool_calls(conversation_id, id)"),
    ("ix_chat_fail_conv", "CREATE INDEX ix_chat_fail_conv ON chat_failures(conversation_id, id)"),
)


def _scope_trigger(table: str) -> tuple:
    name = f"trg_{table}_incident_scope"
    return (name, f"""CREATE TRIGGER {name} BEFORE INSERT ON {table}
FOR EACH ROW WHEN NOT EXISTS (
    SELECT 1 FROM chat_conversations c
    WHERE c.id = NEW.conversation_id AND c.incident_id = NEW.incident_id)
BEGIN SELECT RAISE(ABORT, 'chat row incident scope'); END""")


def _append_only(table: str) -> tuple:
    return (
        (f"trg_{table}_no_update", f"CREATE TRIGGER trg_{table}_no_update BEFORE UPDATE ON {table} "
                                   f"BEGIN SELECT RAISE(ABORT, 'chat rows are append-only'); END"),
        (f"trg_{table}_no_delete", f"CREATE TRIGGER trg_{table}_no_delete BEFORE DELETE ON {table} "
                                   f"BEGIN SELECT RAISE(ABORT, 'chat rows are append-only'); END"),
    )


CHAT_TRIGGERS = (
    ("trg_chat_conv_assessment_scope", """CREATE TRIGGER trg_chat_conv_assessment_scope
BEFORE INSERT ON chat_conversations FOR EACH ROW WHEN NOT EXISTS (
    SELECT 1 FROM assessments a WHERE a.id = NEW.assessment_id AND a.incident_id = NEW.incident_id)
BEGIN SELECT RAISE(ABORT, 'chat conversation assessment scope'); END"""),
    _scope_trigger("chat_messages"),
    _scope_trigger("chat_tool_calls"),
    _scope_trigger("chat_failures"),
) + tuple(t for table in ("chat_conversations", "chat_messages", "chat_tool_calls", "chat_failures")
          for t in _append_only(table))

TABLE_NAMES = tuple(name for name, _ in CHAT_TABLES)
INDEX_NAMES = tuple(name for name, _ in CHAT_INDEXES)
TRIGGER_NAMES = tuple(name for name, _ in CHAT_TRIGGERS)


def apply_0006(conn, error_type) -> None:
    """Create every chat object inside the caller's migration transaction.

    Plain CREATE (no IF NOT EXISTS): a pre-existing object of the same name fails
    the migration clearly instead of being silently adopted."""
    for name in TABLE_NAMES + INDEX_NAMES + TRIGGER_NAMES:
        if conn.execute("SELECT 1 FROM sqlite_master WHERE name = ?", (name,)).fetchone():
            raise error_type(f"migration {MIGRATION_NAME} failed: existing object '{name}' "
                             f"conflicts; rolled back, nothing was recorded")
    for _, sql in CHAT_TABLES + CHAT_INDEXES + CHAT_TRIGGERS:
        conn.execute(sql)

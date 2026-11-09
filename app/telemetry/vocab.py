"""Closed vocabularies for the live-telemetry contract (PM1).

Everything a wire message or an acknowledgment may say is drawn from a fixed
set defined here: rejection codes, event types, field enums, coverage states,
queue states, anomaly kinds, detection states. No free text ever travels in a
response. Pure standard library; no framework, network, or application imports.
"""
from __future__ import annotations

from enum import Enum
from typing import FrozenSet


class RejectionCode(str, Enum):
    """Stable, bounded per-event outcome codes (design 6.4 plus the conflict code)."""
    UNKNOWN_FIELD = "unknown_field"
    INVALID_TYPE = "invalid_type"
    MISSING_FIELD = "missing_field"
    VALUE_OUT_OF_RANGE = "value_out_of_range"
    FIELD_TOO_LONG = "field_too_long"
    EVENT_TOO_LARGE = "event_too_large"
    INVALID_TIMESTAMP = "invalid_timestamp"
    TS_FUTURE = "ts_future"
    TS_STALE = "ts_stale"
    INVALID_GUID = "invalid_guid"
    INVALID_IP = "invalid_ip"
    INVALID_HASH = "invalid_hash"
    INVALID_ENUM = "invalid_enum"
    INVALID_TEXT = "invalid_text"
    HOST_MISMATCH = "host_mismatch"
    CHANNEL_NOT_ALLOWED = "channel_not_allowed"
    SERVER_OWNED_FIELD = "server_owned_field"
    EVENT_CONFLICT = "event_conflict"       # acknowledgment code for a conflicting event


# Collector-side only (never sent to, or accepted from, the server as a result code).
LOCAL_REJECTION_SOURCE_VALUE_TOO_LARGE = "source_value_too_large"


class EventType(str, Enum):
    PROCESS = "process"
    NETWORK = "network"
    DNS = "dns"
    FILE = "file"
    REGISTRY = "registry"
    PROCESS_ACCESS = "process_access"
    REMOTE_THREAD = "remote_thread"
    PROCESS_TAMPER = "process_tamper"
    SYSMON_STATE = "sysmon_state"
    POWERSHELL = "powershell"
    AUTHENTICATION = "authentication"
    LOG_CLEARED = "log_cleared"
    EVENTLOG = "eventlog"


class SignatureStatus(str, Enum):
    VALID = "valid"
    INVALID = "invalid"
    UNSIGNED = "unsigned"
    UNKNOWN = "unknown"


class Protocol(str, Enum):
    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"
    OTHER = "other"
    UNKNOWN = "unknown"


class Direction(str, Enum):
    OUTBOUND = "outbound"
    INBOUND = "inbound"
    UNKNOWN = "unknown"


class FileAction(str, Enum):
    CREATE = "create"
    DELETE = "delete"
    RENAME = "rename"
    MODIFY = "modify"
    UNKNOWN = "unknown"


class RegistryAction(str, Enum):
    CREATE_KEY = "create_key"
    DELETE_KEY = "delete_key"
    SET_VALUE = "set_value"
    DELETE_VALUE = "delete_value"
    RENAME = "rename"
    UNKNOWN = "unknown"


class AuthResult(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class Channel(str, Enum):
    SYSMON = "Microsoft-Windows-Sysmon/Operational"
    POWERSHELL = "Microsoft-Windows-PowerShell/Operational"
    SECURITY = "Security"


class Source(str, Enum):
    SYSMON = "sysmon"
    POWERSHELL = "powershell"
    SECURITY = "security"


class CoverageState(str, Enum):
    OK = "ok"
    CHANNEL_MISSING = "channel_missing"
    ACCESS_DENIED = "access_denied"
    POLICY_UNVERIFIED = "policy_unverified"
    READ_ERROR = "read_error"
    GAP_POSSIBLE = "gap_possible"
    LOG_CLEARED = "log_cleared"
    DISABLED_BY_CONFIG = "disabled_by_config"
    QUEUE_FULL = "queue_full"


class QueueState(str, Enum):
    EMPTY = "empty"
    NORMAL = "normal"
    HIGH = "high"
    FULL = "full"
    UNKNOWN = "unknown"


class AnomalyKind(str, Enum):
    RECORD_ID_REUSE = "record_id_reuse"
    CHANNEL_RESET_SUSPECTED = "channel_reset_suspected"
    GAP_POSSIBLE = "gap_possible"
    LOG_CLEARED = "log_cleared"
    QUEUE_FULL = "queue_full"
    CHECKPOINT_REGRESSION_SUSPECTED = "checkpoint_regression_suspected"
    CLOCK_SKEW = "clock_skew"
    STALE_EVENTS = "stale_events"
    FUTURE_EVENTS = "future_events"


class DetectionState(str, Enum):
    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"


class AckOutcome(str, Enum):
    DUPLICATE = "duplicate"
    CONFLICT = "conflict"
    REJECTED = "rejected"


class HeartbeatCounter(str, Enum):
    """The closed list of counters a heartbeat may report (at most 12)."""
    BATCHES_SENT = "batches_sent"
    EVENTS_SENT = "events_sent"
    EVENTS_READ = "events_read"
    DEAD_LETTERED = "dead_lettered"
    OVERSIZED_VALUES_REJECTED = "oversized_values_rejected"
    QUARANTINED_FILES = "quarantined_files"
    SEND_FAILURES = "send_failures"
    AUTH_FAILURES = "auth_failures"
    CLOCK_SKEW_EVENTS = "clock_skew_events"
    RESTARTS = "restarts"


def values(enum_cls) -> FrozenSet[str]:
    return frozenset(member.value for member in enum_cls)


# Fields only the server may assign. A client that sends one is rejected.
SERVER_OWNED_FIELDS: FrozenSet[str] = frozenset({
    "collector_id", "batch_id", "received_ts", "ingest_source",
    "ingest_batch_pk", "event_sha256", "ts_epoch_us", "ts_zone",
})

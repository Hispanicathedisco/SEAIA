"""Pydantic schemas: telemetry input + tool argument validation.

Tool arguments are re-validated by Pydantic before execution — this is one of
the security checks described in section 3 of the Phase 2 report.
"""
from __future__ import annotations
from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, Field


class TelemetryEvent(BaseModel):
    timestamp: datetime
    host: str = Field(..., min_length=1, max_length=128)
    event_id: int
    event_type: str = Field(default="process")  # process|powershell|network|eventlog
    process: Optional[str] = Field(default=None, max_length=256)
    pid: Optional[int] = Field(default=None, ge=0, le=10_000_000)
    parent_pid: Optional[int] = Field(default=None, ge=0, le=10_000_000)
    parent_process: Optional[str] = Field(default=None, max_length=256)
    command_line: Optional[str] = Field(default="", max_length=8192)
    user: Optional[str] = Field(default=None, max_length=128)
    dest_ip: Optional[str] = Field(default=None, max_length=64)
    dest_port: Optional[int] = Field(default=None, ge=0, le=65535)


# --- Tool argument schemas (validated server side) ---

class ProcessContextArgs(BaseModel):
    host: str = Field(..., min_length=1, max_length=128)
    pid: int = Field(..., ge=0, le=10_000_000)


class RelatedEventsArgs(BaseModel):
    host: str = Field(..., min_length=1, max_length=128)
    start_time: datetime
    end_time: datetime
    event_ids: List[int] = Field(default_factory=list)


class NetworkConnArgs(BaseModel):
    host: str = Field(..., min_length=1, max_length=128)
    pid: int = Field(..., ge=0, le=10_000_000)
    time_window_minutes: int = Field(default=30, ge=1, le=1440)
"""Scans under approval API shapes (ADR-0023)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field, field_validator

from app.models.scan import RunStatus, ScopeStatus
from app.schemas.auth import StrictModel


def _strip_all(values: list[str]) -> list[str]:
    return [v.strip() for v in values if v.strip()]


class ScopeIn(StrictModel):
    """A proposed scope, or a change to one (``replaces_id``). It takes effect when a second
    person approves it."""

    integration_id: uuid.UUID
    name: str = Field(min_length=1, max_length=100)
    networks: list[str] = Field(min_length=1, max_length=64)
    excluded: list[str] = Field(default_factory=list, max_length=64)
    days: int = Field(ge=1, le=127)
    start_minute: int = Field(ge=0, le=1439)
    end_minute: int = Field(ge=1, le=1440)
    timezone: str = Field(min_length=1, max_length=64)
    cadence_days: int | None = Field(default=None, ge=1, le=90)
    replaces_id: uuid.UUID | None = None
    reason: str = Field(min_length=10, max_length=2000)

    @field_validator("name", "timezone", "reason")
    @classmethod
    def _strip(cls, value: str) -> str:
        return value.strip()

    @field_validator("networks", "excluded")
    @classmethod
    def _items(cls, value: list[str]) -> list[str]:
        if any(len(v) > 64 for v in value):
            raise ValueError("an address or network is at most 64 characters")
        return _strip_all(value)


class ScopeOut(BaseModel):
    id: uuid.UUID
    integration_id: uuid.UUID
    integration_name: str
    simulated: bool
    name: str
    networks: list[str]
    excluded: list[str]
    addresses: int
    days: int
    start_minute: int
    end_minute: int
    timezone: str
    hours: str  # in words, e.g. "Mon to Fri, 22:00 to 05:00 (overnight), America/Chicago"
    open_now: bool
    next_open: datetime | None
    cadence_days: int | None
    next_run_at: datetime | None
    status: ScopeStatus
    busy: bool  # a scan in it is queued or running, so no change can be proposed now
    proposed_by: str
    approved_by: str
    created_at: datetime
    replaces_id: uuid.UUID | None
    retired_at: datetime | None
    retired_by: str | None


class RetireIn(StrictModel):
    reason: str = Field(min_length=5, max_length=2000)


class RunIn(StrictModel):
    scope_id: uuid.UUID
    # Empty: the whole scope. Otherwise addresses or networks inside it.
    targets: list[str] = Field(default_factory=list, max_length=64)
    reason: str | None = Field(default=None, max_length=2000)

    @field_validator("targets")
    @classmethod
    def _items(cls, value: list[str]) -> list[str]:
        if any(len(v) > 64 for v in value):
            raise ValueError("an address or network is at most 64 characters")
        return _strip_all(value)


class RunOut(BaseModel):
    id: uuid.UUID
    scope_id: uuid.UUID
    scope_name: str
    integration_id: uuid.UUID
    targets: list[str]
    status: RunStatus
    requested_by: str
    reason: str | None
    requested_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    progress: int | None
    stop_requested: bool
    stopped_by: str | None
    detail: str | None
    gmp_task_id: str | None


class ScanOverview(BaseModel):
    scopes: list[ScopeOut]
    runs: list[RunOut]
    # Per Greenbone integration: is the scan-only login set (the API cannot read it).
    scan_logins: dict[str, bool]

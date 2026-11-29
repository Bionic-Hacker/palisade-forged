"""Detections: alerts raised by a tenant's tools (ADR-0010)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel

from app.core.provenance import Provenance
from app.models.detection import Severity


class DetectionOut(BaseModel):
    id: uuid.UUID
    detected_at: datetime
    severity: Severity
    rule_id: str
    rule_level: int
    title: str
    rule_groups: list[str]
    mitre_techniques: list[str]
    mitre_tactics: list[str]
    host_name: str | None
    host_ip: str | None
    agent_id: str | None
    # The inventory entry for that host, when its agent is in Assets.
    asset_id: uuid.UUID | None
    location: str | None
    full_log: str | None
    provenance: Provenance
    integration_id: uuid.UUID
    integration_name: str
    connector: str
    source_ref: str
    observed_at: datetime


class SeverityCounts(BaseModel):
    critical: int
    high: int
    medium: int
    low: int


class DetectionList(BaseModel):
    items: list[DetectionOut]
    total: int  # matching the filters, before the limit
    last_24_hours: SeverityCounts  # across everything, whatever the filters

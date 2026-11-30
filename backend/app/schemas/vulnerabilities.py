"""Vulnerabilities: what a tenant's tools report as exploitable on its hosts (ADR-0012)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel

from app.core.provenance import Provenance
from app.models.detection import Severity
from app.models.finding import FindingEventKind, FindingStatus


class VulnerabilityOut(BaseModel):
    id: uuid.UUID  # the finding
    cve: str
    severity: Severity | None  # None while the tool has not scored it
    score: float | None
    score_version: str | None
    under_evaluation: bool
    category: str | None
    package_name: str
    package_version: str | None
    package_arch: str | None
    package_path: str | None
    condition: str | None  # the tool's remediation statement
    fixed_version: str | None  # the upgrade target, when the condition names one
    title: str | None
    reference: str | None
    published_at: datetime | None
    tool_detected_at: datetime | None
    agent_id: str | None
    host_name: str | None
    asset_id: uuid.UUID | None
    status: FindingStatus
    first_seen_at: datetime
    opened_at: datetime
    last_seen_at: datetime
    resolved_at: datetime | None
    provenance: Provenance
    integration_id: uuid.UUID
    integration_name: str
    source_ref: str


class VulnerabilityEventOut(BaseModel):
    kind: FindingEventKind
    at: datetime


class VulnerabilityDetail(VulnerabilityOut):
    events: list[VulnerabilityEventOut]


class OpenCounts(BaseModel):
    critical: int
    high: int
    medium: int
    low: int
    unscored: int
    opened_last_7_days: int


class VulnerabilityList(BaseModel):
    items: list[VulnerabilityOut]
    total: int  # matching the filters, before the limit
    open: OpenCounts  # across everything open, whatever the filters


class AssetVulnerabilityCounts(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    unscored: int = 0
    total: int = 0


class PackageGroup(BaseModel):
    """One remediation: a package and the tool's condition, across every affected host."""

    package_name: str
    condition: str | None
    fixed_version: str | None
    versions: list[str]
    cves: list[str]  # the worst first, at most 20
    cve_count: int
    hosts: list[str]  # at most 20
    host_count: int
    finding_count: int
    worst_severity: Severity | None
    max_score: float | None


class PackageGroupList(BaseModel):
    items: list[PackageGroup]
    total: int

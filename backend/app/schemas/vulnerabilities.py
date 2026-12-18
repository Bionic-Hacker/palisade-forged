"""Vulnerabilities: what a tenant's tools report as exploitable on its hosts (ADR-0012)."""

from __future__ import annotations

import uuid
from datetime import date, datetime

from pydantic import BaseModel

from app.core.provenance import Provenance
from app.core.remediation import Policy, Tier
from app.models.detection import Severity
from app.models.finding import FindingEventKind, FindingKind, FindingStatus
from app.schemas.exceptions import ExceptionSummary


class NetworkOut(BaseModel):
    """Where a network scan found it (ADR-0017)."""

    host_ip: str
    port: int | None  # None for a host-level result
    protocol: str | None
    port_label: str  # as the scanner printed it: 443/tcp, general/tcp
    nvt_oid: str  # the Greenbone test
    nvt_name: str
    qod: int | None  # quality of detection, percent
    solution_type: str | None
    solution: str | None


class VulnerabilityOut(BaseModel):
    id: uuid.UUID  # the finding
    # A CVE in a package (Wazuh), a CVE a network scan found (Greenbone), or a network scan
    # result that names no CVE (network_weakness, ADR-0020).
    kind: FindingKind
    cve: str | None  # None for a network result without a CVE
    severity: Severity | None  # None while the tool has not scored it
    score: float | None
    score_version: str | None
    under_evaluation: bool
    category: str | None
    package_name: str | None  # a package vulnerability's; None for a network one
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
    # The deadline: None until worked out. due_at None in the upgrade tier. remediation_policy
    # says which rule gave it: BOD 26-04 for a CVE (ADR-0013), ADR-0020 for a result without one.
    remediation_tier: Tier | None
    due_at: datetime | None
    forensic_triage: bool
    remediation_basis: str | None
    remediation_policy: Policy | None = None
    # What CISA and FIRST say about the CVE (None: not known yet).
    kev: bool
    kev_date_added: date | None
    kev_ransomware: bool | None
    kev_forensic_triage: bool | None  # CISA's own flag on the KEV entry
    epss: float | None
    epss_percentile: float | None
    # A risk exception in force (ADR-0014): the deadline stands, but is not counted as missed.
    exception: ExceptionSummary | None
    network: NetworkOut | None = None  # for a network vulnerability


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
    # Deadlines (ADR-0013), across everything open.
    overdue: int
    due_within_7_days: int
    forensic_triage: int
    in_kev: int
    excepted: int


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
    """One remediation, across every affected host: a package and the tool's condition, or, for
    a network vulnerability, a Greenbone test and its fix (ADR-0017)."""

    kind: FindingKind = FindingKind.PACKAGE_VULNERABILITY
    package_name: str  # the package; for a network remediation, the test's name
    nvt_oid: str | None = None  # the test, for a network remediation
    condition: str | None
    fixed_version: str | None
    versions: list[str]  # installed versions; for a network remediation, the ports
    cves: list[str]  # the worst first, at most 20
    cve_count: int
    hosts: list[str]  # at most 20
    host_count: int
    finding_count: int
    worst_severity: Severity | None
    max_score: float | None
    # The most urgent deadline among its findings (ADR-0013).
    earliest_due_at: datetime | None
    most_urgent_tier: Tier | None
    kev: bool  # any of its CVEs is in CISA's KEV
    forensic_triage: int  # findings that need forensic triage


class PackageGroupList(BaseModel):
    items: list[PackageGroup]
    total: int


class IntelFeedOut(BaseModel):
    feed: str  # kev, vulnrichment, epss
    last_attempt_at: datetime | None
    last_success_at: datetime | None
    version: str | None  # KEV's catalog version, EPSS's score date
    records: int | None
    detail: str | None  # where it came from, or why the last attempt failed


class IntelStatus(BaseModel):
    feeds: list[IntelFeedOut]

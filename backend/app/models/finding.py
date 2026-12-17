"""Findings: what a tenant's tools say is wrong on its assets (ADR-0012).

Phase 0's data model has one ``findings`` table for every kind of finding (package
vulnerabilities now; cloud posture, code, container and IaC findings later), so one SLA, risk
and reporting engine serves them all. Each kind keeps its own details in a 1:1 table beside it:
``finding_vulnerability`` for a CVE in an installed package.

A finding is one problem as one tool reports it on one asset, keyed by the tool's own identifier
(for Wazuh, the indexer document ID, which combines the agent, the package and the CVE), so a
dual-architecture library or a second installed version is a separate finding, not a duplicate.

Tools report current state, not events, so a finding's status follows what the tool reports:
OPEN while it is reported, RESOLVED once a complete read no longer contains it, OPEN again if it
returns. Every change is written to ``finding_events``, append-only, so how long each finding was
open is evidence (time to remediate, SLAs). A person's decision about a finding, such as
accepting the risk, is a separate approved record, never this status.

The app role inserts findings and updates only what the tool observes and the status; the kind,
the integration, the tool's identifier, the provenance label, and the CVE and package of a
vulnerability are fixed at insert (migration 0008).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKeyConstraint,
    Index,
    Integer,
    SmallInteger,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.provenance import ProvenanceMixin, provenance_constraints
from app.db.base import SCHEMA, Base
from app.models._types import StrEnumType, uuid_pk
from app.models.detection import Severity
from app.models.tenant import tenant_fk


class FindingKind(StrEnum):
    PACKAGE_VULNERABILITY = "package_vulnerability"  # a CVE in an installed package (Wazuh)
    NETWORK_VULNERABILITY = "network_vulnerability"  # a CVE a network scan found (Greenbone)
    NETWORK_WEAKNESS = "network_weakness"  # a scan result that names no CVE (ADR-0020)


# The kinds that carry a CVE in finding_vulnerability, and so a BOD 26-04 deadline.
VULNERABILITY_KINDS = (FindingKind.PACKAGE_VULNERABILITY, FindingKind.NETWORK_VULNERABILITY)
# Every kind the Vulnerabilities pages, exceptions and the report cover: the CVE kinds, and
# network results without a CVE, which carry a deadline of their own (ADR-0020).
LISTED_KINDS = (*VULNERABILITY_KINDS, FindingKind.NETWORK_WEAKNESS)
# The kinds found by a network scan, which keep where they were found in finding_network.
NETWORK_KINDS = (FindingKind.NETWORK_VULNERABILITY, FindingKind.NETWORK_WEAKNESS)


class FindingStatus(StrEnum):
    OPEN = "open"
    RESOLVED = "resolved"


class FindingEventKind(StrEnum):
    OPENED = "opened"
    RESOLVED = "resolved"
    REOPENED = "reopened"


class Finding(ProvenanceMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (
        *provenance_constraints("findings"),
        ForeignKeyConstraint(
            ["tenant_id", "integration_id"],
            [f"{SCHEMA}.integrations.tenant_id", f"{SCHEMA}.integrations.id"],
            name="fk_findings_integration",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            [f"{SCHEMA}.assets.tenant_id", f"{SCHEMA}.assets.id"],
            name="fk_findings_asset",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("tenant_id", "integration_id", "source_ref", name="uq_findings_source"),
        # The target of the details' and the history's tenant-composite foreign keys.
        UniqueConstraint("tenant_id", "id", name="uq_findings_tenant_id"),
        CheckConstraint("source_ref IS NOT NULL", name="source_ref_required"),
        CheckConstraint(
            "kind IN ('package_vulnerability', 'network_vulnerability', 'network_weakness')",
            name="kind_known",
        ),
        CheckConstraint(
            "severity IS NULL OR severity IN ('critical', 'high', 'medium', 'low')",
            name="severity_known",
        ),
        CheckConstraint("status IN ('open', 'resolved')", name="status_known"),
        CheckConstraint(
            "(status = 'resolved') = (resolved_at IS NOT NULL)", name="resolved_when_resolved"
        ),
        CheckConstraint("score IS NULL OR (score >= 0 AND score <= 10)", name="score_range"),
        CheckConstraint(
            "remediation_tier IS NULL OR remediation_tier IN "
            "('3d_triage', '3d', '14d', '30d', '60d', '90d', 'upgrade')",
            name="remediation_tier_known",
        ),
        CheckConstraint(
            "remediation_policy IS NULL OR remediation_policy IN ('bod-26-04', 'adr-0020')",
            name="remediation_policy_known",
        ),
        # Every deadline says which policy gave it, and each policy uses only its own tiers.
        CheckConstraint(
            "(remediation_policy IS NULL) = (remediation_tier IS NULL)",
            name="policy_with_every_tier",
        ),
        CheckConstraint(
            "remediation_tier IS NULL OR CASE remediation_policy "
            "WHEN 'bod-26-04' THEN remediation_tier IN "
            "('3d_triage', '3d', '14d', '60d', 'upgrade') "
            "WHEN 'adr-0020' THEN remediation_tier IN ('14d', '30d', '60d', '90d', 'upgrade') "
            "END",
            name="tier_fits_policy",
        ),
        CheckConstraint(
            "forensic_triage = (remediation_tier IS NOT DISTINCT FROM '3d_triage')",
            name="triage_only_in_its_tier",
        ),
        Index("ix_findings_tenant_due", "tenant_id", "status", "due_at"),
        Index("ix_findings_tenant_status_severity", "tenant_id", "kind", "status", "severity"),
        Index("ix_findings_asset", "tenant_id", "asset_id", "status"),
        Index("ix_findings_tenant_opened", "tenant_id", "opened_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = tenant_fk()
    integration_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    kind: Mapped[FindingKind] = mapped_column(StrEnumType(FindingKind, 32), nullable=False)
    title: Mapped[str] = mapped_column(String(2000), nullable=False)
    # None while the tool has not scored it yet ("under evaluation").
    severity: Mapped[Severity | None] = mapped_column(StrEnumType(Severity, 16))
    score: Mapped[float | None] = mapped_column(Float)
    agent_id: Mapped[str | None] = mapped_column(String(16))
    host_name: Mapped[str | None] = mapped_column(String(255))
    asset_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    status: Mapped[FindingStatus] = mapped_column(StrEnumType(FindingStatus, 16), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # When it last became open: first seen, or reopened.
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # When the tool last (re)detected it; tools rewrite this on each scan.
    tool_detected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # The sync run that last saw it: a complete run resolves what it did not see.
    last_sync_run: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    # The remediation deadline under BOD 26-04 (app.core.remediation, ADR-0013), worked out from
    # the asset's exposure and the CVE's intelligence, never typed in. Recomputed when any input
    # changes; due_at counts from opened_at, so a reopened finding starts a new clock. NULL
    # tier: not worked out yet. NULL due_at in the upgrade tier: no deadline.
    remediation_tier: Mapped[str | None] = mapped_column(String(16))
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    forensic_triage: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    remediation_basis: Mapped[str | None] = mapped_column(String(300))
    # Which rule set the deadline (app.core.remediation.Policy): BOD 26-04 or ADR-0020.
    remediation_policy: Mapped[str | None] = mapped_column(String(16))


class FindingVulnerability(Base):
    """The CVE of a vulnerability finding, and a package vulnerability's package (1:1).

    Every finding that names a CVE has one, so deadlines, exceptions and reports read the CVE
    in one place whichever tool found it. The package is required for a package vulnerability
    and absent for a network one; a trigger holds the database to that (migration 0012).
    """

    __tablename__ = "finding_vulnerability"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            [f"{SCHEMA}.findings.tenant_id", f"{SCHEMA}.findings.id"],
            name="fk_finding_vulnerability_finding",
            ondelete="RESTRICT",
        ),
        Index("ix_finding_vulnerability_cve", "tenant_id", "cve"),
        Index("ix_finding_vulnerability_package", "tenant_id", "package_name"),
    )

    finding_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    tenant_id: Mapped[uuid.UUID] = tenant_fk()
    cve: Mapped[str] = mapped_column(String(32), nullable=False)
    package_name: Mapped[str | None] = mapped_column(String(255))
    package_version: Mapped[str | None] = mapped_column(String(128))
    package_arch: Mapped[str | None] = mapped_column(String(32))
    package_path: Mapped[str | None] = mapped_column(String(500))
    score_version: Mapped[str | None] = mapped_column(String(16))
    under_evaluation: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    category: Mapped[str | None] = mapped_column(String(32))  # Packages, OS
    # The tool's remediation statement, e.g. "Package less than 3.0.13".
    condition: Mapped[str | None] = mapped_column(String(200))
    # The version the condition names as fixed, when it names one: the upgrade target.
    fixed_version: Mapped[str | None] = mapped_column(String(128))
    reference: Mapped[str | None] = mapped_column(String(1000))
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class FindingNetwork(Base):
    """Where a network scan found a vulnerability (1:1 with its finding, ADR-0017).

    One finding per host, port, Greenbone test (NVT) and CVE. The host, the port and the test
    are fixed at insert; what the scanner says about it (name, quality of detection, the fix,
    the report it was last seen in) is refreshed on every sync.
    """

    __tablename__ = "finding_network"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            [f"{SCHEMA}.findings.tenant_id", f"{SCHEMA}.findings.id"],
            name="fk_finding_network_finding",
            ondelete="RESTRICT",
        ),
        CheckConstraint("port IS NULL OR (port >= 1 AND port <= 65535)", name="port_range"),
        CheckConstraint(
            "(port IS NULL) = (protocol IS NULL) AND "
            "(protocol IS NULL OR protocol IN ('tcp', 'udp'))",
            name="port_with_protocol",
        ),
        CheckConstraint("qod IS NULL OR (qod >= 0 AND qod <= 100)", name="qod_range"),
        Index("ix_finding_network_host", "tenant_id", "host_ip"),
        Index("ix_finding_network_nvt", "tenant_id", "nvt_oid"),
    )

    finding_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    tenant_id: Mapped[uuid.UUID] = tenant_fk()
    host_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    port: Mapped[int | None] = mapped_column(Integer)  # None: a host-level result
    protocol: Mapped[str | None] = mapped_column(String(8))
    port_label: Mapped[str] = mapped_column(String(32), nullable=False)  # "443/tcp"
    nvt_oid: Mapped[str] = mapped_column(String(64), nullable=False)
    nvt_name: Mapped[str] = mapped_column(String(500), nullable=False)
    qod: Mapped[int | None] = mapped_column(SmallInteger)  # quality of detection, percent
    solution_type: Mapped[str | None] = mapped_column(String(32))  # VendorFix, Mitigation...
    solution: Mapped[str | None] = mapped_column(String(2000))
    task_id: Mapped[str | None] = mapped_column(String(36))  # the scan task, and the report
    report_id: Mapped[str | None] = mapped_column(String(36))  # it was last seen in


class FindingEvent(Base):
    __tablename__ = "finding_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            [f"{SCHEMA}.findings.tenant_id", f"{SCHEMA}.findings.id"],
            name="fk_finding_events_finding",
            ondelete="RESTRICT",
        ),
        CheckConstraint("kind IN ('opened', 'resolved', 'reopened')", name="kind_known"),
        Index("ix_finding_events_finding", "tenant_id", "finding_id", "at"),
        Index("ix_finding_events_tenant_at", "tenant_id", "at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = tenant_fk()
    finding_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    kind: Mapped[FindingEventKind] = mapped_column(
        StrEnumType(FindingEventKind, 16), nullable=False
    )
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    sync_run: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)

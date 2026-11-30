"""Remediation deadlines under CISA BOD 26-04 (ADR-0013).

- cve_intel: what CISA (KEV, Vulnrichment SSVC) and FIRST (EPSS) publish about each CVE a tenant
  has a finding for. Global: the same for every tenant and about none of them, so no tenant_id
  and no row-level security; the app role may read, insert and update it (the worker fills it),
  never delete
- intel_feeds: when each feed was last tried and read, and which version
- assets.exposure (+ who set it, when): BOD 26-04's first question, decided by a person
- findings.remediation_tier, due_at, forensic_triage, remediation_basis: the deadline, worked out
  by app.core.remediation and recomputed when an input changes

Revision ID: 0010
Revises: 0009
Create Date: 2026-11-30 17:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.db.migration_helpers import grant_columns_to_app, grant_to_app

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

S = "palisade"
FINDING_DEADLINE = ("remediation_tier", "due_at", "forensic_triage", "remediation_basis")
ASSET_EXPOSURE = ("exposure", "exposure_set_by_label", "exposure_set_at")


def upgrade() -> None:
    op.create_table(
        "cve_intel",
        sa.Column("cve", sa.String(32), primary_key=True),
        sa.Column("kev", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("kev_date_added", sa.Date()),
        sa.Column("kev_due_date", sa.Date()),
        sa.Column("kev_ransomware", sa.Boolean()),
        sa.Column("kev_name", sa.String(300)),
        sa.Column("kev_forensic_triage", sa.Boolean()),
        sa.Column("ssvc_exploitation", sa.String(16)),
        sa.Column("ssvc_automatable", sa.Boolean()),
        sa.Column("ssvc_technical_impact", sa.String(16)),
        sa.Column("ssvc_checked_at", sa.DateTime(timezone=True)),
        sa.Column("epss", sa.Float()),
        sa.Column("epss_percentile", sa.Float()),
        sa.Column("epss_date", sa.Date()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "cve ~ '^CVE-[0-9]{4}-[0-9]{4,19}$'", name=op.f("ck_cve_intel_cve_format")
        ),
        sa.CheckConstraint(
            "epss IS NULL OR (epss >= 0 AND epss <= 1)", name=op.f("ck_cve_intel_epss_range")
        ),
        sa.CheckConstraint(
            "epss_percentile IS NULL OR (epss_percentile >= 0 AND epss_percentile <= 1)",
            name=op.f("ck_cve_intel_epss_percentile_range"),
        ),
        sa.CheckConstraint(
            "ssvc_exploitation IS NULL OR ssvc_exploitation IN ('none', 'poc', 'active')",
            name=op.f("ck_cve_intel_ssvc_exploitation_known"),
        ),
        sa.CheckConstraint(
            "ssvc_technical_impact IS NULL OR ssvc_technical_impact IN ('partial', 'total')",
            name=op.f("ck_cve_intel_ssvc_technical_impact_known"),
        ),
        sa.CheckConstraint(
            "kev OR kev_date_added IS NULL", name=op.f("ck_cve_intel_kev_dates_only_in_kev")
        ),
        schema=S,
    )
    op.create_table(
        "intel_feeds",
        sa.Column("feed", sa.String(16), primary_key=True),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True)),
        sa.Column("last_success_at", sa.DateTime(timezone=True)),
        sa.Column("version", sa.String(64)),
        sa.Column("records", sa.Integer()),
        sa.Column("detail", sa.String(300)),
        sa.CheckConstraint(
            "feed IN ('kev', 'epss', 'vulnrichment')", name=op.f("ck_intel_feeds_feed_known")
        ),
        schema=S,
    )
    grant_to_app("cve_intel", "SELECT", "INSERT", "UPDATE")
    grant_to_app("intel_feeds", "SELECT", "INSERT", "UPDATE")

    op.add_column(
        "assets",
        sa.Column("exposure", sa.String(16), nullable=False, server_default="unknown"),
        schema=S,
    )
    op.add_column("assets", sa.Column("exposure_set_by_label", sa.String(254)), schema=S)
    op.add_column("assets", sa.Column("exposure_set_at", sa.DateTime(timezone=True)), schema=S)
    op.create_check_constraint(
        op.f("ck_assets_exposure_known"),
        "assets",
        "exposure IN ('unknown', 'exposed', 'internal')",
        schema=S,
    )
    op.create_check_constraint(
        op.f("ck_assets_exposure_set_when_set"),
        "assets",
        "(exposure = 'unknown') = (exposure_set_at IS NULL)",
        schema=S,
    )
    grant_columns_to_app("assets", "UPDATE", *ASSET_EXPOSURE)

    op.add_column("findings", sa.Column("remediation_tier", sa.String(16)), schema=S)
    op.add_column("findings", sa.Column("due_at", sa.DateTime(timezone=True)), schema=S)
    op.add_column(
        "findings",
        sa.Column("forensic_triage", sa.Boolean(), nullable=False, server_default=sa.false()),
        schema=S,
    )
    op.add_column("findings", sa.Column("remediation_basis", sa.String(300)), schema=S)
    op.create_check_constraint(
        op.f("ck_findings_remediation_tier_known"),
        "findings",
        "remediation_tier IS NULL OR remediation_tier IN "
        "('3d_triage', '3d', '14d', '60d', 'upgrade')",
        schema=S,
    )
    op.create_check_constraint(
        op.f("ck_findings_triage_only_in_its_tier"),
        "findings",
        "forensic_triage = (remediation_tier IS NOT DISTINCT FROM '3d_triage')",
        schema=S,
    )
    op.create_index(
        "ix_findings_tenant_due", "findings", ["tenant_id", "status", "due_at"], schema=S
    )
    grant_columns_to_app("findings", "UPDATE", *FINDING_DEADLINE)


def downgrade() -> None:
    op.drop_index("ix_findings_tenant_due", table_name="findings", schema=S)
    for name in ("ck_findings_triage_only_in_its_tier", "ck_findings_remediation_tier_known"):
        op.drop_constraint(op.f(name), "findings", type_="check", schema=S)
    for column in reversed(FINDING_DEADLINE):
        op.drop_column("findings", column, schema=S)
    for name in ("ck_assets_exposure_set_when_set", "ck_assets_exposure_known"):
        op.drop_constraint(op.f(name), "assets", type_="check", schema=S)
    for column in reversed(ASSET_EXPOSURE):
        op.drop_column("assets", column, schema=S)
    op.drop_table("intel_feeds", schema=S)
    op.drop_table("cve_intel", schema=S)

"""Findings from a tenant's tools: the unified table, vulnerability details, history (ADR-0012).

- findings: one row per finding per integration (keyed by the tool's own identifier), every
  kind in one table as Phase 0's data model has it, tenant-scoped under row-level security, with
  provenance labels and a link to the asset. The app role inserts findings and may update only
  what the tool observes and the status
- finding_vulnerability: a package vulnerability's details, 1:1 with its finding. The CVE and
  the package never change
- finding_events: opened, resolved and reopened. SELECT and INSERT only: how long a finding was
  open is evidence
- integrations.sync_detail: room for the alerts and the vulnerabilities summaries of one sync

Revision ID: 0008
Revises: 0007
Create Date: 2026-11-30 13:45:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.db.migration_helpers import grant_columns_to_app, grant_to_app

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

S = "palisade"
# What a tool observes, and the status that follows from it.
FINDING_OBSERVED = (
    "title",
    "severity",
    "score",
    "host_name",
    "asset_id",
    "status",
    "opened_at",
    "last_seen_at",
    "resolved_at",
    "tool_detected_at",
    "last_sync_run",
    "observed_at",
)
VULNERABILITY_OBSERVED = (
    "score_version",
    "under_evaluation",
    "category",
    "condition",
    "fixed_version",
    "reference",
    "published_at",
)


def upgrade() -> None:
    op.alter_column(
        "integrations",
        "sync_detail",
        type_=sa.String(500),
        existing_type=sa.String(200),
        schema=S,
    )
    op.create_table(
        "findings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("integration_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=2000), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=True),
        sa.Column("score", sa.Float(), nullable=True),
        sa.Column("agent_id", sa.String(length=16), nullable=True),
        sa.Column("host_name", sa.String(length=255), nullable=True),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("opened_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("tool_detected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_sync_run", sa.Uuid(), nullable=False),
        sa.Column("provenance", sa.String(length=16), nullable=False),
        sa.Column("source_ref", sa.String(length=256), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_integration_id", sa.Uuid(), nullable=True),
        sa.CheckConstraint(
            "(status = 'resolved') = (resolved_at IS NOT NULL)",
            name=op.f("ck_findings_resolved_when_resolved"),
        ),
        sa.CheckConstraint(
            "kind IN ('package_vulnerability')", name=op.f("ck_findings_kind_known")
        ),
        sa.CheckConstraint(
            "provenance IN ('DEMO', 'IMPORTED', 'LIVE', 'MANUAL', 'SIMULATED') AND "
            "((provenance IN ('IMPORTED', 'LIVE')) = (source_integration_id IS NOT NULL))",
            name=op.f("ck_findings_provenance_label"),
        ),
        sa.CheckConstraint(
            "severity IS NULL OR severity IN ('critical', 'high', 'medium', 'low')",
            name=op.f("ck_findings_severity_known"),
        ),
        sa.CheckConstraint("status IN ('open', 'resolved')", name=op.f("ck_findings_status_known")),
        sa.CheckConstraint(
            "score IS NULL OR (score >= 0 AND score <= 10)", name=op.f("ck_findings_score_range")
        ),
        sa.CheckConstraint("source_ref IS NOT NULL", name=op.f("ck_findings_source_ref_required")),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["palisade.assets.tenant_id", "palisade.assets.id"],
            name="fk_findings_asset",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "integration_id"],
            ["palisade.integrations.tenant_id", "palisade.integrations.id"],
            name="fk_findings_integration",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_integration_id"],
            ["palisade.integrations.tenant_id", "palisade.integrations.id"],
            name="fk_findings_source_integration",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["palisade.tenants.id"],
            name=op.f("fk_findings_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_findings")),
        sa.UniqueConstraint("tenant_id", "id", name="uq_findings_tenant_id"),
        sa.UniqueConstraint("tenant_id", "integration_id", "source_ref", name="uq_findings_source"),
        schema="palisade",
    )
    op.create_index(
        "ix_findings_asset",
        "findings",
        ["tenant_id", "asset_id", "status"],
        unique=False,
        schema="palisade",
    )
    op.create_index(
        "ix_findings_source_integration_id",
        "findings",
        ["source_integration_id"],
        unique=False,
        schema="palisade",
    )
    op.create_index(
        op.f("ix_findings_tenant_id"), "findings", ["tenant_id"], unique=False, schema="palisade"
    )
    op.create_index(
        "ix_findings_tenant_opened",
        "findings",
        ["tenant_id", "opened_at"],
        unique=False,
        schema="palisade",
    )
    op.create_index(
        "ix_findings_tenant_status_severity",
        "findings",
        ["tenant_id", "kind", "status", "severity"],
        unique=False,
        schema="palisade",
    )
    op.create_table(
        "finding_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sync_run", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "kind IN ('opened', 'resolved', 'reopened')", name=op.f("ck_finding_events_kind_known")
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["palisade.findings.tenant_id", "palisade.findings.id"],
            name="fk_finding_events_finding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["palisade.tenants.id"],
            name=op.f("fk_finding_events_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_finding_events")),
        schema="palisade",
    )
    op.create_index(
        "ix_finding_events_finding",
        "finding_events",
        ["tenant_id", "finding_id", "at"],
        unique=False,
        schema="palisade",
    )
    op.create_index(
        "ix_finding_events_tenant_at",
        "finding_events",
        ["tenant_id", "at"],
        unique=False,
        schema="palisade",
    )
    op.create_index(
        op.f("ix_finding_events_tenant_id"),
        "finding_events",
        ["tenant_id"],
        unique=False,
        schema="palisade",
    )
    op.create_table(
        "finding_vulnerability",
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("cve", sa.String(length=32), nullable=False),
        sa.Column("package_name", sa.String(length=255), nullable=False),
        sa.Column("package_version", sa.String(length=128), nullable=True),
        sa.Column("package_arch", sa.String(length=32), nullable=True),
        sa.Column("package_path", sa.String(length=500), nullable=True),
        sa.Column("score_version", sa.String(length=16), nullable=True),
        sa.Column("under_evaluation", sa.Boolean(), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=True),
        sa.Column("condition", sa.String(length=200), nullable=True),
        sa.Column("fixed_version", sa.String(length=128), nullable=True),
        sa.Column("reference", sa.String(length=1000), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["palisade.findings.tenant_id", "palisade.findings.id"],
            name="fk_finding_vulnerability_finding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["palisade.tenants.id"],
            name=op.f("fk_finding_vulnerability_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("finding_id", name=op.f("pk_finding_vulnerability")),
        schema="palisade",
    )
    op.create_index(
        "ix_finding_vulnerability_cve",
        "finding_vulnerability",
        ["tenant_id", "cve"],
        unique=False,
        schema="palisade",
    )
    op.create_index(
        "ix_finding_vulnerability_package",
        "finding_vulnerability",
        ["tenant_id", "package_name"],
        unique=False,
        schema="palisade",
    )
    op.create_index(
        op.f("ix_finding_vulnerability_tenant_id"),
        "finding_vulnerability",
        ["tenant_id"],
        unique=False,
        schema="palisade",
    )

    for table in ("findings", "finding_vulnerability", "finding_events"):
        op.execute(f"ALTER TABLE {S}.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {S}.{table} "
            f"USING (tenant_id = {S}.current_tenant()) "
            f"WITH CHECK (tenant_id = {S}.current_tenant())"
        )
    grant_to_app("findings", "SELECT", "INSERT")
    grant_columns_to_app("findings", "UPDATE", *FINDING_OBSERVED)
    grant_to_app("finding_vulnerability", "SELECT", "INSERT")
    grant_columns_to_app("finding_vulnerability", "UPDATE", *VULNERABILITY_OBSERVED)
    grant_to_app("finding_events", "SELECT", "INSERT")  # history: never edited or deleted


def downgrade() -> None:
    op.execute("UPDATE palisade.integrations SET sync_detail = left(sync_detail, 200)")
    op.alter_column(
        "integrations",
        "sync_detail",
        type_=sa.String(200),
        existing_type=sa.String(500),
        schema=S,
    )
    op.drop_index(
        op.f("ix_finding_vulnerability_tenant_id"),
        table_name="finding_vulnerability",
        schema="palisade",
    )
    op.drop_index(
        "ix_finding_vulnerability_package", table_name="finding_vulnerability", schema="palisade"
    )
    op.drop_index(
        "ix_finding_vulnerability_cve", table_name="finding_vulnerability", schema="palisade"
    )
    op.drop_table("finding_vulnerability", schema="palisade")
    op.drop_index(
        op.f("ix_finding_events_tenant_id"), table_name="finding_events", schema="palisade"
    )
    op.drop_index("ix_finding_events_tenant_at", table_name="finding_events", schema="palisade")
    op.drop_index("ix_finding_events_finding", table_name="finding_events", schema="palisade")
    op.drop_table("finding_events", schema="palisade")
    op.drop_index("ix_findings_tenant_status_severity", table_name="findings", schema="palisade")
    op.drop_index("ix_findings_tenant_opened", table_name="findings", schema="palisade")
    op.drop_index(op.f("ix_findings_tenant_id"), table_name="findings", schema="palisade")
    op.drop_index("ix_findings_source_integration_id", table_name="findings", schema="palisade")
    op.drop_index("ix_findings_asset", table_name="findings", schema="palisade")
    op.drop_table("findings", schema="palisade")

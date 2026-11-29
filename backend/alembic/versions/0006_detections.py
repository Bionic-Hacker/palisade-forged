"""Detections: alerts from a tenant's tools, append-only (ADR-0010).

- detections: one row per alert per integration, tenant-scoped under row-level security, with
  provenance labels and a link to the asset when the tool's agent is in the inventory. The app
  role may SELECT and INSERT only: a detection is evidence and is never edited or deleted
- integrations.alert_cursor: where the next alert read starts
- assets: unique (tenant_id, id), the target of the detections' tenant-composite foreign key

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-28 22:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.db.migration_helpers import grant_to_app

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

S = "palisade"


def upgrade() -> None:
    op.add_column("integrations", sa.Column("alert_cursor", sa.String(200)), schema=S)
    # Lets detections reference an asset of their own tenant only (a composite foreign key).
    op.create_unique_constraint("uq_assets_tenant_id", "assets", ["tenant_id", "id"], schema=S)

    op.create_table(
        "detections",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("integration_id", sa.Uuid(), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("rule_id", sa.String(16), nullable=False),
        sa.Column("rule_level", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("rule_groups", sa.ARRAY(sa.String(64)), nullable=False),
        sa.Column("mitre_techniques", sa.ARRAY(sa.String(16)), nullable=False),
        sa.Column("mitre_tactics", sa.ARRAY(sa.String(64)), nullable=False),
        sa.Column("agent_id", sa.String(16), nullable=True),
        sa.Column("host_name", sa.String(255), nullable=True),
        sa.Column("host_ip", sa.String(64), nullable=True),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("location", sa.String(255), nullable=True),
        sa.Column("full_log", sa.String(2000), nullable=True),
        sa.Column("provenance", sa.String(16), nullable=False),
        sa.Column("source_ref", sa.String(256), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_integration_id", sa.Uuid(), nullable=True),
        sa.CheckConstraint(
            "provenance IN ('DEMO', 'IMPORTED', 'LIVE', 'MANUAL', 'SIMULATED') AND "
            "((provenance IN ('IMPORTED', 'LIVE')) = (source_integration_id IS NOT NULL))",
            name=op.f("ck_detections_provenance_label"),
        ),
        sa.CheckConstraint(
            "rule_level BETWEEN 0 AND 16", name=op.f("ck_detections_rule_level_range")
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low')",
            name=op.f("ck_detections_severity_known"),
        ),
        sa.CheckConstraint(
            "source_ref IS NOT NULL", name=op.f("ck_detections_source_ref_required")
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "integration_id"],
            ["palisade.integrations.tenant_id", "palisade.integrations.id"],
            name="fk_detections_integration",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["palisade.assets.tenant_id", "palisade.assets.id"],
            name="fk_detections_asset",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_integration_id"],
            ["palisade.integrations.tenant_id", "palisade.integrations.id"],
            name="fk_detections_source_integration",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["palisade.tenants.id"],
            name=op.f("fk_detections_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_detections")),
        sa.UniqueConstraint(
            "tenant_id", "integration_id", "source_ref", name="uq_detections_source"
        ),
        schema=S,
    )
    op.create_index("ix_detections_asset", "detections", ["tenant_id", "asset_id"], schema=S)
    op.create_index(
        "ix_detections_source_integration_id", "detections", ["source_integration_id"], schema=S
    )
    op.create_index(
        "ix_detections_tenant_detected", "detections", ["tenant_id", "detected_at"], schema=S
    )
    op.create_index(op.f("ix_detections_tenant_id"), "detections", ["tenant_id"], schema=S)
    op.create_index(
        "ix_detections_tenant_severity", "detections", ["tenant_id", "severity"], schema=S
    )

    op.execute(f"ALTER TABLE {S}.detections ENABLE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON {S}.detections "
        f"USING (tenant_id = {S}.current_tenant()) "
        f"WITH CHECK (tenant_id = {S}.current_tenant())"
    )
    grant_to_app("detections", "SELECT", "INSERT")  # evidence: never edited, never deleted


def downgrade() -> None:
    for index in (
        "ix_detections_tenant_severity",
        op.f("ix_detections_tenant_id"),
        "ix_detections_tenant_detected",
        "ix_detections_source_integration_id",
        "ix_detections_asset",
    ):
        op.drop_index(index, table_name="detections", schema=S)
    op.drop_table("detections", schema=S)
    op.drop_constraint("uq_assets_tenant_id", "assets", type_="unique", schema=S)
    op.drop_column("integrations", "alert_cursor", schema=S)

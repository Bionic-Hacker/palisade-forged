"""Integrations, their health-check history, and the first provenance-labelled table (ADR-0006).

- integrations: tenant-scoped under row-level security. Never deleted (DISCONNECTED is final and
  wipes the credential), so the data they produced keeps a valid provenance reference. The app
  role may SELECT, INSERT and UPDATE, never DELETE
- integration_health_checks: append-only history (SELECT and INSERT only) carrying provenance
  labels, with the label rule as a CHECK constraint
- every reference to an integration is a composite (tenant_id, id) foreign key: PostgreSQL checks
  foreign keys without row-level security, so a plain key would let a row point at another
  tenant's integration

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-27 11:20:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.db.migration_helpers import grant_to_app

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

S = "palisade"
TENANT_TABLES = ("integrations", "integration_health_checks")


def upgrade() -> None:
    op.create_table(
        "integrations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("connector", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("base_url", sa.String(length=512), nullable=True),
        sa.Column("mode", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("verify_tls", sa.Boolean(), nullable=False),
        sa.Column("credential_sealed", sa.LargeBinary(), nullable=True),
        sa.Column("credential_fingerprint", sa.String(length=32), nullable=True),
        sa.Column("credential_set_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("health", sa.String(length=16), nullable=False),
        sa.Column("health_detail", sa.String(length=200), nullable=True),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by_id", sa.Uuid(), nullable=False),
        sa.Column("created_by_label", sa.String(length=254), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("disconnected_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(status = 'DISCONNECTED') = (disconnected_at IS NOT NULL) AND "
            "(status <> 'DISCONNECTED' OR credential_sealed IS NULL)",
            name=op.f("ck_integrations_disconnected_has_no_credential"),
        ),
        sa.CheckConstraint(
            "health IN ('UNKNOWN','HEALTHY','DEGRADED','DOWN')",
            name=op.f("ck_integrations_health_known"),
        ),
        sa.CheckConstraint("mode IN ('LIVE','SIMULATED')", name=op.f("ck_integrations_mode_known")),
        sa.CheckConstraint(
            "status IN ('ACTIVE','PAUSED','DISCONNECTED')",
            name=op.f("ck_integrations_status_known"),
        ),
        sa.CheckConstraint(
            "(credential_sealed IS NULL) = (credential_fingerprint IS NULL)",
            name=op.f("ck_integrations_credential_fingerprint_matches"),
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["palisade.tenants.id"],
            name=op.f("fk_integrations_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_integrations")),
        sa.UniqueConstraint("tenant_id", "id", name="uq_integrations_tenant_id"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_integrations_tenant_name"),
        schema="palisade",
    )
    op.create_index(
        op.f("ix_integrations_tenant_id"),
        "integrations",
        ["tenant_id"],
        unique=False,
        schema="palisade",
    )
    op.create_table(
        "integration_health_checks",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("integration_id", sa.Uuid(), nullable=False),
        sa.Column("outcome", sa.String(length=16), nullable=False),
        sa.Column("detail", sa.String(length=200), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=True),
        sa.Column("latency_ms", sa.Integer(), nullable=True),
        sa.Column("checked_by_id", sa.Uuid(), nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("provenance", sa.String(length=16), nullable=False),
        sa.Column("source_ref", sa.String(length=256), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_integration_id", sa.Uuid(), nullable=True),
        sa.CheckConstraint(
            "outcome IN ('HEALTHY','DEGRADED','DOWN')",
            name=op.f("ck_integration_health_checks_outcome_known"),
        ),
        sa.CheckConstraint(
            "provenance IN ('DEMO', 'IMPORTED', 'LIVE', 'MANUAL', 'SIMULATED') AND "
            "((provenance IN ('IMPORTED', 'LIVE')) = (source_integration_id IS NOT NULL))",
            name=op.f("ck_integration_health_checks_provenance_label"),
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "integration_id"],
            ["palisade.integrations.tenant_id", "palisade.integrations.id"],
            name="fk_integration_health_checks_integration",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_integration_id"],
            ["palisade.integrations.tenant_id", "palisade.integrations.id"],
            name="fk_integration_health_checks_source_integration",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["palisade.tenants.id"],
            name=op.f("fk_integration_health_checks_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_integration_health_checks")),
        schema="palisade",
    )
    op.create_index(
        "ix_integration_health_checks_integration_checked",
        "integration_health_checks",
        ["integration_id", "checked_at"],
        unique=False,
        schema="palisade",
    )
    op.create_index(
        "ix_integration_health_checks_source_integration_id",
        "integration_health_checks",
        ["source_integration_id"],
        unique=False,
        schema="palisade",
    )
    op.create_index(
        op.f("ix_integration_health_checks_tenant_id"),
        "integration_health_checks",
        ["tenant_id"],
        unique=False,
        schema="palisade",
    )

    for table in TENANT_TABLES:
        op.execute(f"ALTER TABLE {S}.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON {S}.{table} "
            f"USING (tenant_id = {S}.current_tenant()) "
            f"WITH CHECK (tenant_id = {S}.current_tenant())"
        )

    grant_to_app("integrations", "SELECT", "INSERT", "UPDATE")  # never DELETE: history
    grant_to_app("integration_health_checks", "SELECT", "INSERT")  # append-only


def downgrade() -> None:
    op.drop_index(
        op.f("ix_integration_health_checks_tenant_id"),
        table_name="integration_health_checks",
        schema="palisade",
    )
    op.drop_index(
        "ix_integration_health_checks_source_integration_id",
        table_name="integration_health_checks",
        schema="palisade",
    )
    op.drop_index(
        "ix_integration_health_checks_integration_checked",
        table_name="integration_health_checks",
        schema="palisade",
    )
    op.drop_table("integration_health_checks", schema="palisade")
    op.drop_index(op.f("ix_integrations_tenant_id"), table_name="integrations", schema="palisade")
    op.drop_table("integrations", schema="palisade")

"""Assets, and what the Wazuh connector needs on integrations (ADR-0009).

- assets: one row per host per integration, tenant-scoped under row-level security, with
  provenance labels. Never deleted (a host the tool stops reporting is marked removed). The app
  role may SELECT and INSERT, and UPDATE only the observed columns: the label, the owning
  integration and the tool's identifier are fixed when the row is written
- integrations: a pinned certificate (the SHA-256 of the one certificate the server may present)
  and the result of the last sync

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-27 22:45:49
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.db.migration_helpers import grant_columns_to_app, grant_to_app

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

S = "palisade"
# The columns a sync may change (app.models.asset.OBSERVED_COLUMNS, copied: a migration must not
# change when the model does).
OBSERVED_COLUMNS = (
    "hostname",
    "ip_address",
    "os_name",
    "os_version",
    "os_platform",
    "agent_status",
    "agent_version",
    "groups",
    "registered_at",
    "last_seen_at",
    "observed_at",
    "last_synced_at",
    "removed_at",
)


def upgrade() -> None:
    op.add_column("integrations", sa.Column("tls_pin_sha256", sa.String(64)), schema=S)
    op.add_column("integrations", sa.Column("tls_pinned_at", sa.DateTime(timezone=True)), schema=S)
    op.add_column("integrations", sa.Column("last_synced_at", sa.DateTime(timezone=True)), schema=S)
    op.add_column("integrations", sa.Column("sync_detail", sa.String(200)), schema=S)
    op.create_check_constraint(
        op.f("ck_integrations_tls_pin_format"),
        "integrations",
        "tls_pin_sha256 IS NULL OR tls_pin_sha256 ~ '^[0-9a-f]{64}$'",
        schema=S,
    )
    op.create_check_constraint(
        op.f("ck_integrations_tls_pin_has_time"),
        "integrations",
        "(tls_pin_sha256 IS NULL) = (tls_pinned_at IS NULL)",
        schema=S,
    )

    op.create_table(
        "assets",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("integration_id", sa.Uuid(), nullable=False),
        sa.Column("hostname", sa.String(255), nullable=False),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("os_name", sa.String(128), nullable=True),
        sa.Column("os_version", sa.String(64), nullable=True),
        sa.Column("os_platform", sa.String(64), nullable=True),
        sa.Column("agent_status", sa.String(32), nullable=False),
        sa.Column("agent_version", sa.String(64), nullable=True),
        sa.Column("groups", sa.ARRAY(sa.String(64)), nullable=False),
        sa.Column("registered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("first_synced_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("provenance", sa.String(16), nullable=False),
        sa.Column("source_ref", sa.String(256), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_integration_id", sa.Uuid(), nullable=True),
        sa.CheckConstraint(
            "provenance IN ('DEMO', 'IMPORTED', 'LIVE', 'MANUAL', 'SIMULATED') AND "
            "((provenance IN ('IMPORTED', 'LIVE')) = (source_integration_id IS NOT NULL))",
            name=op.f("ck_assets_provenance_label"),
        ),
        sa.CheckConstraint(
            "removed_at IS NULL OR removed_at >= first_synced_at",
            name=op.f("ck_assets_removed_after_seen"),
        ),
        sa.CheckConstraint("source_ref IS NOT NULL", name=op.f("ck_assets_source_ref_required")),
        sa.ForeignKeyConstraint(
            ["tenant_id", "integration_id"],
            ["palisade.integrations.tenant_id", "palisade.integrations.id"],
            name="fk_assets_integration",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_integration_id"],
            ["palisade.integrations.tenant_id", "palisade.integrations.id"],
            name="fk_assets_source_integration",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["palisade.tenants.id"],
            name=op.f("fk_assets_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_assets")),
        sa.UniqueConstraint("tenant_id", "integration_id", "source_ref", name="uq_assets_source"),
        schema=S,
    )
    op.create_index(
        "ix_assets_source_integration_id", "assets", ["source_integration_id"], schema=S
    )
    op.create_index("ix_assets_tenant_hostname", "assets", ["tenant_id", "hostname"], schema=S)
    op.create_index(op.f("ix_assets_tenant_id"), "assets", ["tenant_id"], schema=S)

    op.execute(f"ALTER TABLE {S}.assets ENABLE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON {S}.assets "
        f"USING (tenant_id = {S}.current_tenant()) "
        f"WITH CHECK (tenant_id = {S}.current_tenant())"
    )
    grant_to_app("assets", "SELECT", "INSERT")  # never DELETE: history
    grant_columns_to_app("assets", "UPDATE", *OBSERVED_COLUMNS)


def downgrade() -> None:
    op.drop_index(op.f("ix_assets_tenant_id"), table_name="assets", schema=S)
    op.drop_index("ix_assets_tenant_hostname", table_name="assets", schema=S)
    op.drop_index("ix_assets_source_integration_id", table_name="assets", schema=S)
    op.drop_table("assets", schema=S)
    op.drop_constraint(
        op.f("ck_integrations_tls_pin_has_time"), "integrations", type_="check", schema=S
    )
    op.drop_constraint(
        op.f("ck_integrations_tls_pin_format"), "integrations", type_="check", schema=S
    )
    op.drop_column("integrations", "sync_detail", schema=S)
    op.drop_column("integrations", "last_synced_at", schema=S)
    op.drop_column("integrations", "tls_pinned_at", schema=S)
    op.drop_column("integrations", "tls_pin_sha256", schema=S)

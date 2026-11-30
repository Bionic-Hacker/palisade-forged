"""Audit export cursors: how far each tenant's audit chain has been shipped to the SIEM (ADR-0011).

Revision ID: 0007
Revises: 0006
Create Date: 2026-11-29 22:40:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.db.migration_helpers import grant_columns_to_app, grant_to_app

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

S = "palisade"


def upgrade() -> None:
    op.create_table(
        "audit_exports",
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("last_seq", sa.BigInteger(), nullable=False),
        sa.Column("last_hash", sa.String(64), nullable=False),
        sa.Column("broken_seq", sa.BigInteger(), nullable=True),
        sa.Column("exported_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "last_hash ~ '^[0-9a-f]{64}$'", name=op.f("ck_audit_exports_last_hash_format")
        ),
        sa.CheckConstraint("last_seq >= 0", name=op.f("ck_audit_exports_last_seq_nonnegative")),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["palisade.tenants.id"],
            name=op.f("fk_audit_exports_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("tenant_id", name=op.f("pk_audit_exports")),
        schema=S,
    )
    op.execute(f"ALTER TABLE {S}.audit_exports ENABLE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON {S}.audit_exports "
        f"USING (tenant_id = {S}.current_tenant()) "
        f"WITH CHECK (tenant_id = {S}.current_tenant())"
    )
    grant_to_app("audit_exports", "SELECT", "INSERT")
    grant_columns_to_app(
        "audit_exports", "UPDATE", "last_seq", "last_hash", "broken_seq", "exported_at"
    )


def downgrade() -> None:
    op.drop_table("audit_exports", schema=S)

"""Risk exceptions (ADR-0014).

- risk_exceptions: an approved, expiring decision not to meet one finding's deadline, beside the
  finding and never changing it. Tenant-scoped under row-level security.
- Enforced here as well as in the service: the approver is never the requester (CHECK), at most
  180 days and the expiry exactly the length after the grant (CHECK), a reason of some substance
  (CHECK), and a trigger that freezes everything once granted except a single, one-way
  revocation. The app role may read and insert, update only the revocation columns, and never
  delete.

Revision ID: 0011
Revises: 0010
Create Date: 2026-11-30 20:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.db.migration_helpers import grant_columns_to_app, grant_to_app

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

S = "palisade"
REVOCATION = ("revoked_at", "revoked_by_id", "revoked_by_label", "revoke_reason")


def upgrade() -> None:
    op.create_table(
        "risk_exceptions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.Column("approval_id", sa.Uuid(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("days", sa.Integer(), nullable=False),
        sa.Column("granted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("requested_by_id", sa.Uuid(), nullable=False),
        sa.Column("requested_by_label", sa.String(254), nullable=False),
        sa.Column("approved_by_id", sa.Uuid(), nullable=False),
        sa.Column("approved_by_label", sa.String(254), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_by_id", sa.Uuid()),
        sa.Column("revoked_by_label", sa.String(254)),
        sa.Column("revoke_reason", sa.Text()),
        sa.CheckConstraint(
            "approved_by_id <> requested_by_id", name=op.f("ck_risk_exceptions_four_eyes")
        ),
        sa.CheckConstraint("days BETWEEN 1 AND 180", name=op.f("ck_risk_exceptions_days_range")),
        sa.CheckConstraint(
            "expires_at = granted_at + make_interval(days => days)",
            name=op.f("ck_risk_exceptions_expiry"),
        ),
        sa.CheckConstraint(
            "(revoked_at IS NULL) = (revoked_by_id IS NULL) "
            "AND (revoked_at IS NULL) = (revoked_by_label IS NULL) "
            "AND (revoked_at IS NULL) = (revoke_reason IS NULL)",
            name=op.f("ck_risk_exceptions_revocation_complete"),
        ),
        sa.CheckConstraint(
            "char_length(reason) >= 20", name=op.f("ck_risk_exceptions_reason_given")
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "finding_id"],
            ["palisade.findings.tenant_id", "palisade.findings.id"],
            name="fk_risk_exceptions_finding",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["palisade.tenants.id"],
            name=op.f("fk_risk_exceptions_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_risk_exceptions")),
        sa.UniqueConstraint("approval_id", name="one_per_approval"),
        schema=S,
    )
    op.create_index(
        "ix_risk_exceptions_tenant_finding",
        "risk_exceptions",
        ["tenant_id", "finding_id", "expires_at"],
        schema=S,
    )
    op.create_index(
        op.f("ix_risk_exceptions_tenant_id"), "risk_exceptions", ["tenant_id"], schema=S
    )
    op.execute(f"ALTER TABLE {S}.risk_exceptions ENABLE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON {S}.risk_exceptions "
        f"USING (tenant_id = {S}.current_tenant()) "
        f"WITH CHECK (tenant_id = {S}.current_tenant())"
    )
    # Granted is final: only a revocation may be added, once, and never taken back.
    op.execute(
        f"""
        CREATE FUNCTION {S}.risk_exceptions_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
          IF TG_OP = 'DELETE' THEN
            RAISE EXCEPTION 'risk exceptions are permanent records'
              USING ERRCODE = 'insufficient_privilege';
          END IF;
          IF OLD.revoked_at IS NOT NULL THEN
            RAISE EXCEPTION 'risk exception % is already revoked', OLD.id
              USING ERRCODE = 'insufficient_privilege';
          END IF;
          IF (NEW.id, NEW.tenant_id, NEW.finding_id, NEW.approval_id, NEW.reason, NEW.days,
              NEW.granted_at, NEW.expires_at, NEW.requested_by_id, NEW.requested_by_label,
              NEW.approved_by_id, NEW.approved_by_label)
             IS DISTINCT FROM
             (OLD.id, OLD.tenant_id, OLD.finding_id, OLD.approval_id, OLD.reason, OLD.days,
              OLD.granted_at, OLD.expires_at, OLD.requested_by_id, OLD.requested_by_label,
              OLD.approved_by_id, OLD.approved_by_label) THEN
            RAISE EXCEPTION 'only a revocation can be added to a risk exception'
              USING ERRCODE = 'insufficient_privilege';
          END IF;
          RETURN NEW;
        END
        $$
        """
    )
    op.execute(
        f"CREATE TRIGGER risk_exceptions_guard BEFORE UPDATE OR DELETE "
        f"ON {S}.risk_exceptions "
        f"FOR EACH ROW EXECUTE FUNCTION {S}.risk_exceptions_guard()"
    )
    grant_to_app("risk_exceptions", "SELECT", "INSERT")
    grant_columns_to_app("risk_exceptions", "UPDATE", *REVOCATION)


def downgrade() -> None:
    op.execute(f"DROP TRIGGER risk_exceptions_guard ON {S}.risk_exceptions")
    op.execute(f"DROP FUNCTION {S}.risk_exceptions_guard()")
    op.drop_table("risk_exceptions", schema=S)

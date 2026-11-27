"""Rate-limit counters and four-eyes approval requests (Slice 4, ADR-0005).

- rate_limit_counters: fixed-window counters shared by every API replica. Not tenant-scoped (sign-in
  is limited before the tenant is known) and holding only HMACs of IPs and emails, never the values
- approval_requests: tenant-scoped under row-level security like every tenant table. Four eyes are
  enforced by a CHECK (the decider is never the requester) and a trigger freezes a request once it
  is decided. The app role may insert and read requests, update only the decision columns, and
  never delete one: the history of what was asked for and who approved it is evidence

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-27 10:05:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.core.config import get_settings
from app.db.migration_helpers import grant_columns_to_app, grant_to_app

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

S = "palisade"
APP = get_settings().db_user


def upgrade() -> None:
    op.create_table(
        "rate_limit_counters",
        sa.Column("bucket", sa.String(length=96), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("hits", sa.Integer(), nullable=False),
        sa.CheckConstraint("hits > 0", name=op.f("ck_rate_limit_counters_hits_positive")),
        sa.PrimaryKeyConstraint("bucket", "window_start", name=op.f("pk_rate_limit_counters")),
        schema=S,
    )
    # Pruning deletes old windows by time across all buckets.
    op.create_index(
        "ix_rate_limit_counters_window_start",
        "rate_limit_counters",
        ["window_start"],
        unique=False,
        schema=S,
    )

    op.create_table(
        "approval_requests",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("target_label", sa.String(length=254), nullable=False),
        sa.Column("payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("requested_by_id", sa.Uuid(), nullable=False),
        sa.Column("requested_by_label", sa.String(length=254), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_by_id", sa.Uuid(), nullable=True),
        sa.Column("decided_by_label", sa.String(length=254), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_note", sa.Text(), nullable=True),
        sa.CheckConstraint(
            "status IN ('PENDING','APPROVED','REJECTED','CANCELLED','EXPIRED','FAILED')",
            name=op.f("ck_approval_requests_status_known"),
        ),
        sa.CheckConstraint(
            "decided_by_id IS NULL OR decided_by_id <> requested_by_id",
            name=op.f("ck_approval_requests_four_eyes"),
        ),
        sa.CheckConstraint(
            "(status = 'PENDING') = (decided_at IS NULL)",
            name=op.f("ck_approval_requests_decided_iff_not_pending"),
        ),
        sa.CheckConstraint(
            "expires_at > requested_at", name=op.f("ck_approval_requests_expires_after_request")
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            [f"{S}.tenants.id"],
            name=op.f("fk_approval_requests_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_approval_requests")),
        schema=S,
    )
    op.create_index(
        op.f("ix_approval_requests_tenant_id"),
        "approval_requests",
        ["tenant_id"],
        unique=False,
        schema=S,
    )
    op.create_index(
        "uq_approval_requests_one_pending",
        "approval_requests",
        ["tenant_id", "action", "target_id"],
        unique=True,
        schema=S,
        postgresql_where=sa.text("status = 'PENDING'"),
    )

    op.execute(f"ALTER TABLE {S}.approval_requests ENABLE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON {S}.approval_requests "
        f"USING (tenant_id = {S}.current_tenant()) "
        f"WITH CHECK (tenant_id = {S}.current_tenant())"
    )

    # A decided request is frozen, and a pending one may change only by being decided: what was
    # asked for (action, target, payload, requester) can never be edited after the fact.
    op.execute(
        f"""
        CREATE FUNCTION {S}.approval_requests_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
          IF TG_OP = 'DELETE' THEN
            RAISE EXCEPTION 'approval requests are permanent records'
              USING ERRCODE = 'insufficient_privilege';
          END IF;
          IF OLD.status <> 'PENDING' THEN
            RAISE EXCEPTION 'approval request % is already %', OLD.id, OLD.status
              USING ERRCODE = 'insufficient_privilege';
          END IF;
          IF (NEW.id, NEW.tenant_id, NEW.action, NEW.target_type, NEW.target_id,
              NEW.target_label, NEW.payload, NEW.reason, NEW.requested_by_id,
              NEW.requested_by_label, NEW.requested_at, NEW.expires_at)
             IS DISTINCT FROM
             (OLD.id, OLD.tenant_id, OLD.action, OLD.target_type, OLD.target_id,
              OLD.target_label, OLD.payload, OLD.reason, OLD.requested_by_id,
              OLD.requested_by_label, OLD.requested_at, OLD.expires_at) THEN
            RAISE EXCEPTION 'only the decision of an approval request can change'
              USING ERRCODE = 'insufficient_privilege';
          END IF;
          RETURN NEW;
        END
        $$
        """
    )
    op.execute(
        f"CREATE TRIGGER approval_requests_guard BEFORE UPDATE OR DELETE "
        f"ON {S}.approval_requests "
        f"FOR EACH ROW EXECUTE FUNCTION {S}.approval_requests_guard()"
    )

    grant_to_app("rate_limit_counters", "SELECT", "INSERT", "UPDATE", "DELETE")
    grant_to_app("approval_requests", "SELECT", "INSERT")
    # Deciding a request writes the decision columns and nothing else (also enforced above).
    grant_columns_to_app(
        "approval_requests",
        "UPDATE",
        "status",
        "decided_by_id",
        "decided_by_label",
        "decided_at",
        "decision_note",
    )


def downgrade() -> None:
    op.execute(f"DROP TRIGGER approval_requests_guard ON {S}.approval_requests")
    op.execute(f"DROP FUNCTION {S}.approval_requests_guard()")
    op.drop_index("uq_approval_requests_one_pending", table_name="approval_requests", schema=S)
    op.drop_index(op.f("ix_approval_requests_tenant_id"), table_name="approval_requests", schema=S)
    op.drop_table("approval_requests", schema=S)
    op.drop_index("ix_rate_limit_counters_window_start", table_name="rate_limit_counters", schema=S)
    op.drop_table("rate_limit_counters", schema=S)

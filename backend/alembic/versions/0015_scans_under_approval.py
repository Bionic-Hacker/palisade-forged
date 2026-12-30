"""Scans under approval (ADR-0023).

- integrations: Greenbone's scan-only login, sealed under a key only the worker holds, and wiped
  when the integration is disconnected.
- scan_scopes: what Palisade may scan, for one Greenbone integration, and when. A scope can only
  exist with an approval request that someone other than its requester approved for exactly
  that scope: a deferred constraint trigger checks it at commit, beyond the service. A scope is
  never edited, only retired (a change is a new scope that replaces it).
- scan_runs: each scan Palisade asked Greenbone for. Its targets lie inside its scope's networks
  (checked with PostgreSQL's <<=), its scope is active when it is queued, and what was asked for
  never changes. One runs at a time per integration.

Neither new table is ever deleted from (no DELETE grant): they are the record of what was
scanned. Both are tenant tables with row-level security.

Revision ID: 0015
Revises: 0014
Create Date: 2026-12-18 17:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.db.migration_helpers import grant_to_app

revision: str = "0015"
down_revision: str | None = "0014"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

S = "palisade"


def _rls(table: str) -> None:
    op.execute(f"ALTER TABLE {S}.{table} ENABLE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON {S}.{table} "
        f"USING (tenant_id = {S}.current_tenant()) "
        f"WITH CHECK (tenant_id = {S}.current_tenant())"
    )


def upgrade() -> None:
    op.add_column("integrations", sa.Column("scan_credential_sealed", sa.LargeBinary()), schema=S)
    op.add_column("integrations", sa.Column("scan_credential_fingerprint", sa.String(32)), schema=S)
    op.add_column(
        "integrations",
        sa.Column("scan_credential_set_at", sa.DateTime(timezone=True)),
        schema=S,
    )
    op.create_check_constraint(
        op.f("ck_integrations_scan_credential_consistent"),
        "integrations",
        "(scan_credential_sealed IS NULL) = (scan_credential_fingerprint IS NULL) AND "
        "(status <> 'DISCONNECTED' OR scan_credential_sealed IS NULL)",
        schema=S,
    )

    op.create_table(
        "scan_scopes",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("integration_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("networks", postgresql.ARRAY(postgresql.CIDR()), nullable=False),
        sa.Column("excluded", postgresql.ARRAY(postgresql.CIDR()), nullable=False),
        sa.Column("days", sa.SmallInteger(), nullable=False),
        sa.Column("start_minute", sa.SmallInteger(), nullable=False),
        sa.Column("end_minute", sa.SmallInteger(), nullable=False),
        sa.Column("timezone", sa.String(64), nullable=False),
        sa.Column("cadence_days", sa.SmallInteger()),
        sa.Column("next_run_at", sa.DateTime(timezone=True)),
        sa.Column("status", sa.String(8), nullable=False),
        sa.Column("approval_id", sa.Uuid(), nullable=False),
        sa.Column("replaces_id", sa.Uuid()),
        sa.Column("proposed_by_label", sa.String(254), nullable=False),
        sa.Column("approved_by_label", sa.String(254), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retired_at", sa.DateTime(timezone=True)),
        sa.Column("retired_by_label", sa.String(254)),
        sa.CheckConstraint(
            "status IN ('ACTIVE','RETIRED')", name=op.f("ck_scan_scopes_status_known")
        ),
        sa.CheckConstraint(
            "(status = 'RETIRED') = (retired_at IS NOT NULL)",
            name=op.f("ck_scan_scopes_retired_has_time"),
        ),
        sa.CheckConstraint(
            "cardinality(networks) BETWEEN 1 AND 64", name=op.f("ck_scan_scopes_networks_count")
        ),
        sa.CheckConstraint(
            "cardinality(excluded) <= 64", name=op.f("ck_scan_scopes_excluded_count")
        ),
        sa.CheckConstraint("days BETWEEN 1 AND 127", name=op.f("ck_scan_scopes_days_range")),
        sa.CheckConstraint(
            "start_minute BETWEEN 0 AND 1439 AND end_minute BETWEEN 1 AND 1440 "
            "AND start_minute <> end_minute",
            name=op.f("ck_scan_scopes_hours_range"),
        ),
        sa.CheckConstraint(
            "cadence_days IS NULL OR cadence_days BETWEEN 1 AND 90",
            name=op.f("ck_scan_scopes_cadence"),
        ),
        sa.CheckConstraint(
            "char_length(name) BETWEEN 1 AND 100", name=op.f("ck_scan_scopes_name_length")
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "integration_id"],
            ["palisade.integrations.tenant_id", "palisade.integrations.id"],
            name="fk_scan_scopes_integration",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["palisade.tenants.id"],
            name=op.f("fk_scan_scopes_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan_scopes")),
        sa.UniqueConstraint("tenant_id", "id", name="uq_scan_scopes_tenant_id"),
        schema=S,
    )
    op.create_index(op.f("ix_scan_scopes_tenant_id"), "scan_scopes", ["tenant_id"], schema=S)
    op.create_index(
        "uq_scan_scopes_one_active_name",
        "scan_scopes",
        ["tenant_id", "integration_id", "name"],
        unique=True,
        schema=S,
        postgresql_where=sa.text("status = 'ACTIVE'"),
    )
    _rls("scan_scopes")

    op.create_table(
        "scan_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("scope_id", sa.Uuid(), nullable=False),
        sa.Column("integration_id", sa.Uuid(), nullable=False),
        sa.Column("targets", postgresql.ARRAY(postgresql.CIDR()), nullable=False),
        sa.Column("status", sa.String(10), nullable=False),
        sa.Column("requested_by_id", sa.Uuid()),
        sa.Column("requested_by_label", sa.String(254), nullable=False),
        sa.Column("reason", sa.Text()),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("progress", sa.SmallInteger()),
        sa.Column("stop_requested", sa.Boolean(), nullable=False),
        sa.Column("stopped_by_label", sa.String(254)),
        sa.Column("gmp_target_id", sa.String(36)),
        sa.Column("gmp_task_id", sa.String(36)),
        sa.Column("gmp_report_id", sa.String(36)),
        sa.Column("detail", sa.String(300)),
        sa.CheckConstraint(
            "status IN ('QUEUED','RUNNING','DONE','STOPPED','FAILED','CANCELLED')",
            name=op.f("ck_scan_runs_status_known"),
        ),
        sa.CheckConstraint(
            "cardinality(targets) BETWEEN 1 AND 64", name=op.f("ck_scan_runs_targets_count")
        ),
        sa.CheckConstraint(
            "progress IS NULL OR progress BETWEEN 0 AND 100",
            name=op.f("ck_scan_runs_progress_range"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('RUNNING','DONE','STOPPED') OR started_at IS NOT NULL",
            name=op.f("ck_scan_runs_started_has_time"),
        ),
        sa.CheckConstraint(
            "(status IN ('DONE','STOPPED','FAILED','CANCELLED')) = (finished_at IS NOT NULL)",
            name=op.f("ck_scan_runs_finished_has_time"),
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "scope_id"],
            ["palisade.scan_scopes.tenant_id", "palisade.scan_scopes.id"],
            name="fk_scan_runs_scope",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["palisade.tenants.id"],
            name=op.f("fk_scan_runs_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan_runs")),
        schema=S,
    )
    op.create_index(op.f("ix_scan_runs_tenant_id"), "scan_runs", ["tenant_id"], schema=S)
    op.create_index(
        "ix_scan_runs_tenant_requested", "scan_runs", ["tenant_id", "requested_at"], schema=S
    )
    op.create_index(
        "uq_scan_runs_one_running",
        "scan_runs",
        ["tenant_id", "integration_id"],
        unique=True,
        schema=S,
        postgresql_where=sa.text("status = 'RUNNING'"),
    )
    _rls("scan_runs")

    # A scope exists only with someone else's approval of exactly that scope. Deferred to commit:
    # the approval is closed as APPROVED in the same transaction, after its executor inserts the
    # scope (app/services/approvals.py).
    op.execute(
        f"""
        CREATE FUNCTION {S}.scan_scopes_approved() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
          IF NOT EXISTS (
            SELECT 1 FROM {S}.approval_requests a
            WHERE a.id = NEW.approval_id
              AND a.tenant_id = NEW.tenant_id
              AND a.action = 'scan.scope'
              AND a.status = 'APPROVED'
              AND a.decided_by_id IS NOT NULL
              AND a.decided_by_id <> a.requested_by_id
              AND a.payload ->> 'scope_id' = NEW.id::text
          ) THEN
            RAISE EXCEPTION 'a scan scope needs a second person''s approval of exactly that scope'
              USING ERRCODE = 'insufficient_privilege';
          END IF;
          RETURN NULL;
        END
        $$
        """  # noqa: S608 - S is this module's constant; nothing from outside reaches the DDL
    )
    op.execute(
        f"CREATE CONSTRAINT TRIGGER scan_scopes_approved AFTER INSERT ON {S}.scan_scopes "
        f"DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {S}.scan_scopes_approved()"
    )
    # Never edited: only retired (once), and the cadence's next run moved.
    op.execute(
        f"""
        CREATE FUNCTION {S}.scan_scopes_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
          IF TG_OP = 'DELETE' THEN
            RAISE EXCEPTION 'scan scopes are permanent records: retire one instead'
              USING ERRCODE = 'insufficient_privilege';
          END IF;
          IF OLD.status = 'RETIRED' AND NEW.status IS DISTINCT FROM OLD.status THEN
            RAISE EXCEPTION 'a retired scan scope stays retired'
              USING ERRCODE = 'insufficient_privilege';
          END IF;
          IF (NEW.id, NEW.tenant_id, NEW.integration_id, NEW.name, NEW.networks, NEW.excluded,
              NEW.days, NEW.start_minute, NEW.end_minute, NEW.timezone, NEW.cadence_days,
              NEW.approval_id, NEW.replaces_id, NEW.proposed_by_label, NEW.approved_by_label,
              NEW.created_at)
             IS DISTINCT FROM
             (OLD.id, OLD.tenant_id, OLD.integration_id, OLD.name, OLD.networks, OLD.excluded,
              OLD.days, OLD.start_minute, OLD.end_minute, OLD.timezone, OLD.cadence_days,
              OLD.approval_id, OLD.replaces_id, OLD.proposed_by_label, OLD.approved_by_label,
              OLD.created_at) THEN
            RAISE EXCEPTION 'a scan scope is never edited: propose a new one to replace it'
              USING ERRCODE = 'insufficient_privilege';
          END IF;
          RETURN NEW;
        END
        $$
        """
    )
    op.execute(
        f"CREATE TRIGGER scan_scopes_guard BEFORE UPDATE OR DELETE ON {S}.scan_scopes "
        f"FOR EACH ROW EXECUTE FUNCTION {S}.scan_scopes_guard()"
    )
    # A scan stays inside its scope, and what was asked for never changes.
    op.execute(
        f"""
        CREATE FUNCTION {S}.scan_runs_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE
          scope {S}.scan_scopes%ROWTYPE;
          target cidr;
        BEGIN
          IF TG_OP = 'DELETE' THEN
            RAISE EXCEPTION 'scans are permanent records'
              USING ERRCODE = 'insufficient_privilege';
          END IF;
          IF TG_OP = 'INSERT' THEN
            SELECT * INTO scope FROM {S}.scan_scopes
              WHERE id = NEW.scope_id AND tenant_id = NEW.tenant_id;
            IF NOT FOUND OR scope.status <> 'ACTIVE' THEN
              RAISE EXCEPTION 'a scan needs an active scope'
                USING ERRCODE = 'insufficient_privilege';
            END IF;
            IF NEW.integration_id <> scope.integration_id THEN
              RAISE EXCEPTION 'a scan runs on its scope''s integration'
                USING ERRCODE = 'insufficient_privilege';
            END IF;
            FOREACH target IN ARRAY NEW.targets LOOP
              IF NOT EXISTS (SELECT 1 FROM unnest(scope.networks) n WHERE target <<= n) THEN
                RAISE EXCEPTION 'scan target % is outside its scope', target
                  USING ERRCODE = 'insufficient_privilege';
              END IF;
            END LOOP;
            IF NEW.status <> 'QUEUED' THEN
              RAISE EXCEPTION 'a scan starts queued' USING ERRCODE = 'insufficient_privilege';
            END IF;
            RETURN NEW;
          END IF;
          IF OLD.status NOT IN ('QUEUED', 'RUNNING') THEN
            RAISE EXCEPTION 'a finished scan is a permanent record'
              USING ERRCODE = 'insufficient_privilege';
          END IF;
          IF (NEW.id, NEW.tenant_id, NEW.scope_id, NEW.integration_id, NEW.targets,
              NEW.requested_by_id, NEW.requested_by_label, NEW.reason, NEW.requested_at)
             IS DISTINCT FROM
             (OLD.id, OLD.tenant_id, OLD.scope_id, OLD.integration_id, OLD.targets,
              OLD.requested_by_id, OLD.requested_by_label, OLD.reason, OLD.requested_at) THEN
            RAISE EXCEPTION 'what a scan was asked to do never changes'
              USING ERRCODE = 'insufficient_privilege';
          END IF;
          RETURN NEW;
        END
        $$
        """  # noqa: S608 - S is this module's constant; nothing from outside reaches the DDL
    )
    op.execute(
        f"CREATE TRIGGER scan_runs_guard BEFORE INSERT OR UPDATE OR DELETE ON {S}.scan_runs "
        f"FOR EACH ROW EXECUTE FUNCTION {S}.scan_runs_guard()"
    )
    grant_to_app("scan_scopes", "SELECT", "INSERT", "UPDATE")
    grant_to_app("scan_runs", "SELECT", "INSERT", "UPDATE")


def downgrade() -> None:
    op.drop_table("scan_runs", schema=S)
    op.drop_table("scan_scopes", schema=S)
    op.execute(f"DROP FUNCTION {S}.scan_runs_guard()")
    op.execute(f"DROP FUNCTION {S}.scan_scopes_guard()")
    op.execute(f"DROP FUNCTION {S}.scan_scopes_approved()")
    op.drop_constraint(op.f("ck_integrations_scan_credential_consistent"), "integrations", schema=S)
    op.drop_column("integrations", "scan_credential_set_at", schema=S)
    op.drop_column("integrations", "scan_credential_fingerprint", schema=S)
    op.drop_column("integrations", "scan_credential_sealed", schema=S)

"""ADR-0015: the runtime database role has exactly the privileges it needs, and no more.

These run against real PostgreSQL prepared by db/bootstrap-roles.sh, because privilege rules
cannot be meaningfully faked.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import ProgrammingError

from app.core.config import DbRole
from app.db.session import build_engine
from tests.conftest import make_settings, run_migrations

pytestmark = [pytest.mark.security, pytest.mark.db]

# The complete, intended privilege set of the app role, written independently of the migrations
# that implement it. Any table or privilege not listed here is a test failure (over-granting).
EXPECTED_APP_PRIVILEGES: dict[str, set[str]] = {
    "tenants": {"SELECT"},  # tenants are created by operators, never by the API
    "users": {"SELECT", "INSERT", "UPDATE", "DELETE"},
    "auth_sessions": {"SELECT", "INSERT", "UPDATE", "DELETE"},
    "refresh_tokens": {"SELECT", "INSERT", "UPDATE", "DELETE"},
    "mfa_recovery_codes": {"SELECT", "INSERT", "UPDATE", "DELETE"},  # regenerated as a set
    "audit_log": {"SELECT", "INSERT"},  # append-only
    "rate_limit_counters": {"SELECT", "INSERT", "UPDATE", "DELETE"},  # counts and prunes
    # Never DELETE: what was asked for, and who decided it, is evidence. UPDATE is column-level.
    "approval_requests": {"SELECT", "INSERT"},
    # Never DELETE: data keeps pointing at the integration it came from (provenance).
    "integrations": {"SELECT", "INSERT", "UPDATE"},
    "integration_health_checks": {"SELECT", "INSERT"},  # append-only history
    # Never DELETE (a host the tool stops reporting is marked removed). UPDATE is column-level.
    "assets": {"SELECT", "INSERT"},
    "detections": {"SELECT", "INSERT"},  # evidence: never edited, never deleted
    # The audit export's cursor: moved forward, never deleted (ADR-0011). UPDATE is column-level.
    "audit_exports": {"SELECT", "INSERT"},
    # Findings: inserted, and updated only in what the tool observes (ADR-0012). Never deleted.
    "findings": {"SELECT", "INSERT"},
    "finding_vulnerability": {"SELECT", "INSERT"},
    "finding_events": {"SELECT", "INSERT"},  # history: never edited, never deleted
    "finding_network": {"SELECT", "INSERT"},  # where a scan found it (ADR-0017)
    "risk_exceptions": {"SELECT", "INSERT"},  # granted is final; see the revocation columns
    # FedRAMP (ADR-0022): every evaluation is kept (a trigger also refuses edits); the settings
    # are one row per tenant, changed in place, never deleted.
    "finding_evaluations": {"SELECT", "INSERT"},
    "fedramp_settings": {"SELECT", "INSERT", "UPDATE"},
    "scan_scopes": {"SELECT", "INSERT", "UPDATE"},
    "scan_runs": {"SELECT", "INSERT", "UPDATE"},
    # Public CVE intelligence, the same for every tenant: the worker fills and refreshes it; a
    # CVE leaving KEV is updated, never deleted (ADR-0013).
    "cve_intel": {"SELECT", "INSERT", "UPDATE"},
    "intel_feeds": {"SELECT", "INSERT", "UPDATE"},
}

# Column-level grants beyond the table-level ones above: (table, column) -> privileges.
EXPECTED_APP_COLUMN_PRIVILEGES: dict[tuple[str, str], set[str]] = {
    # Deciding an approval request writes the decision and nothing else (ADR-0005).
    **{
        ("approval_requests", column): {"UPDATE"}
        for column in ("status", "decided_by_id", "decided_by_label", "decided_at", "decision_note")
    },
    # A risk exception gains a revocation and nothing else (ADR-0014; a trigger also enforces it).
    **{
        ("risk_exceptions", column): {"UPDATE"}
        for column in ("revoked_at", "revoked_by_id", "revoked_by_label", "revoke_reason")
    },
    # A sync updates what the tool observed, never the provenance label, the owning integration
    # or the tool's identifier for the host (ADR-0009).
    **{
        ("assets", column): {"UPDATE"}
        for column in (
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
            # A person's decision about the host (ADR-0013), never a sync's.
            "exposure",
            "exposure_set_by_label",
            "exposure_set_at",
        )
    },
    # The export cursor moves; the tenant it belongs to does not (ADR-0011).
    **{
        ("audit_exports", column): {"UPDATE"}
        for column in ("last_seq", "last_hash", "broken_seq", "exported_at")
    },
    # What the tool observes and the status that follows; never the kind, the integration, the
    # tool's identifier, the provenance label, or a vulnerability's CVE and package (ADR-0012).
    **{
        ("findings", column): {"UPDATE"}
        for column in (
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
            # The deadline, worked out from the inputs (ADR-0013), and the policy that gave it
            # (BOD 26-04, or ADR-0020 for a result without a CVE).
            "remediation_tier",
            "due_at",
            "forensic_triage",
            "remediation_basis",
            "remediation_policy",
        )
    },
    **{
        ("finding_vulnerability", column): {"UPDATE"}
        for column in (
            "score_version",
            "under_evaluation",
            "category",
            "condition",
            "fixed_version",
            "reference",
            "published_at",
        )
    },
    # What the scanner observes; the host, port, protocol and test are fixed at insert.
    **{
        ("finding_network", column): {"UPDATE"}
        for column in ("nvt_name", "qod", "solution_type", "solution", "task_id", "report_id")
    },
}


@pytest.fixture
def app_engine(migrator_engine: Engine) -> Iterator[Engine]:
    engine = build_engine(make_settings(), DbRole.APP)
    yield engine
    engine.dispose()


def _actual_app_privileges(migrator_engine: Engine) -> dict[str, set[str]]:
    rows = (
        migrator_engine.connect()
        .execute(
            text(
                "SELECT table_name, privilege_type FROM information_schema.role_table_grants "
                "WHERE grantee = 'palisade_app' AND table_schema = 'palisade'"
            )
        )
        .all()
    )
    result: dict[str, set[str]] = {}
    for table, privilege in rows:
        result.setdefault(table, set()).add(privilege)
    return result


def test_app_role_privileges_match_the_intended_matrix(migrator_engine: Engine) -> None:
    assert _actual_app_privileges(migrator_engine) == EXPECTED_APP_PRIVILEGES


def test_app_role_column_privileges_match_the_intended_matrix(migrator_engine: Engine) -> None:
    """Column grants that are not implied by a table grant (a column-only UPDATE)."""
    with migrator_engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT c.table_name, c.column_name, c.privilege_type "
                "FROM information_schema.column_privileges c "
                "WHERE c.grantee = 'palisade_app' AND c.table_schema = 'palisade' "
                "AND NOT EXISTS (SELECT 1 FROM information_schema.role_table_grants t "
                "  WHERE t.grantee = c.grantee AND t.table_schema = c.table_schema "
                "  AND t.table_name = c.table_name AND t.privilege_type = c.privilege_type)"
            )
        ).all()
    actual: dict[tuple[str, str], set[str]] = {}
    for table, column, privilege in rows:
        actual.setdefault((table, column), set()).add(privilege)
    assert actual == EXPECTED_APP_COLUMN_PRIVILEGES


@pytest.mark.parametrize(
    "statement",
    [
        "CREATE TABLE palisade.attacker_table (id int)",
        "CREATE TABLE public.attacker_table (id int)",
        "CREATE SCHEMA attacker",
        "CREATE ROLE attacker",
        "CREATE DATABASE attacker",
        "ALTER ROLE palisade_app SUPERUSER",
    ],
)
def test_app_role_cannot_change_schema_or_roles(app_engine: Engine, statement: str) -> None:
    # Autocommit: CREATE DATABASE cannot run in a transaction, and we want the *permission*
    # check to be what refuses each statement.
    autocommit = app_engine.execution_options(isolation_level="AUTOCOMMIT")
    with autocommit.connect() as conn, pytest.raises(ProgrammingError) as excinfo:
        conn.execute(text(statement))
    assert (
        "permission denied" in str(excinfo.value).lower() or "must be" in str(excinfo.value).lower()
    )


def test_app_role_cannot_read_alembic_history(app_engine: Engine) -> None:
    with app_engine.connect() as conn, pytest.raises(ProgrammingError):
        conn.execute(text("SELECT * FROM palisade.alembic_version"))


def test_roles_are_not_privileged(migrator_engine: Engine) -> None:
    rows = (
        migrator_engine.connect()
        .execute(
            text(
                "SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, "
                "rolreplication FROM pg_roles WHERE rolname IN "
                "('palisade_app', 'palisade_migrator')"
            )
        )
        .all()
    )
    assert len(rows) == 2
    for name, *flags in rows:
        assert not any(flags), f"{name} has an elevated role attribute"


def test_app_role_has_query_timeouts(app_engine: Engine) -> None:
    with app_engine.connect() as conn:
        assert conn.execute(text("SHOW statement_timeout")).scalar() == "15s"
        assert conn.execute(text("SHOW idle_in_transaction_session_timeout")).scalar() == "30s"
        assert conn.execute(text("SHOW search_path")).scalar() == "palisade"


def test_migrations_are_reversible(migrator_engine: Engine) -> None:
    run_migrations(migrator_engine, "base", downgrade=True)
    run_migrations(migrator_engine, "head")
    with migrator_engine.connect() as conn:
        assert conn.execute(text("SELECT version_num FROM palisade.alembic_version")).scalar()


def test_app_role_may_execute_only_the_intended_functions(migrator_engine: Engine) -> None:
    """The app role executes palisade.current_tenant() and palisade.login_lookup(), and PUBLIC
    executes neither: the cross-tenant lookup is not open to every database role."""
    with migrator_engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT p.proname, "
                "  has_function_privilege('palisade_app', p.oid, 'EXECUTE'), "
                "  coalesce(bool_or(a.grantee = 0), false) "
                "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
                "LEFT JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a "
                "  ON true "
                "WHERE n.nspname = 'palisade' AND p.proname IN ('current_tenant', 'login_lookup') "
                "GROUP BY p.proname, p.oid"
            )
        ).all()
    state = {name: (app, public) for name, app, public in rows}
    assert state["login_lookup"] == (True, False)
    assert state["current_tenant"][0] is True

"""Tenant isolation (ADR-0003): row-level security proven at the database and through the API.

The database tests run as the application role, exactly as the API does, so they prove what a
query bug or an injected query could and could not reach.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text, update
from sqlalchemy.exc import ProgrammingError

from app.api.v1.auth import REFRESH_COOKIE
from app.core.config import DbRole
from app.db.base import Base
from app.db.session import build_engine
from app.db.tenancy import bind_tenant, bound_tenant, tenant_scope
from app.models.audit import AuditLog, AuditResult
from app.models.session import AuthSession
from app.models.tenant import LAB_TENANT_ID, PLATFORM_TENANT_ID
from app.models.user import Role, User
from app.services import audit
from app.services.audit import SYSTEM_CONTEXT, AuditAction, verify_chain
from tests.conftest import make_settings
from tests.helpers import (
    audit_entries,
    bearer,
    create_tenant,
    create_user,
    login,
    session_token,
    tenant_db,
)

# Tables that deliberately carry no tenant_id. Anything else without one fails the build.
# Tables without tenant_id, each justified:
#   tenants: tenant metadata, not tenant data (read-only to the app role);
#   rate_limit_counters: sign-in is limited before the tenant is known; holds only HMACs of IPs
#     and emails, and nothing reads it through the API (ADR-0005);
#   cve_intel, intel_feeds: what CISA and FIRST publish about a CVE, identical for every tenant
#     and about none of them; only the worker writes them (ADR-0013).
GLOBAL_TABLES = {"tenants", "rate_limit_counters", "cve_intel", "intel_feeds"}


@pytest.fixture
def other_tenant(migrator_engine: Engine, db_app: FastAPI) -> uuid.UUID:
    return create_tenant(migrator_engine, "acme", "Acme Corp")


@pytest.fixture
def app_engine(db_app: FastAPI) -> Iterator[Engine]:
    engine = build_engine(make_settings(), DbRole.APP)
    yield engine
    engine.dispose()


def _admin(app: FastAPI, email: str, tenant_id: uuid.UUID) -> tuple[User, str]:
    user = create_user(
        app, email, role=Role.ADMINISTRATOR, tenant_id=tenant_id, mfa_enabled=True, mfa_secret=b"x"
    )
    return user, session_token(app, user)


# --- Every tenant table is covered -----------------------------------------------------------


def test_every_tenant_table_has_row_level_security(migrator_engine: Engine) -> None:
    tenant_tables = {t.name for t in Base.metadata.sorted_tables if "tenant_id" in t.c}
    untenanted = {t.name for t in Base.metadata.sorted_tables if "tenant_id" not in t.c}
    assert untenanted == GLOBAL_TABLES, "a new table must carry tenant_id or be justified here"
    with migrator_engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT c.relname, c.relrowsecurity, "
                "  (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid "
                "     AND p.polname = 'tenant_isolation') "
                "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'palisade' AND c.relkind = 'r'"
            )
        ).all()
    state = {name: (rls, policies) for name, rls, policies in rows}
    assert tenant_tables, "no tenant tables found; the check would pass vacuously"
    for table in tenant_tables:
        assert state[table] == (True, 1), f"{table} lacks row-level security or its policy"


def test_app_role_cannot_bypass_row_level_security(migrator_engine: Engine) -> None:
    with migrator_engine.connect() as conn:
        bypass = conn.execute(
            text("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'palisade_app'")
        ).scalar()
    assert bypass is False


# --- Fail closed ----------------------------------------------------------------------------


def test_with_no_tenant_bound_every_tenant_table_reads_empty(
    db_app: FastAPI, app_engine: Engine
) -> None:
    user = create_user(db_app, "alice@example.com")
    session_token(db_app, user)  # an auth_sessions row exists too
    tables = [t.name for t in Base.metadata.sorted_tables if "tenant_id" in t.c]
    with app_engine.connect() as conn:
        for table in tables:
            count = conn.execute(text(f"SELECT count(*) FROM palisade.{table}")).scalar()  # noqa: S608
            assert count == 0, f"{table} is readable with no tenant bound"


def test_writing_with_no_tenant_bound_is_refused(app_engine: Engine) -> None:
    with app_engine.connect() as conn, pytest.raises(ProgrammingError, match="row-level security"):
        conn.execute(
            text(
                "INSERT INTO palisade.users (id, tenant_id, email, display_name, role, "
                "password_hash, is_active, must_change_password, mfa_enabled, "
                "failed_login_count, password_changed_at, created_at, updated_at) VALUES "
                "(gen_random_uuid(), :t, 'x@example.com', 'X', 'AUDITOR', 'h', true, false, "
                "false, 0, now(), now(), now())"
            ),
            {"t": LAB_TENANT_ID},
        )


# --- One tenant cannot reach another --------------------------------------------------------


def test_a_bound_tenant_sees_only_its_own_rows(db_app: FastAPI, other_tenant: uuid.UUID) -> None:
    create_user(db_app, "lab@example.com")
    create_user(db_app, "acme@example.com", tenant_id=other_tenant)
    with tenant_db(db_app, other_tenant) as db:
        emails = db.scalars(select(User.email)).all()
    assert emails == ["acme@example.com"]


def test_a_bound_tenant_cannot_write_into_another(db_app: FastAPI, other_tenant: uuid.UUID) -> None:
    lab_user = create_user(db_app, "lab@example.com")
    with tenant_db(db_app, other_tenant) as db:
        # Updating another tenant's row matches nothing...
        changed = db.execute(update(User).where(User.id == lab_user.id).values(is_active=False))
        assert changed.rowcount == 0
        db.commit()
        # ...and inserting a row for another tenant is refused outright (WITH CHECK).
        db.add(
            AuthSession(
                tenant_id=LAB_TENANT_ID,
                user_id=lab_user.id,
                expires_at=lab_user.created_at,
            )
        )
        with pytest.raises(ProgrammingError, match="row-level security"):
            db.flush()


def test_tenant_binding_survives_commits_and_never_leaks_to_the_next_session(
    db_app: FastAPI,
) -> None:
    create_user(db_app, "lab@example.com")
    with db_app.state.session_factory() as db:
        bind_tenant(db, LAB_TENANT_ID)
        db.commit()  # a new transaction starts: the after_begin hook binds it again
        assert db.scalars(select(User.email)).all() == ["lab@example.com"]
    # The setting is transaction-local: a pooled connection carries nothing into the next session.
    with db_app.state.session_factory() as db:
        assert bound_tenant(db) is None
        assert db.scalars(select(User.email)).all() == []


def test_tenant_scope_restores_the_previous_binding(db_app: FastAPI) -> None:
    with tenant_db(db_app) as db:
        with tenant_scope(db, PLATFORM_TENANT_ID):
            assert bound_tenant(db) == PLATFORM_TENANT_ID
        assert bound_tenant(db) == LAB_TENANT_ID
        current = db.execute(text("SELECT palisade.current_tenant()")).scalar()
        assert current == LAB_TENANT_ID


# --- Through the API ------------------------------------------------------------------------


def test_an_admin_cannot_read_another_tenants_user(
    db_app: FastAPI, db_client: TestClient, other_tenant: uuid.UUID
) -> None:
    lab_user = create_user(db_app, "lab@example.com")
    _, acme_token = _admin(db_app, "admin@acme.example", other_tenant)
    response = db_client.get(f"/api/v1/users/{lab_user.id}", headers=bearer(acme_token))
    missing = db_client.get(f"/api/v1/users/{uuid.uuid4()}", headers=bearer(acme_token))
    # Indistinguishable from a user that does not exist: another tenant's IDs cannot be probed.
    assert response.status_code == missing.status_code == 404


def test_user_and_audit_listings_show_only_the_callers_tenant(
    db_app: FastAPI, db_client: TestClient, other_tenant: uuid.UUID
) -> None:
    _, lab_token = _admin(db_app, "admin@lab.example", LAB_TENANT_ID)
    _, acme_token = _admin(db_app, "admin@acme.example", other_tenant)
    db_client.post(
        "/api/v1/users",
        headers=bearer(lab_token),
        json={"email": "new@lab.example", "display_name": "New", "role": "AUDITOR"},
    )
    acme_users = db_client.get("/api/v1/users", headers=bearer(acme_token)).json()
    acme_audit = db_client.get("/api/v1/audit-logs", headers=bearer(acme_token)).json()
    assert {u["email"] for u in acme_users["items"]} == {"admin@acme.example"}
    assert all(item["actor_label"] != "admin@lab.example" for item in acme_audit["items"])


def test_a_token_naming_another_tenant_finds_no_session(
    db_app: FastAPI, db_client: TestClient, other_tenant: uuid.UUID
) -> None:
    """A validly signed token whose tid names another tenant (a bug minting it, say) is still
    refused: the session lookup runs under that tenant and finds nothing."""
    user, _ = _admin(db_app, "admin@lab.example", LAB_TENANT_ID)
    with tenant_db(db_app) as db:
        session = db.scalars(select(AuthSession).where(AuthSession.user_id == user.id)).one()
    forged = db_app.state.tokens.issue_access(user.id, other_tenant, session.id)
    assert db_client.get("/api/v1/auth/me", headers=bearer(forged)).status_code == 401


def test_a_refresh_token_with_an_edited_tenant_prefix_is_refused(
    db_app: FastAPI, db_client: TestClient, other_tenant: uuid.UUID
) -> None:
    create_user(db_app, "lab@example.com")
    assert login(db_client, "lab@example.com").status_code == 200
    original = db_client.cookies.get(REFRESH_COOKIE)
    assert original is not None
    assert original.startswith(f"{LAB_TENANT_ID}.")
    _, _, secret = original.partition(".")

    # Replace the cookie, never add beside it: the test client files the login's cookie under its
    # own domain, so a second set() would send both and the server would read the genuine one.
    # (After an httpx2 update this test passed the edited token alongside the real one; the server
    # was refusing edited tokens throughout.)
    def only(value: str) -> None:
        db_client.cookies.clear()
        db_client.cookies.set(REFRESH_COOKIE, value, path="/")
        assert [c.name for c in db_client.cookies.jar] == [REFRESH_COOKIE]

    only(f"{other_tenant}.{secret}")
    assert db_client.post("/api/v1/auth/refresh").status_code == 401

    # Control: the same secret with its real tenant still refreshes, so the refusal above came
    # from the edited prefix, not from cookie handling.
    only(original)
    assert db_client.post("/api/v1/auth/refresh").status_code == 200


def test_emails_stay_unique_across_tenants(
    db_app: FastAPI, db_client: TestClient, other_tenant: uuid.UUID
) -> None:
    create_user(db_app, "taken@example.com")
    _, acme_token = _admin(db_app, "admin@acme.example", other_tenant)
    response = db_client.post(
        "/api/v1/users",
        headers=bearer(acme_token),
        json={"email": "taken@example.com", "display_name": "Dup", "role": "AUDITOR"},
    )
    # A clean 409, not a 500 from the unique constraint: the check sees every tenant.
    assert response.status_code == 409


def test_login_lookup_reveals_only_ids(app_engine: Engine, db_app: FastAPI) -> None:
    create_user(db_app, "lab@example.com")
    with app_engine.connect() as conn:
        rows = conn.execute(text("SELECT * FROM palisade.login_lookup('LAB@example.com')"))
        assert list(rows.keys()) == ["user_id", "tenant_id"]
        assert rows.one().tenant_id == LAB_TENANT_ID


# --- Audit chains -----------------------------------------------------------------------------


def test_each_tenant_has_an_independent_audit_chain(
    db_app: FastAPI, migrator_engine: Engine, other_tenant: uuid.UUID
) -> None:
    with db_app.state.session_factory() as db:
        for tenant in (LAB_TENANT_ID, other_tenant, LAB_TENANT_ID):
            audit.record(
                db,
                action=AuditAction.USER_UPDATED,
                result=AuditResult.SUCCESS,
                actor="system:test",
                ctx=SYSTEM_CONTEXT,
                tenant_id=tenant,
            )
        db.commit()
    lab = audit_entries(db_app, tenant_id=LAB_TENANT_ID)
    assert lab[1].prev_hash == lab[0].record_hash  # links skip the other tenant's record

    # Tamper with the lab chain: the lab chain breaks, Acme's stays intact.
    with migrator_engine.begin() as conn:
        conn.execute(
            text("ALTER TABLE palisade.audit_log DISABLE TRIGGER audit_log_no_update_delete")
        )
        conn.execute(
            text("UPDATE palisade.audit_log SET actor_label = 'forged' WHERE id = :id"),
            {"id": lab[0].id},
        )
        conn.execute(
            text("ALTER TABLE palisade.audit_log ENABLE TRIGGER audit_log_no_update_delete")
        )
    with db_app.state.session_factory() as db:
        assert not verify_chain(db, LAB_TENANT_ID).intact
        assert verify_chain(db, other_tenant).intact


def test_sign_in_for_an_unknown_email_is_audited_in_the_platform_tenant(
    db_app: FastAPI, db_client: TestClient
) -> None:
    assert login(db_client, "nobody@example.com").status_code == 401
    (entry,) = audit_entries(db_app, AuditAction.LOGIN, tenant_id=PLATFORM_TENANT_ID)
    assert entry.result == AuditResult.FAILURE
    assert audit_entries(db_app, AuditAction.LOGIN, tenant_id=LAB_TENANT_ID) == []


def test_audit_records_cannot_be_read_across_tenants(
    db_app: FastAPI, other_tenant: uuid.UUID
) -> None:
    with db_app.state.session_factory() as db:
        audit.record(
            db,
            action=AuditAction.USER_UPDATED,
            result=AuditResult.SUCCESS,
            actor="system:test",
            ctx=SYSTEM_CONTEXT,
            tenant_id=LAB_TENANT_ID,
        )
        db.commit()
    with tenant_db(db_app, other_tenant) as db:
        assert db.scalars(select(AuditLog)).all() == []

"""Operator CLI: create-admin and verify-audit, run as the application role under RLS."""

from __future__ import annotations

import io
import re
import uuid
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import ProgrammingError

from app.cli import main
from app.core.config import DbRole
from app.db.session import build_engine
from app.models.tenant import LAB_TENANT_ID
from app.models.user import Role
from app.services.audit import AuditAction
from tests.conftest import make_settings
from tests.helpers import audit_entries, create_tenant, create_user, get_user, login


def _run(*argv: str, **settings: object) -> tuple[int, str]:
    out = io.StringIO()
    code = main(list(argv), settings=make_settings(**settings), out=out)
    return code, out.getvalue()


def test_create_admin_makes_a_lab_administrator_with_a_one_time_password(
    db_app: FastAPI, db_client: TestClient
) -> None:
    code, out = _run("create-admin", "--email", "Owner@Example.com")
    assert code == 0
    password = re.search(r"One-time password: (\S+)", out)
    assert password is not None
    admin = get_user(db_app, "owner@example.com")
    assert admin.role is Role.ADMINISTRATOR
    assert admin.tenant_id == LAB_TENANT_ID
    assert admin.must_change_password is True
    # The one-time password signs in, then setup (password change, MFA) is required.
    response = login(db_client, "owner@example.com", password.group(1))
    assert response.status_code == 200
    me = db_client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {response.json()['access_token']}"}
    ).json()
    assert me["pending_steps"] == ["mfa_enrollment", "password_change"]


def test_create_admin_targets_the_named_tenant(db_app: FastAPI, migrator_engine: Engine) -> None:
    acme = create_tenant(migrator_engine, "acme")
    code, _ = _run("create-admin", "--email", "admin@acme.example", "--tenant", "acme")
    assert code == 0
    assert get_user(db_app, "admin@acme.example", tenant_id=acme).tenant_id == acme


def test_create_admin_refuses_the_platform_and_unknown_tenants(db_app: FastAPI) -> None:
    assert _run("create-admin", "--email", "a@example.com", "--tenant", "platform")[0] == 2
    assert _run("create-admin", "--email", "a@example.com", "--tenant", "nope")[0] == 2


def test_create_admin_refuses_a_taken_email_in_any_tenant(
    db_app: FastAPI, migrator_engine: Engine
) -> None:
    acme = create_tenant(migrator_engine, "acme")
    create_user(db_app, "taken@example.com", tenant_id=acme)
    assert _run("create-admin", "--email", "taken@example.com")[0] == 1


def test_create_admin_refuses_bad_input_and_deployed_environments(db_app: FastAPI) -> None:
    assert _run("create-admin", "--email", "not-an-email")[0] == 2
    deployed = {
        "environment": "production",
        "db_sslmode": "verify-full",
        "public_origins": ["https://palisade.example.com"],
        "password_hash_memory_kib": 19456,
        "password_hash_time_cost": 2,
    }
    assert _run("create-admin", "--email", "a@example.com", **deployed)[0] == 2


def test_verify_audit_reports_every_tenant_and_fails_on_a_break(
    db_app: FastAPI, migrator_engine: Engine
) -> None:
    _run("create-admin", "--email", "owner@example.com")  # writes a lab audit record
    code, out = _run("verify-audit")
    assert code == 0
    assert re.search(r"^lab: intact, 1 records", out, re.M)
    assert re.search(r"^platform: intact, 0 records", out, re.M)

    with migrator_engine.begin() as conn:
        conn.execute(
            text("ALTER TABLE palisade.audit_log DISABLE TRIGGER audit_log_no_update_delete")
        )
        conn.execute(text("UPDATE palisade.audit_log SET actor_label = 'forged'"))
        conn.execute(
            text("ALTER TABLE palisade.audit_log ENABLE TRIGGER audit_log_no_update_delete")
        )
    code, out = _run("verify-audit")
    assert code == 1
    assert "lab: AUDIT CHAIN BROKEN" in out


def test_create_tenant_runs_as_the_schema_owner_and_starts_its_audit_chain(
    db_app: FastAPI,
) -> None:
    code, out = _run("create-tenant", "--slug", "acme", "--name", "Acme Corp")
    assert code == 0
    tenant_id = uuid.UUID(re.search(r"\(([0-9a-f-]{36})\)", out).group(1))  # type: ignore[union-attr]
    (entry,) = audit_entries(db_app, AuditAction.TENANT_CREATED, tenant_id=tenant_id)
    assert entry.details == {"slug": "acme", "name": "Acme Corp"}
    assert _run("create-tenant", "--slug", "acme", "--name", "Again")[0] == 1
    assert _run("create-tenant", "--slug", "Bad Slug!", "--name", "x")[0] == 2
    assert _run("create-tenant", "--slug", "okay", "--name", " ")[0] == 2


def test_the_app_role_cannot_create_tenants(app_engine_for_cli: Engine) -> None:
    with app_engine_for_cli.connect() as conn, pytest.raises(ProgrammingError, match="permission"):
        conn.execute(
            text(
                "INSERT INTO palisade.tenants (id, slug, name, is_platform, created_at) "
                "VALUES (gen_random_uuid(), 'rogue', 'Rogue', false, now())"
            )
        )


@pytest.fixture
def app_engine_for_cli(db_app: FastAPI) -> Iterator[Engine]:
    engine = build_engine(make_settings(), DbRole.APP)
    yield engine
    engine.dispose()

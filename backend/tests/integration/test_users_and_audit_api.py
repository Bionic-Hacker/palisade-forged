"""User management and the audit log API: BOLA, admin safety rules, audit queries.

Creating users and resetting passwords with temporary passwords: test_temporary_passwords.py.
"""

from __future__ import annotations

import uuid

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from app.models.user import Role, User
from app.services.audit import AuditAction
from tests.helpers import (
    audit_entries,
    bearer,
    create_tenant,
    create_user,
    get_user,
    login,
    session_token,
    tenant_db,
)

pytestmark = [pytest.mark.security, pytest.mark.db]


def _admin(app: FastAPI, email: str = "admin@example.com") -> tuple[User, str]:
    user = create_user(app, email, role=Role.ADMINISTRATOR, mfa_enabled=True, mfa_secret=b"x")
    return user, session_token(app, user)


def _member(app: FastAPI, email: str, role: Role = Role.SECURITY_ANALYST) -> tuple[User, str]:
    # Every role requires MFA (Phase 0), so a member with full access has it enrolled.
    user = create_user(app, email, role=role, mfa_enabled=True, mfa_secret=b"x")
    return user, session_token(app, user)


# --- Object-level authorization (OWASP API1 BOLA) -------------------------------------------


def test_users_can_read_only_their_own_record(db_app: FastAPI, db_client: TestClient) -> None:
    alice, alice_token = _member(db_app, "alice@example.com")
    bob, _ = _member(db_app, "bob@example.com")

    own = db_client.get(f"/api/v1/users/{alice.id}", headers=bearer(alice_token))
    assert own.status_code == 200
    assert own.json()["email"] == "alice@example.com"

    other = db_client.get(f"/api/v1/users/{bob.id}", headers=bearer(alice_token))
    missing = db_client.get(
        "/api/v1/users/00000000-0000-4000-8000-000000000000", headers=bearer(alice_token)
    )
    # Someone else's record and a non-existent one are indistinguishable: IDs can't be probed.
    assert other.status_code == missing.status_code == 404
    assert other.json()["error"]["message"] == missing.json()["error"]["message"]
    denied = [e for e in audit_entries(db_app, AuditAction.ACCESS_DENIED)]
    assert {e.resource_id for e in denied} >= {str(bob.id)}


def test_admin_can_read_any_record(db_app: FastAPI, db_client: TestClient) -> None:
    _, token = _admin(db_app)
    bob, _ = _member(db_app, "bob@example.com")
    assert db_client.get(f"/api/v1/users/{bob.id}", headers=bearer(token)).status_code == 200


USER_FIELDS = {
    "id",
    "email",
    "display_name",
    "role",
    "is_active",
    "mfa_enabled",
    "must_change_password",
    "temporary_password_expires_at",
    "locked",
    "last_login_at",
    "created_at",
}


def test_user_records_expose_exactly_the_allowed_fields(
    db_app: FastAPI, db_client: TestClient
) -> None:
    """Allow-list, not deny-list: any new field must be added here deliberately (OWASP API3)."""
    _, token = _admin(db_app)
    response = db_client.get("/api/v1/users", headers=bearer(token))
    assert response.status_code == 200
    for item in response.json()["items"]:
        assert set(item) == USER_FIELDS
    assert "argon2" not in response.text


# --- Creating users -----------------------------------------------------------------------------


def test_duplicate_email_rejected(db_app: FastAPI, db_client: TestClient) -> None:
    _, token = _admin(db_app)
    create_user(db_app, "taken@example.com")
    response = db_client.post(
        "/api/v1/users",
        headers=bearer(token),
        json={"email": "TAKEN@example.com", "display_name": "x", "role": "EXECUTIVE"},
    )
    assert response.status_code == 409


@pytest.mark.parametrize(
    "body",
    [
        {"email": "a@example.com", "display_name": "A", "role": "SUPERUSER"},
        {"email": "a@example.com", "display_name": "A", "role": "EXECUTIVE", "is_active": False},
        {"email": "a@example.com", "display_name": "A", "role": "EXECUTIVE", "password_hash": "x"},
    ],
)
def test_create_rejects_unknown_roles_and_extra_fields(
    db_app: FastAPI, db_client: TestClient, body: dict[str, str]
) -> None:
    _, token = _admin(db_app)
    assert db_client.post("/api/v1/users", headers=bearer(token), json=body).status_code == 422


# --- Updating users: safety rules ------------------------------------------------------------


def test_role_change_takes_effect_immediately(db_app: FastAPI, db_client: TestClient) -> None:
    _, admin_token = _admin(db_app)
    bob, bob_token = _member(db_app, "bob@example.com", Role.SECURITY_ENGINEER)
    response = db_client.patch(
        f"/api/v1/users/{bob.id}", headers=bearer(admin_token), json={"role": "EXECUTIVE"}
    )
    assert response.status_code == 200
    # Demotion ends the old session at once, rather than when its token would have expired.
    assert db_client.get("/api/v1/auth/me", headers=bearer(bob_token)).status_code == 401
    (entry,) = audit_entries(db_app, AuditAction.USER_UPDATED)
    assert entry.details == {
        "before": {"role": "SECURITY_ENGINEER"},
        "after": {"role": "EXECUTIVE"},
    }


def test_deactivation_ends_sessions(db_app: FastAPI, db_client: TestClient) -> None:
    _, admin_token = _admin(db_app)
    bob, bob_token = _member(db_app, "bob@example.com")
    db_client.patch(
        f"/api/v1/users/{bob.id}", headers=bearer(admin_token), json={"is_active": False}
    )
    assert db_client.get("/api/v1/auth/me", headers=bearer(bob_token)).status_code == 401
    assert login(db_client, "bob@example.com").status_code == 401


@pytest.mark.parametrize("change", [{"role": "EXECUTIVE"}, {"is_active": False}])
def test_admin_cannot_lock_themselves_out(
    db_app: FastAPI, db_client: TestClient, change: dict[str, object]
) -> None:
    admin, token = _admin(db_app)
    _admin(db_app, "second-admin@example.com")  # not the last admin: self-protection still applies
    response = db_client.patch(f"/api/v1/users/{admin.id}", headers=bearer(token), json=change)
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "self_lockout"


def test_last_active_admin_cannot_be_removed(db_app: FastAPI) -> None:
    """Defense in depth at the service layer. Over HTTP this is unreachable today (the only
    admin who could act on the last admin is that admin, and self-lockout stops them first);
    the invariant must still hold for any future caller (CLI, automation, a new endpoint)."""
    from app.core.authz import Principal
    from app.core.errors import ApiError
    from app.schemas.users import UserUpdate
    from app.services.audit import SYSTEM_CONTEXT
    from app.services.users import UserService

    sole_admin, _ = _admin(db_app)
    operator = create_user(db_app, "automation@example.com", role=Role.SECURITY_ENGINEER)
    with tenant_db(db_app) as db:
        service = UserService(
            db=db, settings=db_app.state.settings, hasher=db_app.state.hasher, ctx=SYSTEM_CONTEXT
        )
        principal = Principal(user=operator, session=None, pending=frozenset())  # type: ignore[arg-type]
        for change in ({"role": Role.EXECUTIVE}, {"is_active": False}):
            with pytest.raises(ApiError) as excinfo:
                service.update_user(principal, sole_admin.id, UserUpdate(**change))
            assert excinfo.value.code == "last_admin"


def test_update_rejects_email_and_password_changes(db_app: FastAPI, db_client: TestClient) -> None:
    _, token = _admin(db_app)
    bob, _ = _member(db_app, "bob@example.com")
    for body in ({"email": "evil@example.com"}, {"password_hash": "x"}, {"mfa_enabled": False}):
        response = db_client.patch(f"/api/v1/users/{bob.id}", headers=bearer(token), json=body)
        assert response.status_code == 422


def test_admin_mfa_reset(db_app: FastAPI, db_client: TestClient) -> None:
    admin, token = _admin(db_app)
    eng = create_user(
        db_app, "eng@example.com", role=Role.SECURITY_ENGINEER, mfa_enabled=True, mfa_secret=b"x"
    )
    eng_token = session_token(db_app, eng)

    response = db_client.post(f"/api/v1/users/{eng.id}/mfa/reset", headers=bearer(token))
    assert response.status_code == 200
    assert response.json()["mfa_enabled"] is False
    assert db_client.get("/api/v1/auth/me", headers=bearer(eng_token)).status_code == 401
    assert len(audit_entries(db_app, AuditAction.USER_MFA_RESET)) == 1

    own = db_client.post(f"/api/v1/users/{admin.id}/mfa/reset", headers=bearer(token))
    assert own.status_code == 409


# --- Deleting users ---------------------------------------------------------------------------


def test_admin_deletes_user_and_every_credential(db_app: FastAPI, db_client: TestClient) -> None:
    from sqlalchemy import func, select

    from app.models.session import AuthSession, RefreshToken

    _, token = _admin(db_app)
    db_client.post(
        "/api/v1/users",
        headers=bearer(token),
        json={"email": "leaver@example.com", "display_name": "Leaver", "role": "SECURITY_ANALYST"},
    )
    leaver = create_user(db_app, "signed-in@example.com")
    login(db_client, "signed-in@example.com")  # creates a session and a refresh token
    leaver_token = session_token(db_app, leaver, mfa_verified=False)
    created_id = next(
        u["id"]
        for u in db_client.get("/api/v1/users", headers=bearer(token)).json()["items"]
        if u["email"] == "leaver@example.com"
    )

    for user_id in (created_id, str(leaver.id)):
        response = db_client.delete(f"/api/v1/users/{user_id}", headers=bearer(token))
        assert response.status_code == 204
        assert response.content == b""

    emails = {
        u["email"] for u in db_client.get("/api/v1/users", headers=bearer(token)).json()["items"]
    }
    assert emails == {"admin@example.com"}
    # A deleted user's live session stops working at once.
    assert db_client.get("/api/v1/auth/me", headers=bearer(leaver_token)).status_code == 401
    assert login(db_client, "signed-in@example.com").status_code == 401
    gone = [uuid.UUID(created_id), leaver.id]
    with tenant_db(db_app) as db:
        # Refresh tokens hang off sessions, so no session means no refresh token (FK enforced).
        left = db.scalar(
            select(func.count()).select_from(AuthSession).where(AuthSession.user_id.in_(gone))
        )
        assert left == 0
        orphaned = (
            select(func.count())
            .select_from(RefreshToken)
            .where(RefreshToken.session_id.not_in(select(AuthSession.id)))
        )
        assert db.scalar(orphaned) == 0

    deleted = audit_entries(db_app, AuditAction.USER_DELETED)
    assert {e.details["email"] for e in deleted} == {"leaver@example.com", "signed-in@example.com"}
    assert {e.resource_id for e in deleted} == {created_id, str(leaver.id)}
    # History survives deletion, and the hash chain is still intact.
    status = db_client.get("/api/v1/audit-logs/verify", headers=bearer(token)).json()
    assert status["intact"] is True
    history = db_client.get(
        "/api/v1/audit-logs", headers=bearer(token), params={"actor": "signed-in@example.com"}
    ).json()["items"]
    assert any(i["action"] == "auth.login" for i in history)


def test_deleted_email_can_be_created_again(db_app: FastAPI, db_client: TestClient) -> None:
    _, token = _admin(db_app)
    bob, _ = _member(db_app, "bob@example.com")
    db_client.delete(f"/api/v1/users/{bob.id}", headers=bearer(token))
    response = db_client.post(
        "/api/v1/users",
        headers=bearer(token),
        json={"email": "bob@example.com", "display_name": "Bob again", "role": "EXECUTIVE"},
    )
    assert response.status_code == 201
    assert response.json()["user"]["id"] != str(bob.id)


def test_admin_cannot_delete_themselves(db_app: FastAPI, db_client: TestClient) -> None:
    admin, token = _admin(db_app)
    _admin(db_app, "second-admin@example.com")
    response = db_client.delete(f"/api/v1/users/{admin.id}", headers=bearer(token))
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "self_delete"


def test_delete_unknown_user_is_not_found(db_app: FastAPI, db_client: TestClient) -> None:
    _, token = _admin(db_app)
    response = db_client.delete(
        "/api/v1/users/00000000-0000-4000-8000-000000000000", headers=bearer(token)
    )
    assert response.status_code == 404
    assert audit_entries(db_app, AuditAction.USER_DELETED) == []


@pytest.mark.parametrize("role", [r for r in Role if r is not Role.ADMINISTRATOR])
def test_only_admins_can_delete_users(db_app: FastAPI, db_client: TestClient, role: Role) -> None:
    """OWASP API5 (BFLA): the endpoint is admin-only for every other role."""
    victim, _ = _member(db_app, "victim@example.com")
    attacker = create_user(
        db_app, "attacker@example.com", role=role, mfa_enabled=True, mfa_secret=b"x"
    )
    token = session_token(db_app, attacker)
    response = db_client.delete(f"/api/v1/users/{victim.id}", headers=bearer(token))
    assert response.status_code == 403
    assert get_user(db_app, "victim@example.com").id == victim.id


def test_last_active_admin_cannot_be_deleted(db_app: FastAPI) -> None:
    """Service-layer invariant, as for demotion: unreachable over HTTP today because an admin
    cannot delete themselves, but it must hold for any future caller."""
    from app.core.authz import Principal
    from app.core.errors import ApiError
    from app.services.audit import SYSTEM_CONTEXT
    from app.services.users import UserService

    sole_admin, _ = _admin(db_app)
    operator = create_user(db_app, "automation@example.com", role=Role.SECURITY_ENGINEER)
    with tenant_db(db_app) as db:
        service = UserService(
            db=db, settings=db_app.state.settings, hasher=db_app.state.hasher, ctx=SYSTEM_CONTEXT
        )
        principal = Principal(user=operator, session=None, pending=frozenset())  # type: ignore[arg-type]
        with pytest.raises(ApiError) as excinfo:
            service.delete_user(principal, sole_admin.id)
        assert excinfo.value.code == "last_admin"


# --- Audit log API ----------------------------------------------------------------------------


def test_audit_log_filters_and_paginates(db_app: FastAPI, db_client: TestClient) -> None:
    _, token = _admin(db_app)
    create_user(db_app, "bob@example.com")
    for _ in range(3):
        login(db_client, "bob@example.com", "wrong password value")
    login(db_client, "bob@example.com")

    failures = db_client.get(
        "/api/v1/audit-logs",
        headers=bearer(token),
        params={"action": "auth.login", "result": "failure", "actor": "BOB@example.com"},
    ).json()
    assert len(failures["items"]) == 3
    assert all(i["result"] == "failure" for i in failures["items"])

    page1 = db_client.get("/api/v1/audit-logs", headers=bearer(token), params={"limit": 2}).json()
    assert len(page1["items"]) == 2
    assert page1["items"][0]["seq"] > page1["items"][1]["seq"]  # newest first
    page2 = db_client.get(
        "/api/v1/audit-logs",
        headers=bearer(token),
        params={"limit": 2, "before_seq": page1["next_before_seq"]},
    ).json()
    assert page2["items"][0]["seq"] < page1["items"][-1]["seq"]


@pytest.mark.parametrize(
    "params",
    [{"limit": 1000}, {"limit": 0}, {"action": "auth.login' OR 1=1--"}, {"result": "anything"}],
)
def test_audit_query_parameters_validated(
    db_app: FastAPI, db_client: TestClient, params: dict[str, object]
) -> None:
    _, token = _admin(db_app)
    assert (
        db_client.get("/api/v1/audit-logs", headers=bearer(token), params=params).status_code == 422
    )


def test_audit_chain_verification_endpoint(db_app: FastAPI, db_client: TestClient) -> None:
    _, token = _admin(db_app)
    create_user(db_app, "bob@example.com")
    login(db_client, "bob@example.com", "wrong password value")
    status = db_client.get("/api/v1/audit-logs/verify", headers=bearer(token)).json()
    assert status["intact"] is True
    assert status["records_checked"] >= 1
    # Verifying is itself audited.
    assert len(audit_entries(db_app, AuditAction.AUDIT_VERIFIED)) == 1


def test_there_is_no_way_to_modify_audit_entries_over_http(
    db_app: FastAPI, db_client: TestClient
) -> None:
    _, token = _admin(db_app)
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        response = db_client.request(method, "/api/v1/audit-logs", headers=bearer(token), json={})
        assert response.status_code == 405


def test_denials_record_the_full_endpoint_template(db_app: FastAPI, db_client: TestClient) -> None:
    """FastAPI reports router-relative paths at request time ("/{user_id}"); audit records
    must name the endpoint unambiguously."""
    bob, token = _member(db_app, "bob@example.com")
    db_client.patch(
        f"/api/v1/users/{bob.id}", headers=bearer(token), json={"role": "ADMINISTRATOR"}
    )
    (denied,) = audit_entries(db_app, AuditAction.ACCESS_DENIED)
    assert denied.resource_id == "PATCH /api/v1/users/{user_id}"


# --- Permissions (Slice 3) -----------------------------------------------------------------


def test_profile_lists_the_callers_permissions(db_app: FastAPI, db_client: TestClient) -> None:
    from app.security.permissions import permissions_for

    for role in Role:
        _, token = _member(db_app, f"{role.value.lower()}@example.com", role=role)
        me = db_client.get("/api/v1/auth/me", headers=bearer(token)).json()
        assert me["permissions"] == sorted(p.value for p in permissions_for(role))
    executive = db_client.get(
        "/api/v1/auth/me", headers=bearer(_member(db_app, "x@example.com", Role.EXECUTIVE)[1])
    ).json()
    assert executive["permissions"] == ["reports:read"]


def test_auditors_review_access_but_cannot_change_it(
    db_app: FastAPI, db_client: TestClient
) -> None:
    _, auditor = _member(db_app, "auditor@example.com", role=Role.AUDITOR)
    bob, _ = _member(db_app, "bob@example.com")

    listing = db_client.get("/api/v1/users", headers=bearer(auditor))
    assert listing.status_code == 200
    assert {u["email"] for u in listing.json()["items"]} >= {"bob@example.com"}
    assert db_client.get(f"/api/v1/users/{bob.id}", headers=bearer(auditor)).status_code == 200

    change = db_client.patch(
        f"/api/v1/users/{bob.id}", headers=bearer(auditor), json={"role": "AUDITOR"}
    )
    assert change.status_code == 403
    (denied,) = audit_entries(db_app, AuditAction.ACCESS_DENIED)
    assert denied.details == {"role": "AUDITOR", "required": "users:manage"}


def test_a_role_change_takes_effect_on_the_next_request(
    db_app: FastAPI, db_client: TestClient
) -> None:
    """Permissions come from the role in the database on every request, not from the token."""
    _, admin = _admin(db_app)
    carol, carol_token = _member(db_app, "carol@example.com", role=Role.AUDITOR)
    assert db_client.get("/api/v1/audit-logs", headers=bearer(carol_token)).status_code == 200

    changed = db_client.patch(
        f"/api/v1/users/{carol.id}", headers=bearer(admin), json={"role": "EXECUTIVE"}
    )
    assert changed.status_code == 200
    # The role change also ends Carol's sessions, so her old token is refused outright.
    assert db_client.get("/api/v1/audit-logs", headers=bearer(carol_token)).status_code == 401


def test_profile_names_the_callers_own_tenant(
    db_app: FastAPI, db_client: TestClient, migrator_engine: Engine
) -> None:
    _, lab = _member(db_app, "lab-user@example.com")
    other = create_tenant(migrator_engine, "acme")
    outsider = create_user(
        db_app, "acme-user@example.com", tenant_id=other, mfa_enabled=True, mfa_secret=b"x"
    )
    lab_me = db_client.get("/api/v1/auth/me", headers=bearer(lab)).json()
    acme_me = db_client.get(
        "/api/v1/auth/me", headers=bearer(session_token(db_app, outsider))
    ).json()
    assert lab_me["tenant"]["slug"] == "lab"
    assert (acme_me["tenant"]["id"], acme_me["tenant"]["slug"]) == (str(other), "acme")

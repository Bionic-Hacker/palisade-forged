"""Four-eyes approvals (ADR-0005): asking is not doing, and nobody decides their own request."""

from __future__ import annotations

import uuid

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from app.core.config import DbRole
from app.db.session import build_engine
from app.models.tenant import LAB_TENANT_ID
from app.models.user import Role, User
from app.services.approvals import POLICIES, ApprovalAction
from app.services.audit import AuditAction
from app.services.exceptions import ExceptionService
from app.services.integrations import IntegrationService
from app.services.scans import ScanService
from app.services.users import UserService
from tests.conftest import make_settings
from tests.helpers import audit_entries, bearer, create_tenant, create_user, get_user, session_token

pytestmark = [pytest.mark.security, pytest.mark.db]


def _member(
    app: FastAPI, email: str, role: Role = Role.ADMINISTRATOR, tenant_id: uuid.UUID = LAB_TENANT_ID
) -> tuple[User, dict[str, str]]:
    user = create_user(
        app, email, role=role, tenant_id=tenant_id, mfa_enabled=True, mfa_secret=b"x"
    )
    return user, bearer(session_token(app, user))


@pytest.fixture
def team(db_app: FastAPI) -> dict[str, tuple[User, dict[str, str]]]:
    return {
        "alice": _member(db_app, "alice@example.com"),
        "bob": _member(db_app, "bob@example.com"),
        "carol": _member(db_app, "carol@example.com", Role.SECURITY_ANALYST),
    }


def _promote(client: TestClient, actor: dict[str, str], target: User, reason: str = "on call"):  # type: ignore[no-untyped-def]
    return client.patch(
        f"/api/v1/users/{target.id}",
        headers=actor,
        json={"role": "ADMINISTRATOR", "reason": reason},
    )


# --- Asking is not doing ---------------------------------------------------------------------


def test_granting_account_management_becomes_a_request(
    db_app: FastAPI, db_client: TestClient, team
) -> None:  # type: ignore[no-untyped-def]
    alice, alice_h = team["alice"]
    carol, _ = team["carol"]
    response = _promote(db_client, alice_h, carol, "covering the holidays")
    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "PENDING"
    assert body["action"] == "user.grant_account_management"
    assert body["payload"] == {"role": "ADMINISTRATOR", "previous_role": "SECURITY_ANALYST"}
    assert body["reason"] == "covering the holidays"
    assert body["requested_by"]["label"] == "alice@example.com"
    assert body["can_decide"] is False
    assert body["can_cancel"] is True

    assert get_user(db_app, "carol@example.com").role is Role.SECURITY_ANALYST  # nothing yet
    (requested,) = audit_entries(db_app, AuditAction.APPROVAL_REQUESTED)
    assert requested.actor_id == alice.id
    assert requested.details["payload"]["role"] == "ADMINISTRATOR"


def test_a_second_administrator_approves_and_the_change_happens(
    db_app: FastAPI, db_client: TestClient, team
) -> None:  # type: ignore[no-untyped-def]
    _, alice_h = team["alice"]
    bob, bob_h = team["bob"]
    carol, _ = team["carol"]
    request_id = _promote(db_client, alice_h, carol).json()["id"]

    queue = db_client.get("/api/v1/approvals?status=PENDING", headers=bob_h).json()["items"]
    assert [(i["id"], i["can_decide"]) for i in queue] == [(request_id, True)]

    approved = db_client.post(
        f"/api/v1/approvals/{request_id}/approve", headers=bob_h, json={"note": "confirmed"}
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "APPROVED"
    assert approved.json()["decided_by"]["label"] == "bob@example.com"
    assert get_user(db_app, "carol@example.com").role is Role.ADMINISTRATOR

    (change,) = audit_entries(db_app, AuditAction.USER_UPDATED)
    assert change.actor_id == bob.id
    assert change.details["approval_id"] == request_id
    assert change.details["requested_by"] == "alice@example.com"
    assert len(audit_entries(db_app, AuditAction.APPROVAL_APPROVED)) == 1

    again = db_client.post(f"/api/v1/approvals/{request_id}/approve", headers=bob_h)
    assert again.status_code == 409
    assert again.json()["error"]["code"] == "approval_closed"


def test_nobody_approves_their_own_request(db_app: FastAPI, db_client: TestClient, team) -> None:  # type: ignore[no-untyped-def]
    _, alice_h = team["alice"]
    carol, _ = team["carol"]
    request_id = _promote(db_client, alice_h, carol).json()["id"]
    own = db_client.post(f"/api/v1/approvals/{request_id}/approve", headers=alice_h)
    assert own.status_code == 409
    assert own.json()["error"]["code"] == "self_approval"
    assert get_user(db_app, "carol@example.com").role is Role.SECURITY_ANALYST


def test_nobody_decides_a_request_about_their_own_account(
    db_app: FastAPI, db_client: TestClient, team
) -> None:  # type: ignore[no-untyped-def]
    """Alice asks to remove Bob's MFA: Bob cannot wave it through; a third administrator can."""
    _, alice_h = team["alice"]
    bob, bob_h = team["bob"]
    _, dave_h = _member(db_app, "dave@example.com")

    asked = db_client.post(
        f"/api/v1/users/{bob.id}/mfa/reset", headers=alice_h, json={"reason": "lost phone"}
    )
    assert asked.status_code == 202
    assert asked.json()["action"] == "user.reset_account_manager_mfa"
    assert get_user(db_app, "bob@example.com").mfa_enabled is True
    request_id = asked.json()["id"]

    conflicted = db_client.post(f"/api/v1/approvals/{request_id}/approve", headers=bob_h)
    assert conflicted.status_code == 409
    assert conflicted.json()["error"]["code"] == "conflict_of_interest"
    seen_by_bob = db_client.get(f"/api/v1/approvals/{request_id}", headers=bob_h).json()
    assert seen_by_bob["can_decide"] is False

    done = db_client.post(f"/api/v1/approvals/{request_id}/approve", headers=dave_h)
    assert done.status_code == 200, done.text
    assert get_user(db_app, "bob@example.com").mfa_enabled is False
    # Bob's sessions ended with his MFA: his old token is dead.
    assert db_client.get("/api/v1/auth/me", headers=bob_h).status_code == 401


def test_resetting_mfa_for_other_roles_needs_no_approval(
    db_app: FastAPI, db_client: TestClient, team
) -> None:  # type: ignore[no-untyped-def]
    _, alice_h = team["alice"]
    carol, _ = team["carol"]
    response = db_client.post(f"/api/v1/users/{carol.id}/mfa/reset", headers=alice_h)
    assert response.status_code == 200
    assert response.json()["mfa_enabled"] is False


def test_reject_needs_a_note_and_changes_nothing(
    db_app: FastAPI, db_client: TestClient, team
) -> None:  # type: ignore[no-untyped-def]
    _, alice_h = team["alice"]
    _, bob_h = team["bob"]
    carol, _ = team["carol"]
    request_id = _promote(db_client, alice_h, carol).json()["id"]
    assert (
        db_client.post(f"/api/v1/approvals/{request_id}/reject", headers=bob_h, json={})
    ).status_code == 422
    rejected = db_client.post(
        f"/api/v1/approvals/{request_id}/reject", headers=bob_h, json={"note": "not approved"}
    )
    assert rejected.json()["status"] == "REJECTED"
    assert rejected.json()["decision_note"] == "not approved"
    assert get_user(db_app, "carol@example.com").role is Role.SECURITY_ANALYST
    assert len(audit_entries(db_app, AuditAction.APPROVAL_REJECTED)) == 1


def test_only_the_requester_withdraws(db_app: FastAPI, db_client: TestClient, team) -> None:  # type: ignore[no-untyped-def]
    _, alice_h = team["alice"]
    _, bob_h = team["bob"]
    carol, _ = team["carol"]
    request_id = _promote(db_client, alice_h, carol).json()["id"]
    assert (
        db_client.post(f"/api/v1/approvals/{request_id}/cancel", headers=bob_h).status_code == 403
    )
    withdrawn = db_client.post(f"/api/v1/approvals/{request_id}/cancel", headers=alice_h)
    assert withdrawn.json()["status"] == "CANCELLED"
    assert withdrawn.json()["decided_by"] is None
    late = db_client.post(f"/api/v1/approvals/{request_id}/approve", headers=bob_h)
    assert late.json()["error"]["code"] == "approval_closed"


def test_one_open_request_per_action_and_target(
    db_app: FastAPI, db_client: TestClient, team
) -> None:  # type: ignore[no-untyped-def]
    _, alice_h = team["alice"]
    _, bob_h = team["bob"]
    carol, _ = team["carol"]
    first = _promote(db_client, alice_h, carol).json()["id"]
    duplicate = _promote(db_client, bob_h, carol)
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "approval_pending"
    assert first in duplicate.json()["error"]["message"]


# --- Visibility ------------------------------------------------------------------------------


def test_requests_are_hidden_from_everyone_who_could_not_decide_them(
    db_app: FastAPI, db_client: TestClient, team, migrator_engine: Engine
) -> None:  # type: ignore[no-untyped-def]
    _, alice_h = team["alice"]
    carol, carol_h = team["carol"]
    request_id = _promote(db_client, alice_h, carol).json()["id"]
    _, auditor_h = _member(db_app, "audrey@example.com", Role.AUDITOR)
    other_tenant = create_tenant(migrator_engine, "other")
    _, outsider_h = _member(db_app, "olga@example.com", tenant_id=other_tenant)

    for headers in (carol_h, auditor_h, outsider_h):
        assert db_client.get(f"/api/v1/approvals/{request_id}", headers=headers).status_code == 404
        assert db_client.get("/api/v1/approvals", headers=headers).json()["items"] == []
        refused = db_client.post(f"/api/v1/approvals/{request_id}/approve", headers=headers)
        assert refused.status_code == 404
    assert get_user(db_app, "carol@example.com").role is Role.SECURITY_ANALYST


# --- Time and change -------------------------------------------------------------------------


def test_an_expired_request_cannot_be_approved(
    db_app: FastAPI, db_client: TestClient, team, migrator_engine: Engine
) -> None:  # type: ignore[no-untyped-def]
    alice, _ = team["alice"]
    _, bob_h = team["bob"]
    carol, _ = team["carol"]
    request_id = uuid.uuid4()
    with migrator_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO palisade.approval_requests (id, tenant_id, action, target_type, "
                "target_id, target_label, payload, status, requested_by_id, requested_by_label, "
                "requested_at, expires_at) VALUES (:id, :tenant, :action, 'user', :target, "
                "'carol@example.com', :payload, 'PENDING', :alice, 'alice@example.com', "
                "now() - interval '2 days', now() - interval '1 day')"
            ),
            {
                "id": request_id,
                "tenant": LAB_TENANT_ID,
                "action": ApprovalAction.GRANT_ACCOUNT_MANAGEMENT.value,
                "target": carol.id,
                "payload": '{"role": "ADMINISTRATOR", "previous_role": "SECURITY_ANALYST"}',
                "alice": alice.id,
            },
        )
    shown = db_client.get(f"/api/v1/approvals/{request_id}", headers=bob_h).json()
    assert shown["status"] == "EXPIRED"
    assert shown["can_decide"] is False
    assert db_client.get("/api/v1/approvals?status=PENDING", headers=bob_h).json()["items"] == []

    late = db_client.post(f"/api/v1/approvals/{request_id}/approve", headers=bob_h)
    assert late.status_code == 409
    assert late.json()["error"]["code"] == "approval_expired"
    assert get_user(db_app, "carol@example.com").role is Role.SECURITY_ANALYST
    with migrator_engine.connect() as conn:
        stored = conn.execute(
            text("SELECT status FROM palisade.approval_requests WHERE id = :id"), {"id": request_id}
        ).scalar_one()
    assert stored == "EXPIRED"


def test_approval_rechecks_the_target_and_fails_safely(
    db_app: FastAPI, db_client: TestClient, team
) -> None:  # type: ignore[no-untyped-def]
    _, alice_h = team["alice"]
    _, bob_h = team["bob"]
    carol, _ = team["carol"]
    request_id = _promote(db_client, alice_h, carol).json()["id"]
    # After the request, Carol's account is deactivated.
    assert (
        db_client.patch(f"/api/v1/users/{carol.id}", headers=alice_h, json={"is_active": False})
    ).status_code == 200

    approved = db_client.post(f"/api/v1/approvals/{request_id}/approve", headers=bob_h)
    assert approved.status_code == 409
    assert approved.json()["error"]["code"] == "approval_failed"
    assert get_user(db_app, "carol@example.com").role is Role.SECURITY_ANALYST
    record = db_client.get(f"/api/v1/approvals/{request_id}", headers=bob_h).json()
    assert record["status"] == "FAILED"
    assert record["decision_note"] == "target_inactive"
    assert len(audit_entries(db_app, AuditAction.APPROVAL_FAILED)) == 1


def test_approval_rechecks_the_requester(db_app: FastAPI, db_client: TestClient, team) -> None:  # type: ignore[no-untyped-def]
    alice, alice_h = team["alice"]
    _, bob_h = team["bob"]
    carol, _ = team["carol"]
    request_id = _promote(db_client, alice_h, carol).json()["id"]
    # Alice is demoted before anyone decides: her request no longer stands.
    demoted = db_client.patch(f"/api/v1/users/{alice.id}", headers=bob_h, json={"role": "AUDITOR"})
    assert demoted.status_code == 200
    approved = db_client.post(f"/api/v1/approvals/{request_id}/approve", headers=bob_h)
    assert approved.status_code == 409
    record = db_client.get(f"/api/v1/approvals/{request_id}", headers=bob_h).json()
    assert (record["status"], record["decision_note"]) == ("FAILED", "requester_lost_permission")
    assert get_user(db_app, "carol@example.com").role is Role.SECURITY_ANALYST


# --- No way around it ------------------------------------------------------------------------


def test_new_accounts_cannot_start_with_account_management(db_client: TestClient, team) -> None:  # type: ignore[no-untyped-def]
    _, alice_h = team["alice"]
    created = db_client.post(
        "/api/v1/users",
        headers=alice_h,
        json={"email": "eve@example.com", "display_name": "Eve", "role": "ADMINISTRATOR"},
    )
    assert created.status_code == 409
    assert created.json()["error"]["code"] == "approval_required"


def test_a_grant_cannot_ride_along_with_other_changes(db_client: TestClient, team) -> None:  # type: ignore[no-untyped-def]
    _, alice_h = team["alice"]
    carol, _ = team["carol"]
    mixed = db_client.patch(
        f"/api/v1/users/{carol.id}",
        headers=alice_h,
        json={"role": "ADMINISTRATOR", "display_name": "Carol Admin"},
    )
    assert mixed.status_code == 422
    assert mixed.json()["error"]["code"] == "change_role_alone"


def test_every_policy_has_exactly_one_executor() -> None:
    settings = make_settings()
    users = UserService(
        db=None,  # type: ignore[arg-type]
        settings=settings,
        hasher=None,  # type: ignore[arg-type]
        ctx=None,  # type: ignore[arg-type]
    ).approval_executors()
    integrations = IntegrationService(
        db=None,  # type: ignore[arg-type]
        settings=settings,
        ctx=None,  # type: ignore[arg-type]
        box=None,  # type: ignore[arg-type]
    ).approval_executors()
    exceptions = ExceptionService(
        db=None,  # type: ignore[arg-type]
        settings=settings,
        ctx=None,  # type: ignore[arg-type]
    ).approval_executors()
    scans = ScanService(
        db=None,  # type: ignore[arg-type]
        settings=settings,
        ctx=None,  # type: ignore[arg-type]
    ).approval_executors()
    owners = [set(users), set(integrations), set(exceptions), set(scans)]
    assert sum(len(o) for o in owners) == len(set().union(*owners))  # no action twice
    assert set().union(*owners) == set(POLICIES) == set(ApprovalAction)


# --- The database holds the line too ---------------------------------------------------------


@pytest.fixture
def pending_id(db_client: TestClient, team) -> uuid.UUID:  # type: ignore[no-untyped-def]
    _, alice_h = team["alice"]
    carol, _ = team["carol"]
    return uuid.UUID(_promote(db_client, alice_h, carol).json()["id"])


def _as_app(statement: str, params: dict[str, object]) -> None:
    engine = build_engine(make_settings(), DbRole.APP)
    try:
        with engine.begin() as conn:
            conn.execute(
                text("SELECT set_config('palisade.tenant_id', :t, true)"), {"t": str(LAB_TENANT_ID)}
            )
            conn.execute(text(statement), params)
    finally:
        engine.dispose()


def test_the_database_refuses_self_approval(pending_id: uuid.UUID, team) -> None:  # type: ignore[no-untyped-def]
    alice, _ = team["alice"]
    with pytest.raises(DBAPIError, match="four_eyes"):
        _as_app(
            "UPDATE palisade.approval_requests SET status = 'APPROVED', decided_at = now(), "
            "decided_by_id = :alice, decided_by_label = 'alice@example.com' WHERE id = :id",
            {"alice": alice.id, "id": pending_id},
        )


def test_the_database_refuses_editing_what_was_asked(pending_id: uuid.UUID) -> None:
    with pytest.raises(DBAPIError, match=r"permission denied|only the decision"):
        _as_app(
            'UPDATE palisade.approval_requests SET payload = \'{"role": "AUDITOR"}\' '
            "WHERE id = :id",
            {"id": pending_id},
        )


def test_the_database_freezes_a_decided_request(
    db_client: TestClient, pending_id: uuid.UUID, team
) -> None:  # type: ignore[no-untyped-def]
    _, bob_h = team["bob"]
    db_client.post(f"/api/v1/approvals/{pending_id}/reject", headers=bob_h, json={"note": "no"})
    with pytest.raises(DBAPIError, match="already REJECTED"):
        _as_app(
            "UPDATE palisade.approval_requests SET status = 'APPROVED' WHERE id = :id",
            {"id": pending_id},
        )


def test_the_database_keeps_every_request(pending_id: uuid.UUID) -> None:
    with pytest.raises(DBAPIError, match="permission denied"):
        _as_app("DELETE FROM palisade.approval_requests WHERE id = :id", {"id": pending_id})

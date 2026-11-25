"""Integration registry API (ADR-0032): honest status, recorded tests, no secrets returned."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select

from app.models.audit import AuditLog
from app.models.integration import ConnectionTest
from app.models.user import ROLES_REQUIRING_MFA, Role
from tests.helpers import bearer, create_user, session_token

pytestmark = pytest.mark.db


def _token(app: FastAPI, role: Role) -> str:
    mfa = role in ROLES_REQUIRING_MFA
    user = create_user(
        app,
        f"{role.value.lower()}@example.com",
        role=role,
        mfa_enabled=mfa,
        mfa_secret=b"x" if mfa else None,
    )
    return session_token(app, user, mfa_verified=mfa)


def test_every_role_sees_the_registry_with_untested_status(
    db_app: FastAPI, db_client: TestClient
) -> None:
    response = db_client.get("/api/v1/integrations", headers=bearer(_token(db_app, Role.EXECUTIVE)))
    assert response.status_code == 200
    items = {i["key"]: i for i in response.json()["items"]}
    assert items["aws_security"]["status"] == "not_configured"
    assert items["aws_security"]["settings_required"] == ["PALISADE_AWS_SECURITY_ROLE_ARN"]
    assert items["sophos_central"]["status"] == "simulated"
    assert items["sophos_central"]["provenance"] == "SIMULATED"
    assert not any(i["status"] == "connected" for i in items.values())


def test_a_connection_test_is_recorded_and_audited(db_app: FastAPI, db_client: TestClient) -> None:
    token = _token(db_app, Role.SECURITY_ENGINEER)
    response = db_client.post(
        "/api/v1/integrations/azure_resource_manager/test", headers=bearer(token)
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "not_configured"
    assert body["recent_tests"][0]["missing"] == [
        "PALISADE_AZURE_TENANT_ID",
        "PALISADE_AZURE_CLIENT_ID",
        "PALISADE_AZURE_SUBSCRIPTION_ID",
    ]
    with db_app.state.session_factory() as db:
        assert db.scalar(select(ConnectionTest.status)) == "not_configured"
        entry = db.scalars(select(AuditLog).where(AuditLog.action == "integration.tested")).one()
        assert entry.resource_id == "azure_resource_manager"
        assert entry.result == "failure"


def test_a_simulated_integration_stays_simulated_after_a_test(
    db_app: FastAPI, db_client: TestClient
) -> None:
    token = _token(db_app, Role.ADMIN)
    body = db_client.post(
        "/api/v1/integrations/defender_endpoint/test", headers=bearer(token)
    ).json()
    assert body["status"] == "simulated"
    assert body["provenance"] == "SIMULATED"
    assert body["mode"] == "simulated"


def test_setting_values_never_leave_the_server(db_app: FastAPI, db_client: TestClient) -> None:
    secret = "sk-ant-test-0123456789abcdef"
    db_app.state.settings = db_app.state.settings.model_copy(
        update={"anthropic_api_key": SecretStr(secret)}
    )
    token = _token(db_app, Role.ADMIN)
    tested = db_client.post("/api/v1/integrations/anthropic/test", headers=bearer(token))
    listed = db_client.get("/api/v1/integrations", headers=bearer(token))
    assert tested.json()["status"] == "not_verified"
    assert secret not in tested.text
    assert secret not in listed.text


def test_unknown_integrations_are_not_found(db_app: FastAPI, db_client: TestClient) -> None:
    token = _token(db_app, Role.ADMIN)
    assert db_client.get("/api/v1/integrations/nope", headers=bearer(token)).status_code == 404
    assert (
        db_client.post("/api/v1/integrations/nope/test", headers=bearer(token)).status_code == 404
    )


def test_analysts_cannot_run_connection_tests(db_app: FastAPI, db_client: TestClient) -> None:
    token = _token(db_app, Role.ANALYST)
    response = db_client.post("/api/v1/integrations/splunk/test", headers=bearer(token))
    assert response.status_code == 403

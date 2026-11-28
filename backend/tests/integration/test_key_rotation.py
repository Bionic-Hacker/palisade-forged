"""Rotating the deployment encryption key (docs/runbooks/key-rotation.md).

The procedure under test: make the old key the previous one, start with a new current key, run
`rotate-keys`, confirm `rotate-keys --check` reports nothing left, then remove the previous key.
After that, MFA still signs in and every stored credential still opens, under the new key only.
"""

from __future__ import annotations

import io
from collections.abc import Iterator

import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from app.cli import main
from app.db.tenancy import bind_tenant
from app.main import create_app
from app.models.integration import Integration
from app.models.tenant import LAB_TENANT_ID
from app.models.user import Role
from app.security.mfa import MfaService
from app.security.secrets import SecretBox
from app.services.audit import AuditAction
from tests.conftest import TEST_ORIGIN, make_settings
from tests.helpers import (
    audit_entries,
    bearer,
    create_mfa_user,
    create_tenant,
    mfa_login,
    session_token,
)

pytestmark = [pytest.mark.security, pytest.mark.db]

OLD = make_settings().mfa_encryption_key.get_secret_value()  # type: ignore[union-attr]
NEW = Fernet.generate_key().decode()


def _run(*argv: str, **settings: object) -> tuple[int, str]:
    out = io.StringIO()
    code = main(list(argv), settings=make_settings(**settings), out=out)
    return code, out.getvalue()


ROTATING = {"mfa_encryption_key": NEW, "mfa_previous_encryption_key": OLD}


@pytest.fixture
def estate(db_app: FastAPI, db_client: TestClient, migrator_engine: Engine) -> dict[str, object]:
    """Secrets under the OLD key in two tenants: MFA secrets and a stored credential."""
    _, alice_secret = create_mfa_user(db_app, "alice@example.com")
    acme = create_tenant(migrator_engine, "acme")
    create_mfa_user(db_app, "bob@acme.example", tenant_id=acme)
    engineer, _ = create_mfa_user(db_app, "erin@example.com", role=Role.SECURITY_ENGINEER)
    created = db_client.post(
        "/api/v1/integrations",
        headers=bearer(session_token(db_app, engineer)),
        json={
            "connector": "wazuh",
            "name": "Wazuh lab",
            "base_url": "https://wazuh.lab",
            "credential": "palisade:wazuh-api-password",
        },
    )
    assert created.status_code == 201, created.text
    return {"alice_secret": alice_secret, "integration": created.json(), "acme": acme}


@pytest.fixture
def rotated_app(migrator_engine: Engine) -> Iterator[FastAPI]:
    """The API after the previous key is removed: the NEW key only."""
    app = create_app(make_settings(mfa_encryption_key=NEW))
    yield app
    app.state.engine.dispose()


def test_check_reports_what_is_still_under_the_previous_key(estate) -> None:  # type: ignore[no-untyped-def]
    code, out = _run("rotate-keys", "--check", **ROTATING)
    assert code == 1
    assert "lab: 2 MFA secrets and 1 credentials still under the previous key" in out
    assert "acme: 1 MFA secrets and 0 credentials still under the previous key" in out
    assert "Run `make rotate-keys` before removing the previous key." in out


def test_rotation_moves_everything_and_then_the_old_key_can_go(
    db_app: FastAPI,
    estate,
    rotated_app: FastAPI,
    migrator_engine: Engine,  # type: ignore[no-untyped-def]
) -> None:
    before = estate["integration"]["credential_fingerprint"]
    code, out = _run("rotate-keys", **ROTATING)
    assert code == 0, out
    assert "lab: 2 MFA secrets and 1 credentials re-encrypted under the current key" in out

    code, out = _run("rotate-keys", "--check", **ROTATING)
    assert code == 0
    assert "it can be removed" in out

    # Under the new key alone: MFA still signs in...
    with TestClient(
        rotated_app, base_url=TEST_ORIGIN, headers={"Origin": TEST_ORIGIN, "X-Palisade-CSRF": "1"}
    ) as c:
        token = mfa_login(c, "alice@example.com", estate["alice_secret"])
        assert c.get("/api/v1/auth/me", headers=bearer(token)).status_code == 200

    # ...and the stored credential still opens, with a new fingerprint (it is keyed).
    box = SecretBox(make_settings(mfa_encryption_key=NEW))
    with rotated_app.state.session_factory() as db:
        bind_tenant(db, LAB_TENANT_ID)
        integration = db.get(Integration, estate["integration"]["id"])
        assert integration is not None
        assert integration.credential_sealed is not None
        assert (
            box.open(
                integration.credential_sealed,
                integration_id=integration.id,
                tenant_id=integration.tenant_id,
            )
            == "palisade:wazuh-api-password"
        )
        assert integration.credential_fingerprint != before

    # Audited once per tenant that had something to move.
    (lab,) = audit_entries(db_app, AuditAction.KEYS_ROTATED)
    assert lab.details == {"mfa_enrollments": 2, "integration_logins": 1, "via": "cli"}
    assert len(audit_entries(db_app, AuditAction.KEYS_ROTATED, estate["acme"])) == 1


def test_rotation_is_safe_to_run_again(db_app: FastAPI, estate) -> None:  # type: ignore[no-untyped-def]
    assert _run("rotate-keys", **ROTATING)[0] == 0
    code, out = _run("rotate-keys", **ROTATING)
    assert code == 0
    assert "lab: 0 MFA secrets and 0 credentials re-encrypted" in out
    assert len(audit_entries(db_app, AuditAction.KEYS_ROTATED)) == 1  # no second record


def test_without_the_previous_key_old_secrets_are_unreadable_and_nothing_changes(
    estate,
    migrator_engine: Engine,  # type: ignore[no-untyped-def]
) -> None:
    """Dropping the old key before rotating is the mistake the procedure prevents."""
    with migrator_engine.connect() as conn:
        before = conn.execute(text("SELECT mfa_secret FROM palisade.users ORDER BY id")).all()
    third = Fernet.generate_key().decode()
    code, out = _run("rotate-keys", mfa_encryption_key=third, mfa_previous_encryption_key=NEW)
    assert code == 2
    assert "UNREADABLE mfa_secret" in out
    assert "UNREADABLE credential" in out
    assert "keep the previous key" in out
    with migrator_engine.connect() as conn:
        after = conn.execute(text("SELECT mfa_secret FROM palisade.users ORDER BY id")).all()
    assert after == before


def test_new_mfa_enrollments_use_the_current_key() -> None:
    rotating = MfaService(make_settings(**ROTATING))
    token = rotating.encrypt("JBSWY3DPEHPK3PXP")
    assert MfaService(make_settings(mfa_encryption_key=NEW)).decrypt(token) == "JBSWY3DPEHPK3PXP"
    assert rotating.needs_rotation(token) is False
    old_token = MfaService(make_settings()).encrypt("JBSWY3DPEHPK3PXP")
    assert rotating.needs_rotation(old_token) is True
    assert rotating.decrypt(old_token) == "JBSWY3DPEHPK3PXP"


@pytest.mark.parametrize(
    ("settings", "message"),
    [
        ({"mfa_previous_encryption_key": OLD}, "must differ"),
        ({"mfa_previous_encryption_key": "not-a-fernet-key"}, "urlsafe-base64"),
    ],
)
def test_previous_key_settings_are_validated(settings: dict[str, str], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        make_settings(**settings)

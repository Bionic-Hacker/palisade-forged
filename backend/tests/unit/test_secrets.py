"""Integration credentials at rest (ADR-0006)."""

from __future__ import annotations

import uuid

import pytest

from app.security.mfa import MfaService
from app.security.secrets import CredentialError, SecretBox
from tests.conftest import make_settings


def _ids() -> dict[str, uuid.UUID]:
    return {"integration_id": uuid.uuid4(), "tenant_id": uuid.uuid4()}


def test_a_credential_round_trips_and_is_not_stored_in_clear() -> None:
    box, ids = SecretBox(make_settings()), _ids()
    sealed = box.seal("wazuh-api-password-123", **ids)
    assert b"wazuh-api-password-123" not in sealed
    assert box.open(sealed, **ids) == "wazuh-api-password-123"


def test_a_credential_copied_to_another_integration_does_not_open() -> None:
    box, ids = SecretBox(make_settings()), _ids()
    sealed = box.seal("secret", **ids)
    with pytest.raises(CredentialError):
        box.open(sealed, integration_id=uuid.uuid4(), tenant_id=ids["tenant_id"])
    with pytest.raises(CredentialError):
        box.open(sealed, integration_id=ids["integration_id"], tenant_id=uuid.uuid4())


def test_tampering_is_detected() -> None:
    box, ids = SecretBox(make_settings()), _ids()
    sealed = bytearray(box.seal("secret", **ids))
    sealed[-5] ^= 0x01
    with pytest.raises(CredentialError):
        box.open(bytes(sealed), **ids)


def test_the_credentials_key_is_not_the_mfa_key() -> None:
    settings = make_settings()
    box, mfa, ids = SecretBox(settings), MfaService(settings), _ids()
    sealed = box.seal("secret", **ids)
    with pytest.raises(RuntimeError):
        mfa.decrypt(sealed[32:])  # the Fernet token, under the MFA key: refused


def test_fingerprints_identify_without_revealing() -> None:
    box = SecretBox(make_settings())
    one = box.fingerprint("hunter2")
    assert one == box.fingerprint("hunter2")
    assert one != box.fingerprint("hunter3")
    assert "hunter2" not in one
    # Keyed: another deployment's fingerprint of the same password differs.
    from cryptography.fernet import Fernet

    other = SecretBox(make_settings(mfa_encryption_key=Fernet.generate_key().decode()))
    assert other.fingerprint("hunter2") != one

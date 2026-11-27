"""Integration credentials at rest (ADR-0006).

API keys and passwords for connected tools are encrypted with Fernet under a key derived (HKDF-
SHA256) from the deployment's encryption key, with a purpose label of its own. So the
credentials key is never the MFA key itself, a database dump yields nothing usable, and no new
secret has to be provisioned.

Credentials are bound to their integration: the integration's ID and tenant are authenticated
alongside the ciphertext. A ciphertext copied onto another integration row, or into another
tenant, does not decrypt.

The ``SecretBox`` interface is the seam for an enterprise deployment, where the same calls go to
HashiCorp Vault, AWS KMS or Azure Key Vault and the database keeps only a reference.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import uuid

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.config import Settings

_PURPOSE = b"palisade.integration-credentials.v1"


class CredentialError(RuntimeError):
    pass


def _binding(integration_id: uuid.UUID, tenant_id: uuid.UUID) -> bytes:
    return f"{tenant_id}/{integration_id}".encode()


class SecretBox:
    def __init__(self, settings: Settings) -> None:
        _, master = settings.require_auth_secrets()
        material = base64.urlsafe_b64decode(master.get_secret_value().encode())
        derived = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=_PURPOSE).derive(
            material
        )
        self._fernet = Fernet(base64.urlsafe_b64encode(derived[:32]))
        self._mac_key = derived[32:]

    def _tag(self, binding: bytes, token: bytes) -> bytes:
        return hmac.new(self._mac_key, binding + b"|" + token, hashlib.sha256).digest()

    def seal(self, secret: str, *, integration_id: uuid.UUID, tenant_id: uuid.UUID) -> bytes:
        token = self._fernet.encrypt(secret.encode())
        return self._tag(_binding(integration_id, tenant_id), token) + token

    def open(self, sealed: bytes, *, integration_id: uuid.UUID, tenant_id: uuid.UUID) -> str:
        tag, token = sealed[:32], sealed[32:]
        expected = self._tag(_binding(integration_id, tenant_id), token)
        if not hmac.compare_digest(tag, expected):
            raise CredentialError("credential does not belong to this integration")
        try:
            return self._fernet.decrypt(token).decode()
        except InvalidToken as exc:
            raise CredentialError("credential could not be decrypted") from exc

    def fingerprint(self, secret: str) -> str:
        """A short label so people can tell which credential is set. Keyed, so a weak password
        cannot be guessed offline from it."""
        return "hmac:" + hmac.new(self._mac_key, secret.encode(), hashlib.sha256).hexdigest()[:12]

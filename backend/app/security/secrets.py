"""Integration credentials at rest (ADR-0006).

API keys and passwords for connected tools are encrypted with Fernet under a key derived (HKDF-
SHA256) from the deployment's encryption key, with a purpose label of its own. So the
credentials key is never the MFA key itself, a database dump yields nothing usable, and no new
secret has to be provisioned.

Credentials are bound to their integration: the integration's ID and tenant are authenticated
alongside the ciphertext. A ciphertext copied onto another integration row, or into another
tenant, does not decrypt.

Rotation follows the MFA key (docs/runbooks/key-rotation.md): with a previous deployment key
configured, credentials sealed under it still open, and `reseal` moves them to the current key.

The ``SecretBox`` interface is the seam for an enterprise deployment, where the same calls go to
HashiCorp Vault, AWS KMS or Azure Key Vault and the database keeps only a reference.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import uuid
from dataclasses import dataclass

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import SecretStr

from app.core.config import Settings

_PURPOSE = b"palisade.integration-credentials.v1"
_SCAN_PURPOSE = b"palisade.scan-credentials.v1"


class CredentialError(RuntimeError):
    pass


def _binding(integration_id: uuid.UUID, tenant_id: uuid.UUID) -> bytes:
    return f"{tenant_id}/{integration_id}".encode()


@dataclass(frozen=True)
class _Keys:
    fernet: Fernet
    mac: bytes

    @classmethod
    def derive(cls, master: SecretStr, purpose: bytes = _PURPOSE) -> _Keys:
        material = base64.urlsafe_b64decode(master.get_secret_value().encode())
        derived = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=purpose).derive(
            material
        )
        return cls(Fernet(base64.urlsafe_b64encode(derived[:32])), derived[32:])

    def tag(self, binding: bytes, token: bytes) -> bytes:
        return hmac.new(self.mac, binding + b"|" + token, hashlib.sha256).digest()

    def open(self, binding: bytes, sealed: bytes) -> str | None:
        """The plaintext if these keys sealed it for this binding; None otherwise."""
        tag, token = sealed[:32], sealed[32:]
        if not hmac.compare_digest(tag, self.tag(binding, token)):
            return None
        try:
            return self.fernet.decrypt(token).decode()
        except InvalidToken:
            return None


class SecretBox:
    def __init__(self, settings: Settings) -> None:
        master = settings.require_encryption_key()
        self._current = _Keys.derive(master)
        previous = settings.mfa_previous_encryption_key
        self._previous = _Keys.derive(previous) if previous is not None else None

    def seal(self, secret: str, *, integration_id: uuid.UUID, tenant_id: uuid.UUID) -> bytes:
        token = self._current.fernet.encrypt(secret.encode())
        return self._current.tag(_binding(integration_id, tenant_id), token) + token

    def open(self, sealed: bytes, *, integration_id: uuid.UUID, tenant_id: uuid.UUID) -> str:
        binding = _binding(integration_id, tenant_id)
        for keys in (self._current, self._previous):
            if keys is not None and (plain := keys.open(binding, sealed)) is not None:
                return plain
        raise CredentialError("credential does not belong to this integration, or cannot be read")

    def needs_rotation(
        self, sealed: bytes, *, integration_id: uuid.UUID, tenant_id: uuid.UUID
    ) -> bool:
        """True if only the previous key can open it. Raises if no key can."""
        if self._current.open(_binding(integration_id, tenant_id), sealed) is not None:
            return False
        self.open(sealed, integration_id=integration_id, tenant_id=tenant_id)
        return True

    def reseal(
        self, sealed: bytes, *, integration_id: uuid.UUID, tenant_id: uuid.UUID
    ) -> tuple[bytes, str]:
        """Re-seal under the current key; returns the new ciphertext and its new fingerprint."""
        plain = self.open(sealed, integration_id=integration_id, tenant_id=tenant_id)
        return (
            self.seal(plain, integration_id=integration_id, tenant_id=tenant_id),
            self.fingerprint(plain),
        )

    def fingerprint(self, secret: str) -> str:
        """A short label so people can tell which credential is set. Keyed, so a weak password
        cannot be guessed offline from it (and it changes when the key rotates)."""
        digest = hmac.new(self._current.mac, secret.encode(), hashlib.sha256).hexdigest()
        return "hmac:" + digest[:12]


class ScanBox:
    """Greenbone's scan-only login at rest (ADR-0023).

    Sealed under PALISADE_SCAN_CREDENTIAL_KEY, a key of its own that only the worker is given:
    the API reads the sealed bytes with the integration row but cannot open them, so it can never
    sign in to Greenbone as the scanner. Bound to its integration like every credential.
    """

    def __init__(self, settings: Settings) -> None:
        key = settings.scan_credential_key
        if key is None:
            raise CredentialError("PALISADE_SCAN_CREDENTIAL_KEY is not set (make scan-key)")
        self._keys = _Keys.derive(key, _SCAN_PURPOSE)

    def seal(self, secret: str, *, integration_id: uuid.UUID, tenant_id: uuid.UUID) -> bytes:
        token = self._keys.fernet.encrypt(secret.encode())
        return self._keys.tag(_binding(integration_id, tenant_id), token) + token

    def open(self, sealed: bytes, *, integration_id: uuid.UUID, tenant_id: uuid.UUID) -> str:
        plain = self._keys.open(_binding(integration_id, tenant_id), sealed)
        if plain is None:
            raise CredentialError(
                "the scan login was sealed under another key, or for another integration: "
                "set it again (make scan-login)"
            )
        return plain

    def fingerprint(self, secret: str) -> str:
        digest = hmac.new(self._keys.mac, secret.encode(), hashlib.sha256).hexdigest()
        return "hmac:" + digest[:12]

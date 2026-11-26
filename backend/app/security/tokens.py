"""Signed access tokens (JWT) and opaque random tokens.

JWT validation pins the algorithm and requires every claim it relies on, which closes the classic
JWT pitfalls: `alg: none`, algorithm confusion, missing expiry, and tokens minted for another
audience or purpose.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

import jwt

from app.core.clock import utcnow
from app.core.config import Settings

ALGORITHM = "HS256"
ISSUER = "palisade"
AUDIENCE = "palisade-api"
LEEWAY_SECONDS = 10


class TokenType(StrEnum):
    ACCESS = "access"
    MFA_CHALLENGE = "mfa_challenge"


class InvalidTokenError(Exception):
    """The token is malformed, forged, expired, or for another purpose."""


@dataclass(frozen=True)
class TokenClaims:
    subject: uuid.UUID
    tenant_id: uuid.UUID
    session_id: uuid.UUID | None
    token_type: TokenType
    token_id: str
    issued_at: datetime
    expires_at: datetime


class TokenService:
    def __init__(self, settings: Settings) -> None:
        signing_key, _ = settings.require_auth_secrets()
        self._key = signing_key.get_secret_value()
        self._kid = key_id(self._key)
        # Keys that may verify a token, by key ID: the current one, and during a rotation the
        # previous one (verification only; nothing new is ever signed with it).
        self._verifiers = {self._kid: self._key}
        previous = settings.jwt_previous_signing_key
        if previous is not None and previous.get_secret_value() != self._key:
            self._verifiers[key_id(previous.get_secret_value())] = previous.get_secret_value()
        self._access_ttl = timedelta(seconds=settings.access_token_ttl_seconds)
        self._challenge_ttl = timedelta(seconds=settings.mfa_challenge_ttl_seconds)

    @property
    def access_ttl_seconds(self) -> int:
        return int(self._access_ttl.total_seconds())

    def issue_access(self, user_id: uuid.UUID, tenant_id: uuid.UUID, session_id: uuid.UUID) -> str:
        """An access token for a session. `tid` tells the API which tenant to bind before it
        loads anything: row-level security then confines every query to that tenant."""
        return self._issue(
            TokenType.ACCESS, user_id, tenant_id, self._access_ttl, {"sid": str(session_id)}
        )

    def issue_mfa_challenge(self, user_id: uuid.UUID, tenant_id: uuid.UUID) -> str:
        return self._issue(TokenType.MFA_CHALLENGE, user_id, tenant_id, self._challenge_ttl, {})

    def _issue(
        self,
        token_type: TokenType,
        user_id: uuid.UUID,
        tenant_id: uuid.UUID,
        ttl: timedelta,
        extra: dict[str, str],
    ) -> str:
        now = utcnow()
        claims: dict[str, object] = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": str(user_id),
            "tid": str(tenant_id),
            "typ": token_type.value,
            "jti": secrets.token_urlsafe(16),
            "iat": now,
            "nbf": now,
            "exp": now + ttl,
            **extra,
        }
        return jwt.encode(claims, self._key, algorithm=ALGORITHM, headers={"kid": self._kid})

    def decode(self, token: str, expected_type: TokenType) -> TokenClaims:
        try:
            # The key ID picks the key; a token without one (signed before key IDs existed)
            # can only be verified by the current key. An unknown key ID is refused outright.
            kid = jwt.get_unverified_header(token).get("kid", self._kid)
            key = self._verifiers.get(kid) if isinstance(kid, str) else None
            if key is None:
                raise InvalidTokenError("unknown signing key")
            claims = jwt.decode(
                token,
                key,
                algorithms=[ALGORITHM],
                audience=AUDIENCE,
                issuer=ISSUER,
                leeway=LEEWAY_SECONDS,
                options={
                    "require": ["exp", "iat", "nbf", "sub", "tid", "aud", "iss", "typ", "jti"]
                },
            )
            if claims["typ"] != expected_type.value:
                raise InvalidTokenError("wrong token type")
            session = claims.get("sid")
            if expected_type is TokenType.ACCESS and not session:
                raise InvalidTokenError("access token without session")
            return TokenClaims(
                subject=uuid.UUID(claims["sub"]),
                tenant_id=uuid.UUID(claims["tid"]),
                session_id=uuid.UUID(session) if session else None,
                token_type=expected_type,
                token_id=str(claims["jti"]),
                issued_at=datetime.fromtimestamp(claims["iat"], tz=utcnow().tzinfo),
                expires_at=datetime.fromtimestamp(claims["exp"], tz=utcnow().tzinfo),
            )
        except (jwt.PyJWTError, ValueError, KeyError, TypeError) as exc:
            raise InvalidTokenError(str(exc)) from exc


def key_id(key: str) -> str:
    """A key's public identifier: the start of its SHA-256, which reveals nothing of the key."""
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def new_opaque_token() -> str:
    """256 bits of randomness, URL-safe."""
    return secrets.token_urlsafe(32)


def hash_opaque_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_refresh_token(tenant_id: uuid.UUID) -> str:
    """An opaque refresh token prefixed with its tenant, so a refresh can bind the tenant before it
    looks the token up. The prefix grants nothing: the lookup is by the hash of the whole value,
    under row-level security, so an edited prefix simply finds no token."""
    return f"{tenant_id}.{new_opaque_token()}"


def refresh_token_tenant(raw: str) -> uuid.UUID | None:
    """The tenant a refresh token claims, or None if it is malformed."""
    prefix, sep, secret = raw.partition(".")
    if not sep or not secret:
        return None
    try:
        return uuid.UUID(prefix)
    except ValueError:
        return None

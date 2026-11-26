"""Application configuration.

All configuration comes from environment variables (prefix ``PALISADE_``). There are no
hardcoded secrets and no insecure defaults: anything that weakens security must be explicitly
enabled, and some options are forcibly disabled outside local/test.

Slice 1 (repository foundation) carries only what the running foundation needs. Identity keys,
rate limits and integration settings arrive with the slices that use them, each validated the same
way.
"""

from __future__ import annotations

import ipaddress
import re
from enum import StrEnum
from functools import lru_cache
from typing import Annotated

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from sqlalchemy.engine import URL


class Environment(StrEnum):
    LOCAL = "local"
    TEST = "test"
    DEV = "dev"
    STAGING = "staging"
    PRODUCTION = "production"


class LogLevel(StrEnum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"


class DbSslMode(StrEnum):
    DISABLE = "disable"
    PREFER = "prefer"
    REQUIRE = "require"
    VERIFY_CA = "verify-ca"
    VERIFY_FULL = "verify-full"


class DbRole(StrEnum):
    """Which database identity a connection uses (ADR-0002)."""

    APP = "app"  # runtime API: per-table grants only
    MIGRATOR = "migrator"  # schema owner: Alembic migrations only


NON_DEPLOYED = frozenset({Environment.LOCAL, Environment.TEST})
# Deployed environments must verify the server certificate, not merely encrypt.
VERIFIED_TLS = frozenset({DbSslMode.VERIFY_CA, DbSslMode.VERIFY_FULL})
_IDENTIFIER = r"^[a-z_][a-z0-9_]{0,62}$"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PALISADE_", extra="ignore")

    environment: Environment = Environment.LOCAL
    app_version: str = Field(default="0.1.0", pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")
    log_level: LogLevel = LogLevel.INFO
    enable_api_docs: bool = False
    trusted_hosts: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["localhost", "127.0.0.1"]
    )

    # Database. Separate fields (not a URL) so a managed secret's username/password/host/port
    # keys map onto them directly, and special characters never need URL-escaping by hand.
    db_host: str = "localhost"
    db_port: int = Field(default=5432, ge=1, le=65535)
    db_name: str = Field(default="palisade", pattern=_IDENTIFIER)
    db_user: str = Field(default="palisade_app", pattern=_IDENTIFIER)
    db_password: SecretStr | None = None
    db_migrator_user: str = Field(default="palisade_migrator", pattern=_IDENTIFIER)
    db_migrator_password: SecretStr | None = None
    db_sslmode: DbSslMode = DbSslMode.PREFER
    db_sslrootcert: str | None = None

    # Origins allowed to call the API from a browser. The first entry is canonical.
    public_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:8080"]
    )

    # Client IP: X-Forwarded-For is honoured ONLY when the direct peer is inside one of these
    # networks (locally the web container's pinned subnet). Empty means trust no proxy.
    trusted_proxy_cidrs: Annotated[list[str], NoDecode] = Field(default_factory=list)

    @field_validator("trusted_hosts", "public_origins", "trusted_proxy_cidrs", mode="before")
    @classmethod
    def _split_csv(cls, value: object) -> object:
        if isinstance(value, str):
            return [h.strip() for h in value.split(",") if h.strip()]
        return value

    @field_validator("trusted_hosts")
    @classmethod
    def _no_wildcard_hosts(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("trusted_hosts must not be empty")
        if any("*" in h for h in value):
            raise ValueError("wildcard trusted hosts are not permitted")
        return value

    @field_validator("public_origins")
    @classmethod
    def _valid_origins(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("public_origins must not be empty")
        for origin in value:
            if not re.fullmatch(r"https?://[a-z0-9.\-]+(:[0-9]{1,5})?", origin):
                raise ValueError(f"invalid origin {origin!r}: expected scheme://host[:port]")
        return value

    @field_validator("trusted_proxy_cidrs")
    @classmethod
    def _valid_proxy_networks(cls, value: list[str]) -> list[str]:
        for cidr in value:
            try:
                network = ipaddress.ip_network(cidr, strict=True)
            except ValueError as exc:
                raise ValueError(f"invalid trusted proxy network {cidr!r}") from exc
            # Trusting everyone would let any client choose its own IP address.
            if network.prefixlen == 0:
                raise ValueError("trusting every address as a proxy is not permitted")
        return value

    @model_validator(mode="after")
    def _enforce_secure_defaults(self) -> Settings:
        if self.is_deployed:
            # Interactive API docs widen the attack surface; never in a deployed environment.
            self.enable_api_docs = False
            if self.log_level == LogLevel.DEBUG:
                raise ValueError("DEBUG logging is not permitted in deployed environments")
            if self.db_sslmode not in VERIFIED_TLS:
                raise ValueError(
                    "deployed environments must verify the database certificate "
                    "(db_sslmode verify-ca or verify-full)"
                )
            if any(not o.startswith("https://") for o in self.public_origins):
                raise ValueError("deployed environments must use https public_origins")
        return self

    @property
    def is_deployed(self) -> bool:
        return self.environment not in NON_DEPLOYED

    @property
    def canonical_origin(self) -> str:
        return self.public_origins[0]

    def database_url(self, role: DbRole = DbRole.APP) -> URL:
        """SQLAlchemy URL for the given role. The password is never logged: URL's string form
        masks it, and Settings repr masks SecretStr."""
        user, secret = (
            (self.db_user, self.db_password)
            if role == DbRole.APP
            else (self.db_migrator_user, self.db_migrator_password)
        )
        query: dict[str, str] = {
            "sslmode": self.db_sslmode.value,
            "application_name": f"palisade-{role.value}",
            "connect_timeout": "5",
        }
        if self.db_sslrootcert:
            query["sslrootcert"] = self.db_sslrootcert
        if role == DbRole.MIGRATOR:
            # Migrations are fully schema-qualified. A neutral search_path stops Alembic treating
            # `palisade` as the default schema and reflecting tables as schema-less.
            query["options"] = "-c search_path=pg_catalog"
        return URL.create(
            drivername="postgresql+psycopg",
            username=user,
            password=secret.get_secret_value() if secret else None,
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
            query=query,
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()

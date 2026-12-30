"""Application configuration.

All configuration comes from environment variables (prefix ``PALISADE_``). There are no
hardcoded secrets and no insecure defaults: anything that weakens security must be explicitly
enabled, and some options are forcibly disabled outside local/test.

Each Phase 1 slice adds the settings it uses, validated the same way: Slice 2 adds identity
(signing and MFA keys, token lifetimes, lockout, password hashing cost).
"""

from __future__ import annotations

import ipaddress
import re
from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import Annotated

from cryptography.fernet import Fernet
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
_UUID = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"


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

    # Authentication (ADR-0003). Keys have no defaults: the API refuses to start without them
    # (require_auth_secrets), so a forgotten secret can never fall back to a known value.
    jwt_signing_key: SecretStr | None = None
    # Key rotation: the previous signing key, accepted for verification only, so tokens signed
    # before a rotation stay valid until they expire. Remove it after the access token lifetime.
    jwt_previous_signing_key: SecretStr | None = None
    mfa_encryption_key: SecretStr | None = None  # Fernet key: encrypts TOTP secrets at rest
    # Key rotation (runbooks/key-rotation.md): the previous key, accepted for decryption only, so
    # secrets encrypted before a rotation stay readable until `rotate-keys` re-encrypts them.
    # Remove it once `rotate-keys --check` reports nothing left under it.
    mfa_previous_encryption_key: SecretStr | None = None
    access_token_ttl_seconds: int = Field(default=600, ge=60, le=3600)
    refresh_token_ttl_seconds: int = Field(default=8 * 3600, ge=300, le=7 * 24 * 3600)
    session_max_age_seconds: int = Field(default=24 * 3600, ge=300, le=30 * 24 * 3600)
    mfa_challenge_ttl_seconds: int = Field(default=300, ge=60, le=900)
    # How long an administrator-issued temporary password signs in before it must be reissued.
    temporary_password_ttl_seconds: int = Field(default=72 * 3600, ge=3600, le=7 * 24 * 3600)
    max_failed_logins: int = Field(default=5, ge=3, le=20)
    lockout_seconds: int = Field(default=900, ge=60, le=86400)

    # Rate limits (ADR-0005). Sign-in limits count FAILURES per 5-minute window, so an office
    # behind one NAT address is never throttled for signing in successfully; they complement the
    # per-account lockout above by stopping one address from spraying many accounts. They cannot
    # be switched off: the lower bounds keep every limit finite.
    rate_limit_login_failures_per_ip: int = Field(default=50, ge=5, le=10_000)
    rate_limit_login_failures_per_account: int = Field(default=10, ge=3, le=1_000)
    rate_limit_mfa_failures_per_ip: int = Field(default=30, ge=5, le=10_000)
    rate_limit_refresh_failures_per_ip: int = Field(default=30, ge=5, le=10_000)
    # Authenticated requests per user per minute: a stolen token cannot scrape at machine speed.
    rate_limit_api_requests_per_user: int = Field(default=600, ge=10, le=100_000)
    # Integration health probes per user per 5 minutes (each is an outbound connection).
    rate_limit_probes_per_user: int = Field(default=30, ge=3, le=1_000)

    # Four-eyes approvals: how long a request stays open before it expires unapproved.
    approval_ttl_seconds: int = Field(default=24 * 3600, ge=900, le=7 * 24 * 3600)

    # Integration health probes (ADR-0006). Optional egress allow-list: when set, probes reach
    # only addresses inside these networks (an enterprise names its tool subnets here). Link-local
    # and metadata addresses are refused regardless, and loopback is refused when deployed.
    integration_probe_timeout_seconds: float = Field(default=5.0, ge=1.0, le=15.0)
    # Signed-in calls to a tool's API (health with a login, syncs). Longer than a probe: Wazuh's
    # sign-in alone can take several seconds on a busy lab machine.
    integration_api_timeout_seconds: float = Field(default=30.0, ge=1.0, le=120.0)
    # Alerts (ADR-0010): the lowest Wazuh rule level stored (Wazuh logs levels 0-2 as noise),
    # how far back the first sync of an integration reaches, and the most read in one run (the
    # rest follow on the next run, from the cursor).
    alert_min_level: int = Field(default=3, ge=0, le=15)
    alert_first_sync_hours: int = Field(default=24, ge=1, le=720)
    alert_sync_max_per_run: int = Field(default=5000, ge=100, le=50_000)
    # Vulnerabilities (ADR-0012): a read larger than this is incomplete and resolves nothing.
    vulnerability_sync_max: int = Field(default=200_000, ge=100, le=5_000_000)
    # Public CVE intelligence (ADR-0013): the worker reads CISA KEV and FIRST EPSS this often,
    # asks CISA Vulnrichment again about a CVE after this many days, and asks about at most this
    # many CVEs per run (the rest follow). Off: deadlines use only what is already stored, and
    # every unknown is taken as the riskier answer.
    intel_feeds_enabled: bool = True
    intel_refresh_hours: int = Field(default=24, ge=1, le=168)
    intel_ssvc_recheck_days: int = Field(default=7, ge=1, le=90)
    intel_ssvc_per_run: int = Field(default=300, ge=1, le=5000)
    # Risk exceptions (ADR-0014): the longest an exception may last, and the longest for a CVE in
    # CISA KEV (already exploited). The database refuses anything over 180 days whatever these say.
    exception_max_days: int = Field(default=90, ge=1, le=180)
    exception_max_days_kev: int = Field(default=14, ge=1, le=180)
    # The worker (app/worker.py) syncs every active integration this often.
    sync_interval_seconds: int = Field(default=300, ge=30, le=86_400)
    # Where the worker appends the audit log for a SIEM to collect (ADR-0011); unset, no export.
    audit_export_dir: Path | None = None
    # How often the worker walks every tenant's whole audit chain (catching an edit to an old,
    # already-exported record).
    audit_verify_interval_seconds: int = Field(default=3600, ge=60, le=86_400)
    integration_egress_cidrs: Annotated[list[str], NoDecode] = Field(default_factory=list)
    # Scans under approval (ADR-0023). The key that seals Greenbone's scan-only login: only the
    # worker is given it (make scan-key), so the API can store and list scans but never sign in
    # as the scanner. Public addresses are refused in a scope unless this deployment says so:
    # scanning hosts you do not own can be unlawful. Greenbone's built-in objects a scan uses:
    # the "Full and fast" configuration, the "OpenVAS Default" scanner and the "All IANA assigned
    # TCP" port list.
    scan_credential_key: SecretStr | None = None
    scan_allow_public: bool = False
    scan_config_id: str = Field(default="daba56c8-73ec-11df-a475-002264764cea", pattern=_UUID)
    scan_scanner_id: str = Field(default="08b69003-5fc2-4037-a479-93b440211c73", pattern=_UUID)
    scan_port_list_id: str = Field(default="33d0cd82-57c6-11e1-8ed1-406186ea4fc5", pattern=_UUID)
    # Argon2id cost. Defaults follow RFC 9106's second recommended profile (64 MiB, t=3, p=4).
    password_hash_memory_kib: int = Field(default=65536, ge=1024)
    password_hash_time_cost: int = Field(default=3, ge=1)
    password_hash_parallelism: int = Field(default=4, ge=1, le=16)

    # Client IP: X-Forwarded-For is honoured ONLY when the direct peer is inside one of these
    # networks (locally the web container's pinned subnet). Empty means trust no proxy.
    trusted_proxy_cidrs: Annotated[list[str], NoDecode] = Field(default_factory=list)

    @field_validator(
        "trusted_hosts",
        "public_origins",
        "trusted_proxy_cidrs",
        "integration_egress_cidrs",
        mode="before",
    )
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

    @field_validator("integration_egress_cidrs")
    @classmethod
    def _valid_egress_networks(cls, value: list[str]) -> list[str]:
        for cidr in value:
            try:
                ipaddress.ip_network(cidr, strict=True)
            except ValueError as exc:
                raise ValueError(f"invalid integration egress network {cidr!r}") from exc
        return value

    def egress_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        return [ipaddress.ip_network(c, strict=True) for c in self.integration_egress_cidrs]

    @field_validator(
        "jwt_signing_key",
        "jwt_previous_signing_key",
        "mfa_encryption_key",
        "mfa_previous_encryption_key",
        "scan_credential_key",
        mode="before",
    )
    @classmethod
    def _empty_is_unset(cls, value: object) -> object:
        # Compose passes an unset variable as "": that means not set, so a missing key reaches
        # require_auth_secrets and its clear message rather than a length error.
        return None if value == "" else value

    @field_validator("jwt_signing_key", "jwt_previous_signing_key")
    @classmethod
    def _strong_signing_key(cls, value: SecretStr | None) -> SecretStr | None:
        # HS256 keys must carry at least 256 bits; anything shorter is brute-forceable offline.
        if value is not None and len(value.get_secret_value().encode()) < 32:
            raise ValueError("JWT signing keys must be at least 32 bytes")
        return value

    @field_validator("mfa_encryption_key", "mfa_previous_encryption_key", "scan_credential_key")
    @classmethod
    def _valid_fernet_key(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None:
            try:
                Fernet(value.get_secret_value().encode())
            except ValueError as exc:
                raise ValueError("encryption keys must be urlsafe-base64 32-byte keys") from exc
        return value

    @model_validator(mode="after")
    def _previous_key_differs(self) -> Settings:
        current, previous = self.mfa_encryption_key, self.mfa_previous_encryption_key
        if previous is not None and current is None:
            raise ValueError("mfa_previous_encryption_key needs a current mfa_encryption_key")
        if (
            previous is not None
            and current is not None
            and previous.get_secret_value() == current.get_secret_value()
        ):
            raise ValueError("mfa_previous_encryption_key must differ from the current key")
        return self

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
            # OWASP password storage minimum for Argon2id: 19 MiB, t=2.
            if self.password_hash_memory_kib < 19456 or self.password_hash_time_cost < 2:
                raise ValueError("password hashing cost is below the deployed minimum")
        return self

    @property
    def is_deployed(self) -> bool:
        return self.environment not in NON_DEPLOYED

    @property
    def canonical_origin(self) -> str:
        return self.public_origins[0]

    def require_auth_secrets(self) -> tuple[SecretStr, SecretStr]:
        """Fail closed at start-up if authentication secrets are missing."""
        if self.jwt_signing_key is None or self.mfa_encryption_key is None:
            raise RuntimeError(
                "PALISADE_JWT_SIGNING_KEY and PALISADE_MFA_ENCRYPTION_KEY must be set "
                "(run `make env` locally; Secrets Manager when deployed)"
            )
        return self.jwt_signing_key, self.mfa_encryption_key

    def require_encryption_key(self) -> SecretStr:
        """Fail closed without the key that seals MFA secrets and tool logins. The worker needs
        only this one: it opens stored logins, and never signs anyone in."""
        if self.mfa_encryption_key is None:
            raise RuntimeError(
                "PALISADE_MFA_ENCRYPTION_KEY must be set "
                "(run `make env` locally; Secrets Manager when deployed)"
            )
        return self.mfa_encryption_key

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

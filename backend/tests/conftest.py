from __future__ import annotations

import os
import secrets
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from app.core.config import DbRole, Environment, Settings
from app.db import models  # noqa: F401  (register all tables on Base.metadata)
from app.db.base import Base
from app.db.session import build_engine
from app.main import create_app
from app.models.tenant import LAB_TENANT_ID, PLATFORM_TENANT_ID

BACKEND_DIR = Path(__file__).resolve().parents[1]

# Database tests need a real PostgreSQL prepared by db/bootstrap-roles.sh (`make test-backend`
# provides a throwaway one; CI uses a service container). Locally, without one, they are skipped
# with a clear reason. With PALISADE_REQUIRE_DB=1 (CI, make), a missing database is a FAILURE:
# security tests must never pass by being silently skipped.
HAS_TEST_DB = bool(os.environ.get("PALISADE_DB_PASSWORD"))
REQUIRE_DB = os.environ.get("PALISADE_REQUIRE_DB") == "1"

# Per-run test keys: random, never written anywhere, and different on every run.
TEST_JWT_KEY = secrets.token_urlsafe(48)
TEST_MFA_KEY = Fernet.generate_key().decode()
TEST_ORIGIN = "https://testserver"


def make_settings(**overrides: object) -> Settings:
    base: dict[str, object] = {
        "environment": Environment.TEST,
        "trusted_hosts": ["testserver"],
        "app_version": "0.1.0",
        "public_origins": [TEST_ORIGIN],
        "jwt_signing_key": TEST_JWT_KEY,
        "mfa_encryption_key": TEST_MFA_KEY,
        # Cheap Argon2 for speed. Config validation forbids these values when deployed.
        "password_hash_memory_kib": 1024,
        "password_hash_time_cost": 1,
        "password_hash_parallelism": 1,
        # Tests never reach CISA or FIRST: those that need the feeds pass a stand-in fetch.
        "intel_feeds_enabled": False,
    }
    base.update(overrides)
    return Settings(**base)  # type: ignore[arg-type]


@pytest.fixture
def app() -> FastAPI:
    return create_app(make_settings())


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    # raise_server_exceptions=False lets us assert on the response a real client would see.
    with TestClient(app, raise_server_exceptions=False) as c:
        yield c


@pytest.fixture
def client_factory() -> Callable[..., TestClient]:
    def _factory(**overrides: object) -> TestClient:
        return TestClient(create_app(make_settings(**overrides)), raise_server_exceptions=False)

    return _factory


# --- Database fixtures ---------------------------------------------------------------------


def alembic_config() -> Config:
    return Config(str(BACKEND_DIR / "alembic.ini"))


def run_migrations(engine: Engine, revision: str = "head", *, downgrade: bool = False) -> None:
    cfg = alembic_config()
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        if downgrade:
            command.downgrade(cfg, revision)
        else:
            command.upgrade(cfg, revision)


@pytest.fixture(scope="session")
def migrator_engine() -> Iterator[Engine]:
    """Engine connected as the schema owner, with the schema migrated to head."""
    if not HAS_TEST_DB:
        message = "no test database configured; run `make test-backend`"
        if REQUIRE_DB:
            pytest.fail(message)
        pytest.skip(message)
    engine = build_engine(make_settings(), DbRole.MIGRATOR)
    run_migrations(engine)
    yield engine
    engine.dispose()


SEEDED_TENANTS = (PLATFORM_TENANT_ID, LAB_TENANT_ID)


def _truncate_all(engine: Engine) -> None:
    """Reset between tests, keeping the tenants migration 0002 seeds. The audit log's append-only
    trigger also blocks the table owner, so the owner must disable it explicitly: the same
    deliberate, visible step an attacker with owner rights would need (and which the hash chain
    would still expose)."""
    tables = ", ".join(
        f"{t.schema}.{t.name}" for t in Base.metadata.sorted_tables if t.name != "tenants"
    )
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE palisade.audit_log DISABLE TRIGGER audit_log_no_truncate"))
        conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY"))
        conn.execute(text("ALTER TABLE palisade.audit_log ENABLE TRIGGER audit_log_no_truncate"))
        conn.execute(
            text("DELETE FROM palisade.tenants WHERE id <> ALL(:keep)"),
            {"keep": list(SEEDED_TENANTS)},
        )


@pytest.fixture
def db_app(migrator_engine: Engine) -> Iterator[FastAPI]:
    """An app wired to the test database (as the app role), with every table emptied after."""
    application = create_app(make_settings())
    yield application
    application.state.engine.dispose()
    _truncate_all(migrator_engine)


@pytest.fixture
def db_client(db_app: FastAPI) -> Iterator[TestClient]:
    # HTTPS base URL so the Secure refresh cookie round-trips like it does in a browser, and the
    # same-origin headers the SPA sends on every auth call.
    with TestClient(
        db_app,
        base_url=TEST_ORIGIN,
        raise_server_exceptions=False,
        headers={"Origin": TEST_ORIGIN, "X-Palisade-CSRF": "1"},
    ) as c:
        yield c

"""Rate limits (ADR-0005): in PostgreSQL, failure-based for sign-in, per user for the API."""

from __future__ import annotations

import time
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from app.core.config import Settings
from app.main import create_app
from app.models.tenant import PLATFORM_TENANT_ID
from app.security.rate_limit import LOGIN_FAILURES_PER_ACCOUNT, RULES, RateLimiter
from app.services.audit import AuditAction
from tests.conftest import TEST_ORIGIN, _truncate_all, make_settings
from tests.helpers import (
    audit_entries,
    bearer,
    create_mfa_user,
    create_user,
    login,
    mfa_login,
    session_token,
)

pytestmark = [pytest.mark.security, pytest.mark.db]

LIMITS = {
    "rate_limit_login_failures_per_ip": 6,
    "rate_limit_login_failures_per_account": 3,
    "rate_limit_mfa_failures_per_ip": 5,
    "rate_limit_refresh_failures_per_ip": 5,
    "rate_limit_api_requests_per_user": 10,
}


@pytest.fixture(autouse=True)
def _clear_of_a_window_boundary(migrator_engine: Engine) -> None:
    """Start each test well inside every rate-limit window.

    Windows are fixed and aligned to the database clock. A test whose attempts straddle a boundary
    sees the count reset partway (CI once saw 200 where 429 was due), so a boundary under five
    seconds away is waited out first. Every window is a multiple of the shortest, so its
    boundaries include all the others.
    """
    with migrator_engine.connect() as conn:
        now = float(conn.execute(text("SELECT extract(epoch FROM clock_timestamp())")).scalar_one())
    shortest = min(rule.window_seconds for rule in RULES)
    assert all(rule.window_seconds % shortest == 0 for rule in RULES)
    remaining = shortest - now % shortest
    if remaining < 5:
        time.sleep(remaining + 0.5)


@pytest.fixture
def limited_app(migrator_engine: Engine) -> Iterator[FastAPI]:
    application = create_app(make_settings(**LIMITS))
    yield application
    application.state.engine.dispose()
    _truncate_all(migrator_engine)


@pytest.fixture
def client(limited_app: FastAPI) -> Iterator[TestClient]:
    with TestClient(
        limited_app,
        base_url="https://testserver",
        headers={"Origin": TEST_ORIGIN, "X-Palisade-CSRF": "1"},
        raise_server_exceptions=False,
    ) as c:
        yield c


def _limited(response: object) -> bool:
    status = getattr(response, "status_code", None)
    return status == 429


def _rate_audits(app: FastAPI, tenant=None):  # type: ignore[no-untyped-def]
    if tenant is None:
        return audit_entries(app, AuditAction.RATE_LIMITED)
    return audit_entries(app, AuditAction.RATE_LIMITED, tenant)


# --- Sign-in ---------------------------------------------------------------------------------


def test_failed_sign_ins_to_one_account_are_throttled_even_with_the_right_password(
    limited_app: FastAPI, client: TestClient
) -> None:
    create_user(limited_app, "victim@example.com")
    for _ in range(3):
        assert login(client, "victim@example.com", "wrong password!").status_code == 401

    blocked = login(client, "victim@example.com")  # the real password, refused before checking
    assert blocked.status_code == 429
    assert blocked.json()["error"]["code"] == "rate_limited"
    retry = int(blocked.headers["Retry-After"])
    assert 1 <= retry <= LOGIN_FAILURES_PER_ACCOUNT.window_seconds
    assert f"{retry} seconds" in blocked.json()["error"]["message"]


def test_the_account_limit_also_covers_emails_that_do_not_exist(
    limited_app: FastAPI, client: TestClient
) -> None:
    for _ in range(3):
        assert login(client, "nobody@example.com", "guess guess guess").status_code == 401
    assert login(client, "NOBODY@example.com", "guess guess guess").status_code == 429


def test_one_address_spraying_many_accounts_is_throttled(
    limited_app: FastAPI, client: TestClient
) -> None:
    # Two failures each against several accounts: under the per-account limit, over the IP one.
    responses = [
        login(client, f"user{i}@example.com", "Spring2026!Spring").status_code
        for i in range(4)
        for _ in range(2)
    ]
    assert responses[:6] == [401] * 6
    assert responses[6:] == [429, 429]


def test_successful_sign_ins_never_count(limited_app: FastAPI, client: TestClient) -> None:
    """An office behind one NAT address signing in all day is not throttled."""
    for i in range(10):
        create_user(limited_app, f"staff{i}@example.com")
        assert login(client, f"staff{i}@example.com").status_code == 200


def test_a_refusal_is_audited_once_per_window(limited_app: FastAPI, client: TestClient) -> None:
    create_user(limited_app, "victim@example.com")
    for _ in range(8):
        login(client, "victim@example.com", "wrong password!")
    entries = _rate_audits(limited_app, PLATFORM_TENANT_ID)
    assert [(e.resource_id, e.actor_label) for e in entries] == [
        ("login.account", "victim@example.com")
    ]
    assert entries[0].details == {"limit": 3, "window_seconds": 300, "counts": "failures"}


def test_counters_store_no_addresses_or_emails(
    limited_app: FastAPI, client: TestClient, migrator_engine: Engine
) -> None:
    login(client, "private.person@example.com", "wrong password!")
    with migrator_engine.connect() as conn:
        buckets = conn.execute(text("SELECT bucket FROM palisade.rate_limit_counters")).scalars()
        stored = " ".join(buckets)
    assert stored
    assert "private.person" not in stored
    assert "testclient" not in stored
    assert all(len(b.split(":", 1)[1]) == 64 for b in stored.split())


def test_the_window_resets(
    limited_app: FastAPI, client: TestClient, migrator_engine: Engine
) -> None:
    create_user(limited_app, "victim@example.com")
    for _ in range(3):
        login(client, "victim@example.com", "wrong password!")
    assert login(client, "victim@example.com").status_code == 429
    with migrator_engine.begin() as conn:  # the window passes
        conn.execute(
            text("UPDATE palisade.rate_limit_counters SET window_start = now() - interval '1 h'")
        )
    assert login(client, "victim@example.com").status_code == 200


def test_old_windows_are_pruned(
    limited_app: FastAPI, client: TestClient, migrator_engine: Engine
) -> None:
    with migrator_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO palisade.rate_limit_counters VALUES "
                "('login.ip:stale', now() - interval '2 hours', 5)"
            )
        )
    login(client, "someone@example.com", "wrong password!")  # starts a new window: prunes
    with migrator_engine.connect() as conn:
        left = conn.execute(
            text("SELECT count(*) FROM palisade.rate_limit_counters WHERE bucket LIKE '%stale'")
        ).scalar_one()
    assert left == 0


# --- MFA and refresh -------------------------------------------------------------------------


def test_mfa_guessing_from_one_address_is_throttled(
    limited_app: FastAPI, client: TestClient
) -> None:
    statuses = []
    for i in range(3):  # spread across accounts so the per-account lockout does not fire first
        create_mfa_user(limited_app, f"mfa{i}@example.com")
        challenge = login(client, f"mfa{i}@example.com").json()["challenge_token"]
        for _ in range(2):
            statuses.append(
                client.post(
                    "/api/v1/auth/mfa/verify",
                    json={"challenge_token": challenge, "code": "000000"},
                ).status_code
            )
    assert statuses == [401] * 5 + [429]


def test_refresh_failures_are_throttled_without_dropping_the_cookie(
    limited_app: FastAPI, client: TestClient
) -> None:
    # An attacker guessing refresh tokens presents one on every attempt.
    guess = {"Cookie": "__Host-palisade_refresh=not-a-real-token"}
    for _ in range(5):
        response = client.post("/api/v1/auth/refresh", headers=guess)
        assert response.status_code == 401
        assert "Max-Age=0" in response.headers["set-cookie"]
    throttled = client.post("/api/v1/auth/refresh", headers=guess)
    assert throttled.status_code == 429
    assert "set-cookie" not in throttled.headers  # a throttled refresh is not a signed-out one


# --- Authenticated API -----------------------------------------------------------------------


def test_each_user_has_a_request_budget(limited_app: FastAPI, client: TestClient) -> None:
    user, secret = create_mfa_user(limited_app, "busy@example.com")
    token = mfa_login(client, "busy@example.com", secret)
    statuses = [client.get("/api/v1/auth/me", headers=bearer(token)).status_code for _ in range(13)]
    assert statuses == [200] * 10 + [429] * 3

    # Another user is unaffected, and the refusal was audited once, in the user's own tenant.
    other = create_user(limited_app, "calm@example.com", mfa_enabled=True, mfa_secret=b"x")
    assert (
        client.get("/api/v1/auth/me", headers=bearer(session_token(limited_app, other))).status_code
        == 200
    )
    entries = _rate_audits(limited_app)
    assert [(e.resource_id, e.actor_id) for e in entries] == [("api.user", user.id)]


def test_health_probes_are_never_limited(limited_app: FastAPI, client: TestClient) -> None:
    assert {client.get("/api/v1/health").status_code for _ in range(30)} == {200}


# --- Configuration ---------------------------------------------------------------------------


def test_every_rule_reads_an_integer_setting() -> None:
    settings = make_settings()
    limiter = RateLimiter(engine=None, settings=settings)  # type: ignore[arg-type]
    for rule in RULES:
        assert rule.limit_setting in Settings.model_fields
        assert limiter.limit(rule) >= 1
    assert len({rule.name for rule in RULES}) == len(RULES)


@pytest.mark.parametrize("field", sorted(LIMITS))
def test_limits_cannot_be_switched_off(field: str) -> None:
    with pytest.raises(ValueError, match=field):
        make_settings(**{field: 0})


def test_buckets_differ_between_deployments() -> None:
    one = RateLimiter(engine=None, settings=make_settings())  # type: ignore[arg-type]
    two = RateLimiter(
        engine=None,  # type: ignore[arg-type]
        settings=make_settings(jwt_signing_key="another-deployment-key-" + "x" * 40),
    )
    assert one.bucket(RULES[0], "203.0.113.7") != two.bucket(RULES[0], "203.0.113.7")
    assert one.bucket(RULES[0], "203.0.113.7") == one.bucket(RULES[0], "203.0.113.7")


def test_refreshing_without_a_cookie_never_counts(limited_app: FastAPI, client: TestClient) -> None:
    """A signed-out browser loading the sign-in page tries a refresh with no cookie at all."""
    statuses = {client.post("/api/v1/auth/refresh").status_code for _ in range(12)}
    assert statuses == {401}

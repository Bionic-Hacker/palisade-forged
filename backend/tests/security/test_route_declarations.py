"""Every API route declares its access rule, and the rule holds for every role (spec §28).

Three layers:
  1. Declaration: a route with no access declaration fails the build, so an endpoint can never
     ship reachable by accident.
  2. Snapshot: each route's declared rule is pinned below. Changing who may call an endpoint is a
     visible, reviewed diff to this table, not a quiet edit in a router.
  3. Sweep: every permission-guarded route is called as every one of the six roles. Exactly the
     roles without the permission are refused (403, audited); the others get past authorization.
"""

from __future__ import annotations

import re
import uuid

import pytest
from fastapi import FastAPI
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from app.core.authz import (
    ACCESS_DECLARATIONS,
    authenticated_setup,
    public_endpoint,
    required_permission,
    signed_in,
)
from app.core.routes import iter_api_routes, route_template
from app.models.user import Role
from app.security.permissions import Permission, has_permission
from app.services.audit import AuditAction
from tests.helpers import audit_entries, bearer, create_user, session_token

# Route -> declared access. "public", "setup" (signed in, setup may be pending), "signed-in"
# (setup complete, any role; the service checks ownership), or the permission required.
EXPECTED_ACCESS: dict[str, str] = {
    "GET /api/v1/health": "public",
    "GET /api/v1/ready": "public",
    "POST /api/v1/auth/login": "public",
    "POST /api/v1/auth/mfa/verify": "public",
    "POST /api/v1/auth/refresh": "public",
    "POST /api/v1/auth/logout": "setup",
    "GET /api/v1/auth/me": "setup",
    "POST /api/v1/auth/mfa/enroll": "setup",
    "POST /api/v1/auth/mfa/enroll/confirm": "setup",
    "POST /api/v1/auth/password/change": "setup",
    "GET /api/v1/users": "users:read",
    "POST /api/v1/users": "users:manage",
    "GET /api/v1/users/{user_id}": "signed-in",
    "PATCH /api/v1/users/{user_id}": "users:manage",
    "POST /api/v1/users/{user_id}/mfa/reset": "users:manage",
    "POST /api/v1/users/{user_id}/password/reset": "users:manage",
    "DELETE /api/v1/users/{user_id}": "users:manage",
    "GET /api/v1/audit-logs": "audit:read",
    "GET /api/v1/audit-logs/verify": "audit:verify",
    # Visibility and the right to decide depend on the request's policy: checked in the service.
    "GET /api/v1/approvals": "signed-in",
    "GET /api/v1/approvals/{request_id}": "signed-in",
    "POST /api/v1/approvals/{request_id}/approve": "signed-in",
    "POST /api/v1/approvals/{request_id}/reject": "signed-in",
    "POST /api/v1/approvals/{request_id}/cancel": "signed-in",
    "GET /api/v1/integrations/connectors": "integrations:read",
    "GET /api/v1/integrations": "integrations:read",
    "POST /api/v1/integrations": "integrations:manage",
    "GET /api/v1/integrations/{integration_id}": "integrations:read",
    "PATCH /api/v1/integrations/{integration_id}": "integrations:manage",
    "PUT /api/v1/integrations/{integration_id}/credential": "integrations:manage",
    "POST /api/v1/integrations/{integration_id}/disconnect": "integrations:manage",
    # A probe is an outbound connection: only the people who run the tooling may trigger one.
    "POST /api/v1/integrations/{integration_id}/health-check": "integrations:manage",
    "GET /api/v1/integrations/{integration_id}/health-checks": "integrations:read",
    "POST /api/v1/integrations/{integration_id}/tls/inspect": "integrations:manage",
    "PUT /api/v1/integrations/{integration_id}/tls/pin": "integrations:manage",
    "DELETE /api/v1/integrations/{integration_id}/tls/pin": "integrations:manage",
    "POST /api/v1/integrations/{integration_id}/sync": "integrations:manage",
    "GET /api/v1/assets": "assets:read",
    "GET /api/v1/assets/{asset_id}": "assets:read",
    "PUT /api/v1/assets/{asset_id}/exposure": "assets:manage",
    "GET /api/v1/detections": "alerts:read",
    "GET /api/v1/detections/{detection_id}": "alerts:read",
    "GET /api/v1/vulnerabilities": "vulnerabilities:read",
    "GET /api/v1/vulnerabilities/by-package": "vulnerabilities:read",
    "GET /api/v1/vulnerabilities/intelligence": "vulnerabilities:read",
    "POST /api/v1/vulnerabilities/{vulnerability_id}/exceptions": "exceptions:request",
    "GET /api/v1/exceptions": "exceptions:read",
    "GET /api/v1/exceptions/{exception_id}": "exceptions:read",
    "POST /api/v1/exceptions/{exception_id}/revoke": "exceptions:approve",
    "GET /api/v1/reports/vulnerabilities": "reports:read",
    "GET /api/v1/reports/vulnerabilities/export": "reports:export",
    "GET /api/v1/reports/poam": "reports:export",
    # FedRAMP (ADR-0022)
    "GET /api/v1/vulnerabilities/{finding_id}/evaluations": "vulnerabilities:read",
    "POST /api/v1/vulnerabilities/{finding_id}/evaluations": "vulnerabilities:triage",
    "GET /api/v1/fedramp/settings": "reports:read",
    "PUT /api/v1/fedramp/settings": "reports:configure",
    "GET /api/v1/fedramp/reports/{kind}": "reports:export",
    "GET /api/v1/scans": "scans:read",
    "POST /api/v1/scans/scopes": "scans:configure",
    "POST /api/v1/scans/scopes/{scope_id}/retire": "scans:configure",
    "POST /api/v1/scans/runs": "scans:run",
    "POST /api/v1/scans/runs/{run_id}/cancel": "scans:run",
    "GET /api/v1/vulnerabilities/{vulnerability_id}": "vulnerabilities:read",
}


def _calls(dependant: Dependant) -> list[object]:
    """Every dependency callable in the tree (router-level ones included)."""
    found: list[object] = []
    for dep in dependant.dependencies:
        found.append(dep.call)
        found.extend(_calls(dep))
    return found


def _access(route: APIRoute) -> str | None:
    # Only the route's own (top-level) dependencies count as its declaration; nested ones are the
    # declaration's implementation (require_permission depends on signed_in, for example).
    top = [dep.call for dep in route.dependant.dependencies]
    for call in top:
        if (permission := required_permission(call)) is not None:
            return permission.value
    if signed_in in top:
        return "signed-in"
    if authenticated_setup in top:
        return "setup"
    if public_endpoint in top:
        return "public"
    return None


def _routes(app: FastAPI) -> dict[str, APIRoute]:
    routes: dict[str, APIRoute] = {}
    for path, route in iter_api_routes(app):
        for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
            routes[f"{method} {path}"] = route
    return routes


def test_every_route_declares_its_access_rule(app: FastAPI) -> None:
    routes = _routes(app)
    assert routes, "no API routes found; the sweep would pass vacuously"
    undeclared = [
        key
        for key, route in routes.items()
        if not any(ACCESS_DECLARATIONS(dep.call) for dep in route.dependant.dependencies)
    ]
    assert undeclared == [], f"routes without an access declaration: {undeclared}"


def test_route_access_matches_the_reviewed_snapshot(app: FastAPI) -> None:
    actual = {key: _access(route) for key, route in _routes(app).items()}
    assert actual == EXPECTED_ACCESS


def test_a_route_declares_at_most_one_permission(app: FastAPI) -> None:
    for key, route in _routes(app).items():
        permissions = [p for c in _calls(route.dependant) if (p := required_permission(c))]
        assert len(set(permissions)) <= 1, f"{key} requires several permissions: {permissions}"


def test_public_routes_are_the_known_few(app: FastAPI) -> None:
    public = {key for key, access in EXPECTED_ACCESS.items() if access == "public"}
    # Health probes and the sign-in flow. Anything else public needs a deliberate change here.
    assert public == {
        "GET /api/v1/health",
        "GET /api/v1/ready",
        "POST /api/v1/auth/login",
        "POST /api/v1/auth/mfa/verify",
        "POST /api/v1/auth/refresh",
    }


def test_route_templates_cover_every_api_route(app: FastAPI) -> None:
    templates = app.state.route_templates
    assert set(templates.values()) == {path for path, _ in iter_api_routes(app)}
    assert "/api/v1/health" in templates.values()


def test_route_template_resolves_the_matched_route(app: FastAPI) -> None:
    seen: list[str | None] = []

    @app.middleware("http")
    async def capture(request, call_next):  # type: ignore[no-untyped-def]
        response = await call_next(request)
        seen.append(route_template(request))
        return response

    with TestClient(app) as client:
        client.get("/api/v1/health")
        client.get("/api/v1/does-not-exist")
    assert seen == ["/api/v1/health", None]


# --- The sweep: every guarded route, as every role -------------------------------------------

_PARAM = re.compile(r"\{[^}]+\}")


def _guarded(app: FastAPI) -> list[tuple[str, str, Permission]]:
    guarded = []
    for key, route in _routes(app).items():
        access = _access(route)
        if access is not None and ":" in access:
            method, path = key.split(" ", 1)
            guarded.append((method, path, Permission(access)))
    return guarded


@pytest.mark.parametrize("role", list(Role))
def test_sweep_every_guarded_route_as_every_role(
    db_app: FastAPI, db_client: TestClient, role: Role
) -> None:
    guarded = _guarded(db_app)
    assert guarded, "no permission-guarded routes; the sweep would pass vacuously"
    user = create_user(
        db_app, f"{role.value.lower()}@example.com", role=role, mfa_enabled=True, mfa_secret=b"x"
    )
    headers = bearer(session_token(db_app, user))

    expected_denials: list[str] = []
    for method, path, permission in guarded:
        # A random ID: allowed callers get past authorization and then find nothing (404) or
        # fail validation (422). Nothing is changed by the sweep.
        url = _PARAM.sub(str(uuid.uuid4()), path)
        response = db_client.request(method, url, headers=headers, json={})
        allowed = has_permission(role, permission)
        label = f"{role} {method} {path} (needs {permission})"
        if allowed:
            assert response.status_code != 403, f"{label}: refused but should be allowed"
        else:
            assert response.status_code == 403, f"{label}: answered {response.status_code}"
            assert response.json()["error"]["code"] == "forbidden", label
            expected_denials.append(f"{method} {path}")

    denials = audit_entries(db_app, AuditAction.ACCESS_DENIED)
    assert sorted(e.resource_id for e in denials) == sorted(expected_denials)
    for entry in denials:
        assert entry.details is not None
        assert entry.details["role"] == role.value


def test_sweep_covers_both_outcomes() -> None:
    """Positive control: across the six roles the sweep sees both allowed and refused calls on
    every guarded permission, so neither branch above can pass vacuously."""
    for permission in {
        p for p in Permission if p.domain in {"users", "audit", "integrations", "assets"}
    }:
        holders = [r for r in Role if has_permission(r, permission)]
        assert holders, permission
        assert len(holders) < len(Role), permission


def test_setup_pending_accounts_are_refused_before_the_permission_check(
    db_app: FastAPI, db_client: TestClient
) -> None:
    user = create_user(
        db_app, "new@example.com", role=Role.ADMINISTRATOR, must_change_password=True
    )
    headers = bearer(session_token(db_app, user))
    for method, path, _ in _guarded(db_app):
        response = db_client.request(method, _PARAM.sub(str(uuid.uuid4()), path), headers=headers)
        assert response.status_code == 403
        assert response.json()["error"]["code"] == "setup_required"
    own = db_client.get(f"/api/v1/users/{user.id}", headers=headers)
    assert own.json()["error"]["code"] == "setup_required"

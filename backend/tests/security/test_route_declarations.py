"""Every API route declares its access rule (Phase 0: deny by default, authorize on the server).

A route with no declaration fails the build, so an endpoint can never ship reachable by accident.
Slice 3 replaces the declaration set with permissions and sweeps every route as every role.
"""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from app.core.authz import ACCESS_DECLARATIONS
from app.core.routes import iter_api_routes, route_template


def _declared(route: APIRoute) -> bool:
    calls = {dep.call for dep in route.dependant.dependencies}
    return bool(calls & ACCESS_DECLARATIONS)


def test_every_route_declares_its_access_rule(app: FastAPI) -> None:
    routes = list(iter_api_routes(app))
    assert routes, "no API routes found; the sweep would pass vacuously"
    undeclared = [path for path, route in routes if not _declared(route)]
    assert undeclared == [], f"routes without an access declaration: {undeclared}"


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

"""Full route templates for matched requests.

FastAPI keeps included routers nested, so ``app.routes`` does not list API routes directly and
``scope["route"].path`` holds only the path relative to its router. ``iter_route_contexts`` walks
the effective routes with their full paths; logs, audit records and authorization use those
templates ("/api/v1/users/{user_id}"), computed once at start-up here.
"""

from __future__ import annotations

from collections.abc import Iterator

from fastapi import FastAPI, Request
from fastapi.routing import APIRoute, iter_route_contexts


def iter_api_routes(app: FastAPI) -> Iterator[tuple[str, APIRoute]]:
    """Every effective APIRoute with its full path template."""
    for ctx in iter_route_contexts(app.routes):
        if isinstance(ctx.route, APIRoute) and ctx.path is not None:
            yield ctx.path, ctx.route


def build_route_templates(app: FastAPI) -> dict[int, str]:
    return {id(route): path for path, route in iter_api_routes(app)}


def route_template(request: Request) -> str | None:
    """Full path template of the matched route, or None if no route matched."""
    route = request.scope.get("route")
    templates: dict[int, str] = getattr(request.app.state, "route_templates", {})
    return templates.get(id(route)) if route is not None else None

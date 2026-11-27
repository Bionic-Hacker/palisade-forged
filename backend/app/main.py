"""Palisade Forged API application factory.

Run with: ``uvicorn --factory app.main:create_app`` (see Dockerfile).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.v1.router import api_v1
from app.core.client_ip import ClientIpMiddleware
from app.core.config import Settings, get_settings
from app.core.errors import register_error_handlers
from app.core.logging import configure_logging
from app.core.middleware import HostCheckMiddleware, SecurityMiddleware
from app.core.routes import build_route_templates
from app.db.session import build_engine, build_session_factory
from app.security.mfa import MfaService
from app.security.passwords import PasswordHasher
from app.security.rate_limit import RateLimiter
from app.security.secrets import SecretBox
from app.security.tokens import TokenService


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level.value)

    # The engine is lazy: no connection is opened until the first query.
    engine = build_engine(settings)

    @asynccontextmanager
    async def lifespan(_application: FastAPI) -> AsyncIterator[None]:
        yield
        engine.dispose()

    docs = settings.enable_api_docs
    app = FastAPI(
        title="Palisade Forged API",
        version=settings.app_version,
        docs_url="/api/docs" if docs else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if docs else None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = build_session_factory(engine)
    # Security services hold key material; constructing them fails closed if keys are missing.
    app.state.tokens = TokenService(settings)
    app.state.hasher = PasswordHasher(settings)
    app.state.mfa = MfaService(settings)
    app.state.secret_box = SecretBox(settings)
    app.state.rate_limiter = RateLimiter(engine, settings)

    # Order matters: the last added middleware runs first. SecurityMiddleware wraps the Host
    # check so every response, including Host rejections and errors, gets security headers and a
    # correlation ID. ClientIpMiddleware is outermost so logs and audit agree on the client IP.
    app.add_middleware(HostCheckMiddleware, allowed_hosts=settings.trusted_hosts)
    app.add_middleware(SecurityMiddleware)
    app.add_middleware(ClientIpMiddleware, trusted_proxy_cidrs=settings.trusted_proxy_cidrs)

    register_error_handlers(app)
    app.include_router(api_v1)
    app.state.route_templates = build_route_templates(app)
    return app

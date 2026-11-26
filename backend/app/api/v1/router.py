"""Version 1 API. Every route declares its access rule (see test_route_declarations.py)."""

from fastapi import APIRouter

from app.api.v1 import health

api_v1 = APIRouter(prefix="/api/v1")
api_v1.include_router(health.router)

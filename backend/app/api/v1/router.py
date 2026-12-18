"""Version 1 API. Every route declares its access rule (see test_route_declarations.py)."""

from fastapi import APIRouter

from app.api.v1 import (
    approvals,
    assets,
    audit_logs,
    auth,
    detections,
    exceptions,
    fedramp,
    health,
    integrations,
    reports,
    scans,
    users,
    vulnerabilities,
)

api_v1 = APIRouter(prefix="/api/v1")
api_v1.include_router(health.router)
api_v1.include_router(auth.router)
api_v1.include_router(users.router)
api_v1.include_router(audit_logs.router)
api_v1.include_router(approvals.router)
api_v1.include_router(integrations.router)
api_v1.include_router(assets.router)
api_v1.include_router(detections.router)
api_v1.include_router(vulnerabilities.router)
api_v1.include_router(exceptions.router)
api_v1.include_router(reports.router)
api_v1.include_router(fedramp.router)
api_v1.include_router(scans.router)

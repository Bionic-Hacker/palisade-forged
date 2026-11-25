"""Import point for every ORM model, so Alembic and tests see the complete metadata."""

from app.models.ai import AiAnalysis, AiProposal
from app.models.api_metrics import ApiEndpointStat
from app.models.application import Application
from app.models.audit import AuditLog
from app.models.governance import (
    Control,
    ModelElement,
    Requirement,
    RequirementThreat,
    Threat,
    ThreatControl,
    ThreatModel,
)
from app.models.incident import Incident, IncidentTimelineEntry
from app.models.integration import ConnectionTest, IntegrationState
from app.models.posture import PostureSnapshot
from app.models.rate_limit import RateLimitBucket
from app.models.risk_governance import ChangeRequest, SecurityException
from app.models.security_event import SecurityEvent
from app.models.session import AuthSession, MfaRecoveryCode, RefreshToken
from app.models.simulation import SimulatedWafRule, SimulationRun
from app.models.user import User
from app.models.vulnerability import RiskAcceptance, Sbom, ScanRun, Vulnerability

__all__ = [
    "AiAnalysis",
    "AiProposal",
    "ApiEndpointStat",
    "Application",
    "AuditLog",
    "AuthSession",
    "ChangeRequest",
    "ConnectionTest",
    "Control",
    "Incident",
    "IncidentTimelineEntry",
    "IntegrationState",
    "MfaRecoveryCode",
    "ModelElement",
    "PostureSnapshot",
    "RateLimitBucket",
    "RefreshToken",
    "Requirement",
    "RequirementThreat",
    "RiskAcceptance",
    "Sbom",
    "ScanRun",
    "SecurityEvent",
    "SecurityException",
    "SimulatedWafRule",
    "SimulationRun",
    "Threat",
    "ThreatControl",
    "ThreatModel",
    "User",
    "Vulnerability",
]

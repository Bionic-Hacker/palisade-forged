"""Model registry: importing this module registers every table on ``Base.metadata``.

Alembic's environment and the test fixtures import it. Each slice adds its model modules here.
"""

from app.db.base import Base
from app.models import (  # noqa: F401  (registers the tables)
    approval,
    asset,
    audit,
    audit_export,
    detection,
    fedramp,
    finding,
    integration,
    intel,
    rate_limit,
    risk_exception,
    scan,
    session,
    tenant,
    user,
)

__all__ = ["Base"]

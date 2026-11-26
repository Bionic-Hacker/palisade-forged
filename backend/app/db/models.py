"""Model registry: importing this module registers every table on ``Base.metadata``.

Alembic's environment and the test fixtures import it. Each slice adds its model modules here.
"""

from app.db.base import Base
from app.models import audit, session, tenant, user  # noqa: F401  (registers the tables)

__all__ = ["Base"]

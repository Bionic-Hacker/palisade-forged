"""Model registry: importing this module registers every table on ``Base.metadata``.

Alembic's environment and the test fixtures import it. Slice 1 has no tables yet; each later
slice adds its model modules to the imports below.
"""

from app.db.base import Base

__all__ = ["Base"]

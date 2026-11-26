"""Authorization declarations.

Every route must declare its access rule. In Slice 1 only ``public_endpoint`` exists (the health
probes); Slice 3 adds ``require_permission(...)`` and the six roles. A test walks the route table
and fails the build if any route declares nothing (tests/security/test_route_declarations.py), so
an undeclared route can never ship.
"""

from __future__ import annotations


def public_endpoint() -> None:
    """Marks a route as intentionally reachable without a session."""
    return None


# Dependencies that count as an access declaration. Slice 3 extends this set.
ACCESS_DECLARATIONS: frozenset[object] = frozenset({public_endpoint})

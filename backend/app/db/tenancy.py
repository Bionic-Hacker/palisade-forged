"""Binding a database session to a tenant for row-level security (ADR-0003).

Every tenant-scoped table has a policy that admits only rows whose ``tenant_id`` equals
``palisade.current_tenant()``, which reads the transaction-local setting ``palisade.tenant_id``.

- ``bind_tenant`` records the tenant on the session and sets it in the current transaction.
- An ``after_begin`` hook sets it again at the start of every later transaction, so services that
  commit mid-request (an audit record with the change it describes) never run a transaction
  without it.
- The setting is transaction-local (``set_config(..., true)``): it ends with each transaction, so
  a pooled connection can never carry one request's tenant into the next request.
- With no tenant bound, every policy is false and queries return nothing (fail closed).

Row-level security is the backstop, not the only check: services still scope their queries, and
the policy guarantees a query that forgets to do so cannot read or write another tenant's rows.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Connection, event, text
from sqlalchemy.orm import Session, SessionTransaction

TENANT_SETTING = "palisade.tenant_id"
_SET = text("SELECT set_config(:setting, :tenant, true)")
_INFO_KEY = "tenant_id"


def _apply(target: Session | Connection, tenant_id: uuid.UUID | None) -> None:
    target.execute(_SET, {"setting": TENANT_SETTING, "tenant": str(tenant_id) if tenant_id else ""})


def bind_tenant(db: Session, tenant_id: uuid.UUID) -> None:
    """Confine this session to one tenant, now and for every later transaction."""
    db.info[_INFO_KEY] = tenant_id
    _apply(db, tenant_id)


def bound_tenant(db: Session) -> uuid.UUID | None:
    tenant: uuid.UUID | None = db.info.get(_INFO_KEY)
    return tenant


@contextmanager
def tenant_scope(db: Session, tenant_id: uuid.UUID) -> Iterator[None]:
    """Temporarily act within another tenant (used to append an audit record to the platform
    tenant's chain). Restores the previous binding afterwards, in the same transaction."""
    previous = bound_tenant(db)
    bind_tenant(db, tenant_id)
    try:
        yield
    finally:
        db.info[_INFO_KEY] = previous
        _apply(db, previous)


@event.listens_for(Session, "after_begin")
def _rebind_on_begin(
    session: Session, _transaction: SessionTransaction, connection: Connection
) -> None:
    tenant = bound_tenant(session)
    if tenant is not None:
        _apply(connection, tenant)

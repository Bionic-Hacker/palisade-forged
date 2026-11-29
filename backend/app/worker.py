"""The worker: syncs every active integration on a schedule (ADR-0010).

    python -m app.worker            # forever, every PALISADE_SYNC_INTERVAL_SECONDS
    python -m app.worker --once     # one pass, then exit (tests, cron, troubleshooting)
    python -m app.worker --healthy  # exit 0 if a run finished recently (the container check)

It runs as its own container from the API image, with the same least-privilege database role
and the same rules for reaching tools: each tenant is synced inside that tenant's row-level
security scope, through app.services.integrations.IntegrationService, exactly as a person
pressing "Sync" would. Only the actor differs: the audit log names it "scheduler", and a run that
changed nothing is not audited (the integration's last-synced time still moves), so the log
records events rather than a heartbeat.

One worker syncs at a time: a PostgreSQL advisory lock is held for the whole run, so starting a
second worker by mistake cannot sync the same integration twice at once.
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import DbRole, Settings, get_settings
from app.core.errors import ApiError
from app.core.logging import configure_logging
from app.db.session import build_engine, build_session_factory
from app.db.tenancy import bind_tenant
from app.integrations.catalog import CONNECTORS
from app.models.integration import Integration, IntegrationStatus
from app.models.tenant import Tenant
from app.security.secrets import SecretBox
from app.services.audit import SYSTEM_CONTEXT
from app.services.integrations import SCHEDULER, IntegrationService

log = logging.getLogger("palisade.worker")

# An arbitrary, fixed key: "one worker syncing at a time" across every process and container.
_LOCK_KEY = 7_142_026_501
HEARTBEAT = Path(tempfile.gettempdir()) / "palisade-worker-heartbeat"
SYNCING = sorted(k for k, c in CONNECTORS.items() if c.syncs_assets or c.syncs_alerts)


@dataclass
class RunResult:
    synced: int = 0
    failed: int = 0
    skipped_locked: bool = False


def _tenants(factory: sessionmaker[Session]) -> list[uuid.UUID]:
    with factory() as db:
        return list(db.scalars(select(Tenant.id).order_by(Tenant.slug)))


def _sync_tenant(
    factory: sessionmaker[Session], settings: Settings, box: SecretBox, tenant_id: uuid.UUID
) -> RunResult:
    result = RunResult()
    with factory() as db:
        bind_tenant(db, tenant_id)
        # Assets before alerts, so a new host's first alerts can link to it.
        ids = [
            row.id
            for row in db.execute(
                select(Integration.id, Integration.connector)
                .where(
                    Integration.status == IntegrationStatus.ACTIVE,
                    Integration.connector.in_(SYNCING),
                )
                .order_by(Integration.connector != "wazuh", Integration.created_at)
            )
        ]
        service = IntegrationService(db=db, settings=settings, ctx=SYSTEM_CONTEXT, box=box)
        for integration_id in ids:
            try:
                out = service.sync(SCHEDULER, integration_id, scheduled=True)
                result.synced += 1
                log.info(
                    "synced",
                    extra={"integration_id": str(integration_id), "detail": out.detail},
                )
            except ApiError as exc:
                # Already recorded on the integration and in the audit log by the service.
                db.rollback()
                result.failed += 1
                log.warning(
                    "sync failed",
                    extra={"integration_id": str(integration_id), "reason": exc.message},
                )
            except Exception:  # one integration's bug must not stop the others
                db.rollback()
                result.failed += 1
                log.exception("sync crashed", extra={"integration_id": str(integration_id)})
    return result


def run_once(
    engine: Engine, factory: sessionmaker[Session], settings: Settings, box: SecretBox
) -> RunResult:
    total = RunResult()
    # The advisory lock belongs to one database connection: hold that connection, outside any
    # transaction (the app role's idle-in-transaction timeout would end it), for the whole run.
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as lock_conn:
        if not lock_conn.scalar(text("SELECT pg_try_advisory_lock(:k)"), {"k": _LOCK_KEY}):
            log.info("another worker is syncing; skipping this run")
            total.skipped_locked = True
            return total
        try:
            for tenant_id in _tenants(factory):
                part = _sync_tenant(factory, settings, box, tenant_id)
                total.synced += part.synced
                total.failed += part.failed
        finally:
            lock_conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": _LOCK_KEY})
    return total


def healthy() -> bool:
    """A run finished within two intervals (plus a minute for a slow one)."""
    interval = int(os.environ.get("PALISADE_SYNC_INTERVAL_SECONDS", "300"))
    try:
        return time.time() - HEARTBEAT.stat().st_mtime < interval * 2 + 60
    except OSError:
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.worker", description=__doc__)
    parser.add_argument("--once", action="store_true", help="one pass, then exit")
    parser.add_argument("--healthy", action="store_true", help="was there a recent run?")
    args = parser.parse_args(argv)
    if args.healthy:
        return 0 if healthy() else 1

    settings = get_settings()
    configure_logging(settings.log_level.value)
    engine = build_engine(settings, DbRole.APP)
    factory = build_session_factory(engine)
    box = SecretBox(settings)

    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    log.info("worker started", extra={"interval_seconds": settings.sync_interval_seconds})
    try:
        while True:
            result = run_once(engine, factory, settings, box)
            log.info("run finished", extra={"synced": result.synced, "failed": result.failed})
            if args.once or stop.wait(settings.sync_interval_seconds):
                break
    finally:
        engine.dispose()
    log.info("worker stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

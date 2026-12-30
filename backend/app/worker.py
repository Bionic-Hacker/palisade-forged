"""The worker: syncs every active integration on a schedule (ADR-0010).

    python -m app.worker            # forever, every PALISADE_SYNC_INTERVAL_SECONDS
    python -m app.worker --once     # one pass, then exit (tests, cron, troubleshooting)
    python -m app.worker --healthy  # exit 0 if a run finished recently (the container check)

Before each sync it runs the tenant's scans (ADR-0023): it queues each scope's regular scans,
starts queued scans when their scope's hours open, and follows running ones, signing in to
Greenbone with the scan-only login that only the worker can open.

Once a day it refreshes public CVE intelligence (CISA KEV, CISA Vulnrichment, FIRST EPSS) and
works out every tenant's remediation deadlines again (ADR-0013).

It also appends the audit log to a JSON-lines file for a SIEM to collect, every 30 seconds
(PALISADE_AUDIT_EXPORT_DIR; ADR-0011), and walks every tenant's whole audit chain once an hour so a
change to an old record is caught too.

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
from app.security.secrets import CredentialError, ScanBox, SecretBox
from app.services.audit import SYSTEM_CONTEXT, verify_chain
from app.services.audit_export import AuditExporter
from app.services.integrations import SCHEDULER, IntegrationService
from app.services.intel import IntelRun, IntelService
from app.services.scans import ScanService

log = logging.getLogger("palisade.worker")

# An arbitrary, fixed key: "one worker syncing at a time" across every process and container.
_LOCK_KEY = 7_142_026_501
_EXPORT_LOCK_KEY = 7_142_026_502
_INTEL_LOCK_KEY = 7_142_026_503
INTEL_RETRY_SECONDS = 3600  # after a failed refresh, try again within the hour
TICK_SECONDS = 30  # how often the audit export runs; syncs run every sync interval
HEARTBEAT = Path(tempfile.gettempdir()) / "palisade-worker-heartbeat"
SYNCING = sorted(
    k for k, c in CONNECTORS.items() if c.syncs_assets or c.syncs_alerts or c.syncs_scan_results
)


@dataclass
class RunResult:
    synced: int = 0
    failed: int = 0
    skipped_locked: bool = False


def _tenants(factory: sessionmaker[Session]) -> list[uuid.UUID]:
    return [tenant_id for tenant_id, _ in _tenant_slugs(factory)]


def _tenant_slugs(factory: sessionmaker[Session]) -> list[tuple[uuid.UUID, str]]:
    with factory() as db:
        return [
            (r.id, r.slug) for r in db.execute(select(Tenant.id, Tenant.slug).order_by(Tenant.slug))
        ]


@dataclass
class ExportRun:
    written: int = 0
    broken_tenants: int = 0
    verified: bool = False


def export_audit(
    engine: Engine,
    factory: sessionmaker[Session],
    exporter: AuditExporter,
    *,
    verify: bool = False,
) -> ExportRun:
    """Append every tenant's new audit records to the SIEM export (ADR-0011). With ``verify``,
    first walk each tenant's whole chain, so a change to a record exported long ago is caught."""
    run = ExportRun(verified=verify)
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as lock_conn:
        if not lock_conn.scalar(text("SELECT pg_try_advisory_lock(:k)"), {"k": _EXPORT_LOCK_KEY}):
            return run
        try:
            for tenant_id, slug in _tenant_slugs(factory):
                with factory() as db:
                    bind_tenant(db, tenant_id)
                    if verify:
                        check = verify_chain(db, tenant_id)
                        db.commit()
                        if not check.intact and check.first_break_seq is not None:
                            exporter.report_broken(
                                db,
                                tenant_id,
                                slug,
                                check.first_break_seq,
                                check.problem or "broken",
                            )
                    result = exporter.export_tenant(db, tenant_id, slug)
                    run.written += result.written
                    run.broken_tenants += int(result.broken)
                    if result.broken:
                        log.error("audit chain broken: export stopped", extra={"tenant": slug})
        finally:
            lock_conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": _EXPORT_LOCK_KEY})
    return run


def scan_box(settings: Settings) -> ScanBox | None:
    """The key that opens Greenbone's scan-only login, if this worker was given it."""
    try:
        return ScanBox(settings)
    except CredentialError:
        return None


def _scan_tenant(db: Session, settings: Settings, box: SecretBox, scans: ScanBox | None) -> None:
    """Scans first, so a scan that finished is read by this same pass's sync."""
    try:
        done = ScanService(db=db, settings=settings, ctx=SYSTEM_CONTEXT).tick(box, scans)
        if done.started or done.finished or done.stopped or done.failed or done.queued:
            log.info(
                "scans",
                extra={
                    "queued": done.queued,
                    "started": done.started,
                    "finished": done.finished,
                    "stopped": done.stopped,
                    "failed": done.failed,
                },
            )
    except Exception:  # a scan's bug must not stop the syncs
        db.rollback()
        log.exception("scans crashed")


def _sync_tenant(
    factory: sessionmaker[Session], settings: Settings, box: SecretBox, tenant_id: uuid.UUID
) -> RunResult:
    result = RunResult()
    with factory() as db:
        bind_tenant(db, tenant_id)
        _scan_tenant(db, settings, box, scan_box(settings))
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


def refresh_intel(
    engine: Engine, factory: sessionmaker[Session], settings: Settings
) -> IntelRun | None:
    """One intelligence refresh, then every tenant's deadlines. With the feeds off, only the
    deadlines (an exposure or a new finding may still have changed them). None: another worker
    holds the lock."""
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as lock_conn:
        if not lock_conn.scalar(text("SELECT pg_try_advisory_lock(:k)"), {"k": _INTEL_LOCK_KEY}):
            return None
        try:
            service = IntelService(factory, settings)
            if settings.intel_feeds_enabled:
                return service.refresh()
            run = IntelRun(kev="off", vulnrichment="off", epss="off")
            run.deadlines_changed = service.recompute_all()
            return run
        finally:
            lock_conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": _INTEL_LOCK_KEY})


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

    exporter = (
        AuditExporter(settings.audit_export_dir) if settings.audit_export_dir is not None else None
    )
    log.info(
        "worker started",
        extra={
            "interval_seconds": settings.sync_interval_seconds,
            "audit_export": str(settings.audit_export_dir or "off"),
        },
    )
    next_sync = next_verify = next_intel = 0.0
    try:
        while True:
            now = time.monotonic()
            if exporter is not None:
                verify = now >= next_verify
                exported = export_audit(engine, factory, exporter, verify=verify)
                if verify:
                    next_verify = now + settings.audit_verify_interval_seconds
                if exported.written:
                    log.info("audit exported", extra={"records": exported.written})
            if now >= next_sync:
                result = run_once(engine, factory, settings, box)
                log.info("run finished", extra={"synced": result.synced, "failed": result.failed})
                next_sync = now + settings.sync_interval_seconds
            if now >= next_intel:
                # Each feed keeps its own schedule (intel_refresh_hours); this only decides how
                # often to look. A failure is retried within the hour.
                intel = refresh_intel(engine, factory, settings)
                if intel is not None:
                    log.info("intelligence", extra={"summary": intel.summary()})
                    next_intel = now + (
                        INTEL_RETRY_SECONDS
                        if intel.failed
                        else min(INTEL_RETRY_SECONDS, settings.intel_refresh_hours * 3600)
                    )
            HEARTBEAT.touch()
            if args.once or stop.wait(min(TICK_SECONDS, settings.sync_interval_seconds)):
                break
    finally:
        engine.dispose()
    log.info("worker stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

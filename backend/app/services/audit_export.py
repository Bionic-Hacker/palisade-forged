"""Shipping the audit log to a SIEM (ADR-0011).

The worker appends every new audit record to a JSON-lines file, one object per line, tenant by
tenant inside each tenant's row-level security scope. Any collector can ship that file: in the lab
a Wazuh agent tails it, so Wazuh's rules watch Palisade Forged itself, and Wazuh's alerts come
back into Palisade's Detections.

What makes the export trustworthy:

* **Every record is checked as it is exported.** Its link to the previous record and its own hash
  are recomputed; a record that fails is not exported. Instead an ``audit_chain_broken`` event is
  written (once, not on every run) and that tenant's export stops until someone looks: a gap the
  SIEM can see is better than silently shipping a tampered record.
* **Each line carries the record's hash and its predecessor's**, so the SIEM side can check the
  sequence too.
* **At least once.** The file is written and flushed before the cursor moves; a crash in between
  writes some records twice, never skips one.
* Details were redacted when the record was written (app.services.audit), so no secret reaches the
  file. The file is plain text on a volume only the worker writes and the collector reads.
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.clock import utcnow
from app.models.audit import AuditLog
from app.models.audit_export import AuditExport
from app.services.audit import GENESIS_HASH, canonical_payload, compute_record_hash

FILE_NAME = "audit.jsonl"
BATCH = 5000


@dataclass
class ExportResult:
    written: int = 0
    broken: bool = False


def _iso(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


def audit_event(record: AuditLog, tenant_slug: str) -> dict[str, Any]:
    event: dict[str, Any] = {
        "palisade": {
            "event": "audit",
            "tenant": tenant_slug,
            "seq": record.seq,
            "id": str(record.id),
            "occurred_at": _iso(record.occurred_at),
            "action": record.action,
            "result": str(record.result),
            "actor": record.actor_label,
            "actor_id": str(record.actor_id) if record.actor_id else None,
            "source_ip": record.source_ip,
            "resource_type": record.resource_type,
            "resource_id": record.resource_id,
            "correlation_id": record.correlation_id,
            "details": record.details,
            "prev_hash": record.prev_hash,
            "record_hash": record.record_hash,
        }
    }
    if record.source_ip:
        event["srcip"] = record.source_ip  # Wazuh's own field: lets rules group by address
    return event


def broken_event(
    tenant_slug: str, seq: int, reason: str, expected_prev: str, *, found_by: str
) -> dict[str, Any]:
    return {
        "palisade": {
            "event": "audit_chain_broken",
            "tenant": tenant_slug,
            "seq": seq,
            "reason": reason,
            "expected_prev_hash": expected_prev,
            "found_by": found_by,
            "occurred_at": _iso(utcnow()),
        }
    }


class AuditExporter:
    """Appends audit records to ``<directory>/audit.jsonl``, rotating at ``max_bytes``."""

    def __init__(self, directory: Path, *, max_bytes: int = 10 * 1024 * 1024, keep: int = 3):
        self.directory = directory
        self.path = directory / FILE_NAME
        self.max_bytes = max_bytes
        self.keep = keep

    def _rotate_if_needed(self) -> None:
        try:
            if self.path.stat().st_size < self.max_bytes:
                return
        except FileNotFoundError:
            return
        for n in range(self.keep - 1, 0, -1):
            older = self.directory / f"{FILE_NAME}.{n}"
            if older.exists():
                older.replace(self.directory / f"{FILE_NAME}.{n + 1}")
        self.path.replace(self.directory / f"{FILE_NAME}.1")
        stale = self.directory / f"{FILE_NAME}.{self.keep + 1}"
        stale.unlink(missing_ok=True)

    def append(self, events: Iterable[dict[str, Any]]) -> int:
        lines = [
            json.dumps(e, separators=(",", ":"), ensure_ascii=False, default=str) for e in events
        ]
        if not lines:
            return 0
        # The image creates the directory (0750, the worker's); outside a container, make it.
        self.directory.mkdir(mode=0o750, parents=True, exist_ok=True)
        self._rotate_if_needed()
        # 0640: the worker writes, the collector (same volume, read-only) reads.
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        return len(lines)

    def export_tenant(self, db: Session, tenant_id: uuid.UUID, tenant_slug: str) -> ExportResult:
        """Export this tenant's new records. The caller has bound the tenant (RLS)."""
        result = ExportResult()
        cursor = db.get(AuditExport, tenant_id, with_for_update=True)
        if cursor is None:
            cursor = AuditExport(
                tenant_id=tenant_id, last_seq=0, last_hash=GENESIS_HASH, exported_at=utcnow()
            )
            db.add(cursor)
        if cursor.broken_seq is not None:
            db.commit()
            result.broken = True  # stays stopped until someone has looked (runbook)
            return result

        records = db.scalars(
            select(AuditLog)
            .where(AuditLog.tenant_id == tenant_id, AuditLog.seq > cursor.last_seq)
            .order_by(AuditLog.seq)
            .limit(BATCH)
        ).all()
        events: list[dict[str, Any]] = []
        last_seq, last_hash = cursor.last_seq, cursor.last_hash
        for record in records:
            problem = None
            if record.prev_hash != last_hash:
                problem = "broken link to previous"
            elif (
                compute_record_hash(record.prev_hash, canonical_payload(record))
                != record.record_hash
            ):
                problem = "content does not match hash"
            if problem:
                events.append(
                    broken_event(tenant_slug, record.seq, problem, last_hash, found_by="export")
                )
                cursor.broken_seq = record.seq
                result.broken = True
                break
            events.append(audit_event(record, tenant_slug))
            last_seq, last_hash = record.seq, record.record_hash
        written = self.append(events)
        result.written = written - (1 if result.broken else 0)
        cursor.last_seq, cursor.last_hash = last_seq, last_hash
        cursor.exported_at = utcnow()
        db.commit()
        return result

    def report_broken(
        self, db: Session, tenant_id: uuid.UUID, tenant_slug: str, seq: int, reason: str
    ) -> bool:
        """A full verification found the chain broken: raise the alarm once per break."""
        cursor = db.get(AuditExport, tenant_id, with_for_update=True)
        if cursor is None:
            cursor = AuditExport(
                tenant_id=tenant_id, last_seq=0, last_hash=GENESIS_HASH, exported_at=utcnow()
            )
            db.add(cursor)
        if cursor.broken_seq == seq:
            db.commit()
            return False
        self.append([broken_event(tenant_slug, seq, reason, "", found_by="verification")])
        cursor.broken_seq = seq
        db.commit()
        return True

"""FedRAMP's Consolidated Rules for 2026: vulnerability timeframes and ratings (ADR-0022).

Pure rules, no database. Sources, all fedramp.gov, rules dated 2026-06-24:

- VER-EVA-EPA: the Potential Agency Impact N-rating (PAIN), N0 to N5, estimated by the provider.
  FedRAMP's FAQ (Q17, Q18): a severity score can inform it but does not determine it.
- VDR-TFR-PVR: per certification class, the time from evaluation within which a vulnerability
  SHOULD be mitigated to a lower PAIN, by PAIN and by likely exploitable (LEV) and internet-
  reachable (IRV). PAIN 1 and 0 have no timeframe (VDR-TFR-RMN: routine operations).
- VER-TFR-MAV: a vulnerability not fully mitigated or remediated within 192 days of evaluation
  MUST be categorized as accepted.
- VER-TFR-EVU: evaluate within 7 (Class B), 5 (C) or 2 (D) days of detection (SHOULD).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Final

from app.models.fedramp import CertificationClass

PAIN_MEANING: Final = MappingProxyType(
    {
        0: "Exploitation is extremely unlikely to have any adverse effects on agencies",
        1: "Minimal customer effects on one or more agencies",
        2: "Narrow customer effects on one or more agencies",
        3: "A disruptive customer effect on one agency",
        4: "A debilitating effect on one agency, or a disruptive effect on more than one",
        5: "A debilitating customer effect on more than one agency",
    }
)

_H = timedelta(hours=1)
_D = timedelta(days=1)
# (class, PAIN) -> (LEV + IRV, LEV + not IRV, not LEV)
TIMEFRAMES: Final = MappingProxyType(
    {
        (CertificationClass.B, 5): (4 * _D, 8 * _D, 32 * _D),
        (CertificationClass.B, 4): (8 * _D, 32 * _D, 64 * _D),
        (CertificationClass.B, 3): (32 * _D, 64 * _D, 192 * _D),
        (CertificationClass.B, 2): (96 * _D, 160 * _D, 192 * _D),
        (CertificationClass.C, 5): (2 * _D, 4 * _D, 16 * _D),
        (CertificationClass.C, 4): (4 * _D, 8 * _D, 64 * _D),
        (CertificationClass.C, 3): (16 * _D, 32 * _D, 128 * _D),
        (CertificationClass.C, 2): (48 * _D, 128 * _D, 192 * _D),
        (CertificationClass.D, 5): (12 * _H, 1 * _D, 8 * _D),
        (CertificationClass.D, 4): (2 * _D, 8 * _D, 32 * _D),
        (CertificationClass.D, 3): (8 * _D, 16 * _D, 64 * _D),
        (CertificationClass.D, 2): (24 * _D, 96 * _D, 192 * _D),
    }
)
ACCEPT_AFTER: Final = timedelta(days=192)  # VER-TFR-MAV
EVALUATE_WITHIN: Final = MappingProxyType(
    {CertificationClass.B: 7 * _D, CertificationClass.C: 5 * _D, CertificationClass.D: 2 * _D}
)


def timeframe(cls: CertificationClass, pain: int, *, lev: bool, irv: bool) -> timedelta | None:
    """How long from evaluation to bring the rating down. None: no timeframe applies."""
    row = TIMEFRAMES.get((cls, pain))
    if row is None:
        return None
    if not lev:
        return row[2]
    return row[0] if irv else row[1]


def _span(value: timedelta) -> str:
    hours = int(value.total_seconds() // 3600)
    if hours < 24:
        return f"{hours} hours"
    days = hours // 24
    return "1 day" if days == 1 else f"{days} days"


@dataclass(frozen=True)
class Overdue:
    is_overdue: bool
    explanation: str | None


def overdue(
    cls: CertificationClass,
    *,
    pain: int,
    lev: bool,
    irv: bool,
    rated_at: datetime,
    now: datetime,
    next_reduction_at: datetime | None,
) -> Overdue | None:
    """Whether a vulnerability is, or will become, overdue (VER-RPT-VDT item 9).

    The clock runs from the evaluation that set the current rating. A planned reduction later
    than the timeframe means it will become overdue. None: no timeframe applies (PAIN 0 or 1).
    """
    allowed = timeframe(cls, pain, lev=lev, irv=irv)
    if allowed is None:
        return None
    due = rated_at + allowed
    what = (
        f"PAIN-{pain}, {'likely exploitable' if lev else 'not likely exploitable'}"
        + (f", {'internet-reachable' if irv else 'not internet-reachable'}" if lev else "")
        + f": Class {cls.value} allows {_span(allowed)} from evaluation"
        + f" ({rated_at.date().isoformat()}), so the rating should be lower by"
        + f" {due.isoformat(timespec='minutes')}."
    )
    if now > due:
        return Overdue(True, f"Overdue. {what}")
    if next_reduction_at is not None and next_reduction_at > due:
        return Overdue(
            True,
            f"Will become overdue: the next reduction is planned for"
            f" {next_reduction_at.date().isoformat()}. {what}",
        )
    return Overdue(False, None)

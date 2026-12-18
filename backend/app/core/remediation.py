"""Remediation deadlines from CISA BOD 26-04's four questions (ADR-0013).

BOD 26-04 (10 June 2026) replaced BOD 22-01 and BOD 19-02. A deadline no longer follows a CVSS
severity; it follows four yes-or-no facts:

* is the asset publicly exposed (reachable from the internet)?
* is the CVE in CISA's Known Exploited Vulnerabilities catalog?
* is exploitation automatable (CISA Vulnrichment SSVC "Automatable")?
* does exploitation give total or partial control (SSVC "Technical Impact")?

``TABLE`` is the directive's Appendix A, Table 1: all 16 combinations, five outcomes. It is kept
as data, in one place, so it can be checked row by row against the directive, and a test pins
its shape (3 rows of 3 days with forensic triage, 2 of 3 days, 6 of 14 days, 3 of 60 days, 2 to
fix at the next system upgrade).

A fact that is not known is taken as the riskier answer and marked assumed: an asset whose
exposure nobody has set counts as exposed, and a CVE CISA has not scored counts as automatable
with total control. A deadline can then only be too strict for lack of data, never too lenient.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from types import MappingProxyType


class Tier(StrEnum):
    """The five outcomes, most urgent first."""

    TRIAGE_3D = "3d_triage"  # remediate in 3 days, and check the host is not already compromised
    DAYS_3 = "3d"
    DAYS_14 = "14d"
    DAYS_30 = "30d"  # results without a CVE only (ADR-0020)
    DAYS_60 = "60d"
    DAYS_90 = "90d"  # results without a CVE only (ADR-0020)
    UPGRADE = "upgrade"  # fix at the next system upgrade: no deadline

    @property
    def days(self) -> int | None:
        return _DAYS[self]

    @property
    def forensic_triage(self) -> bool:
        return self is Tier.TRIAGE_3D

    @property
    def rank(self) -> int:
        return list(Tier).index(self)

    @property
    def label(self) -> str:
        return _LABELS[self]


_DAYS = {
    Tier.TRIAGE_3D: 3,
    Tier.DAYS_3: 3,
    Tier.DAYS_14: 14,
    Tier.DAYS_30: 30,
    Tier.DAYS_60: 60,
    Tier.DAYS_90: 90,
    Tier.UPGRADE: None,
}
_LABELS = {
    Tier.TRIAGE_3D: "3 days, with forensic triage",
    Tier.DAYS_3: "3 days",
    Tier.DAYS_14: "14 days",
    Tier.DAYS_30: "30 days",
    Tier.DAYS_60: "60 days",
    Tier.DAYS_90: "90 days",
    Tier.UPGRADE: "at the next system upgrade",
}


class Policy(StrEnum):
    """Which rule set a deadline, stamped beside it so a reader can tell why it was given."""

    BOD_26_04 = "bod-26-04"  # a finding with a CVE: the directive's table
    NON_CVE = "adr-0020"  # a scanner result that names no CVE (ADR-0020)


class Exposure(StrEnum):
    UNKNOWN = "unknown"  # nobody has said: counted as exposed
    EXPOSED = "exposed"
    INTERNAL = "internal"


T, F = True, False
# (publicly exposed, in KEV, automatable, total control) -> deadline. BOD 26-04, Appendix A.
TABLE: MappingProxyType[tuple[bool, bool, bool, bool], Tier] = MappingProxyType(
    {
        (T, T, T, T): Tier.TRIAGE_3D,
        (T, T, T, F): Tier.DAYS_3,
        (T, T, F, T): Tier.TRIAGE_3D,
        (T, T, F, F): Tier.DAYS_14,
        (T, F, T, T): Tier.DAYS_3,
        (T, F, T, F): Tier.DAYS_14,
        (T, F, F, T): Tier.DAYS_14,
        (T, F, F, F): Tier.DAYS_60,
        (F, T, T, T): Tier.TRIAGE_3D,
        (F, T, T, F): Tier.DAYS_14,
        (F, T, F, T): Tier.DAYS_14,
        (F, T, F, F): Tier.DAYS_14,
        (F, F, T, T): Tier.DAYS_60,
        (F, F, T, F): Tier.DAYS_60,
        (F, F, F, T): Tier.UPGRADE,
        (F, F, F, F): Tier.UPGRADE,
    }
)


@dataclass(frozen=True)
class Facts:
    """What is known about one finding. None: not known (taken as the riskier answer)."""

    exposure: Exposure
    in_kev: bool
    kev_added: str | None = None  # ISO date, for the explanation
    automatable: bool | None = None
    total_control: bool | None = None


@dataclass(frozen=True)
class Deadline:
    tier: Tier
    due_at: datetime | None  # None: fix at the next system upgrade
    basis: str  # why, in words, with every assumption named
    policy: Policy = Policy.BOD_26_04


def decide(facts: Facts, opened_at: datetime) -> Deadline:
    exposed = facts.exposure is not Exposure.INTERNAL
    automatable = True if facts.automatable is None else facts.automatable
    total = True if facts.total_control is None else facts.total_control
    tier = TABLE[(exposed, facts.in_kev, automatable, total)]
    days = tier.days
    parts = [
        {
            Exposure.EXPOSED: "publicly exposed",
            Exposure.INTERNAL: "internal",
            Exposure.UNKNOWN: "publicly exposed (assumed: exposure not set)",
        }[facts.exposure],
        (f"in KEV since {facts.kev_added}" if facts.kev_added else "in KEV")
        if facts.in_kev
        else "not in KEV",
        "automatable" if automatable else "not automatable",
        "total control" if total else "partial control",
    ]
    if facts.automatable is None:
        parts[2] += " (assumed: not scored by CISA)"
    if facts.total_control is None:
        parts[3] += " (assumed: not scored by CISA)"
    return Deadline(
        tier=tier,
        due_at=None if days is None else opened_at + timedelta(days=days),
        basis=" · ".join(parts)[:300],
    )


# --- results without a CVE (ADR-0020) --------------------------------------------------------
#
# BOD 26-04 decides deadlines for CVEs only. A weak cipher, a default login or an exposed
# management page names no CVE, so it has nothing to look up in KEV or Vulnrichment; it gets
# the scanner's severity and the host's exposure instead. (severity band, exposed) -> tier.
NON_CVE_TABLE: MappingProxyType[tuple[str, bool], Tier] = MappingProxyType(
    {
        ("critical", True): Tier.DAYS_14,
        ("critical", False): Tier.DAYS_30,
        ("high", True): Tier.DAYS_14,
        ("high", False): Tier.DAYS_30,
        ("medium", True): Tier.DAYS_60,
        ("medium", False): Tier.DAYS_90,
        ("low", True): Tier.UPGRADE,
        ("low", False): Tier.UPGRADE,
    }
)


def decide_non_cve(exposure: Exposure, score: float | None, opened_at: datetime) -> Deadline:
    """The deadline for a result without a CVE.

    Unlike decide(), an exposure nobody has set counts as **internal**, and says so: a guess of
    "exposed" here would hand out 14-day deadlines on no evidence (ADR-0020). A result without a
    score counts as high, the riskier answer, and says so too.
    """
    band = _band(score)
    exposed = exposure is Exposure.EXPOSED
    tier = NON_CVE_TABLE[(band or "high", exposed)]
    days = tier.days
    parts = [
        "no CVE",
        {
            Exposure.EXPOSED: "publicly exposed",
            Exposure.INTERNAL: "internal",
            Exposure.UNKNOWN: "internal (assumed: exposure not set)",
        }[exposure],
        f"{band} ({score:.1f})" if band and score is not None else "high (assumed: not scored)",
    ]
    return Deadline(
        tier=tier,
        due_at=None if days is None else opened_at + timedelta(days=days),
        basis=" · ".join(parts)[:300],
        policy=Policy.NON_CVE,
    )


def _band(score: float | None) -> str | None:
    if score is None or score <= 0.0:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"

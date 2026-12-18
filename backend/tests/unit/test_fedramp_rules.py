"""FedRAMP's timeframes and ratings as code (app/core/fedramp.py, ADR-0022). Every number here
is from FedRAMP's Consolidated Rules for 2026 (VDR-TFR-PVR per class, VER-TFR-MAV)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from app.core.fedramp import ACCEPT_AFTER, PAIN_MEANING, TIMEFRAMES, overdue, timeframe
from app.models.fedramp import CertificationClass

C = CertificationClass
D1 = timedelta(days=1)
EVALUATED = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("cls", "pain", "lev_irv", "lev_nirv", "nlev"),
    [
        # Class B (fedramp.gov, providers/20x/b, VDR-TFR-PVR)
        (C.B, 5, 4, 8, 32),
        (C.B, 4, 8, 32, 64),
        (C.B, 3, 32, 64, 192),
        (C.B, 2, 96, 160, 192),
        # Class C (providers/20x/c)
        (C.C, 5, 2, 4, 16),
        (C.C, 4, 4, 8, 64),
        (C.C, 3, 16, 32, 128),
        (C.C, 2, 48, 128, 192),
        # Class D (providers/rev5/d): PAIN-5 with LEV and IRV is 12 hours
        (C.D, 4, 2, 8, 32),
        (C.D, 3, 8, 16, 64),
        (C.D, 2, 24, 96, 192),
    ],
)
def test_the_timeframes_are_fedramps(
    cls: CertificationClass, pain: int, lev_irv: int, lev_nirv: int, nlev: int
) -> None:
    assert timeframe(cls, pain, lev=True, irv=True) == lev_irv * D1
    assert timeframe(cls, pain, lev=True, irv=False) == lev_nirv * D1
    # Not likely exploitable: reachability does not change the clock.
    assert timeframe(cls, pain, lev=False, irv=True) == nlev * D1
    assert timeframe(cls, pain, lev=False, irv=False) == nlev * D1


def test_class_d_at_pain_5_counts_in_hours() -> None:
    assert timeframe(C.D, 5, lev=True, irv=True) == timedelta(hours=12)
    assert timeframe(C.D, 5, lev=True, irv=False) == D1
    assert timeframe(C.D, 5, lev=False, irv=False) == 8 * D1


def test_pain_1_and_0_have_no_timeframe_and_are_never_overdue() -> None:
    assert len(TIMEFRAMES) == 12
    for cls in C:
        for pain in (0, 1):
            assert timeframe(cls, pain, lev=True, irv=True) is None
            state = overdue(
                cls, pain=pain, lev=True, irv=True, rated_at=EVALUATED,
                now=EVALUATED + 400 * D1, next_reduction_at=None,
            )  # fmt: skip
            assert state is None


def test_overdue_counts_from_the_evaluation_and_explains_itself() -> None:
    args = {"pain": 4, "lev": True, "irv": True, "rated_at": EVALUATED, "next_reduction_at": None}
    on_time = overdue(C.C, now=EVALUATED + 3 * D1, **args)  # type: ignore[arg-type]
    assert on_time is not None
    assert not on_time.is_overdue
    assert on_time.explanation is None
    late = overdue(C.C, now=EVALUATED + 5 * D1, **args)  # type: ignore[arg-type]
    assert late is not None
    assert late.is_overdue
    assert late.explanation is not None
    assert late.explanation.startswith("Overdue. PAIN-4, likely exploitable, internet-reachable")
    assert "Class C allows 4 days from evaluation (2026-12-01)" in late.explanation


def test_a_planned_reduction_after_the_timeframe_will_become_overdue() -> None:
    state = overdue(
        C.C, pain=3, lev=False, irv=False, rated_at=EVALUATED, now=EVALUATED + D1,
        next_reduction_at=EVALUATED + 200 * D1,
    )  # fmt: skip
    assert state is not None
    assert state.is_overdue
    assert state.explanation is not None
    assert state.explanation.startswith("Will become overdue: the next reduction is planned")
    assert "not likely exploitable: Class C allows 128 days" in state.explanation


def test_acceptance_after_192_days_and_the_ratings_are_named() -> None:
    assert ACCEPT_AFTER == 192 * D1
    assert sorted(PAIN_MEANING) == [0, 1, 2, 3, 4, 5]
    assert "more than one agency" in PAIN_MEANING[5]

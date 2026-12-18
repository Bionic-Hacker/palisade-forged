"""The BOD 26-04 deadline table and the rules around it (ADR-0013)."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta

import pytest

from app.core.remediation import (
    NON_CVE_TABLE,
    TABLE,
    Exposure,
    Facts,
    Policy,
    Tier,
    decide,
    decide_non_cve,
)

OPENED = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


def test_the_table_has_every_combination_once() -> None:
    assert len(TABLE) == 16
    assert {k for k in TABLE} == {
        (e, k, a, t)
        for e in (True, False)
        for k in (True, False)
        for a in (True, False)
        for t in (True, False)
    }


def test_the_table_has_the_directives_shape() -> None:
    # Appendix A, Table 1: 3 rows of 3 days with forensic triage, 2 of 3 days, 6 of 14 days,
    # 3 of 60 days, 2 fixed at the next system upgrade.
    assert Counter(TABLE.values()) == {
        Tier.TRIAGE_3D: 3,
        Tier.DAYS_3: 2,
        Tier.DAYS_14: 6,
        Tier.DAYS_60: 3,
        Tier.UPGRADE: 2,
    }


@pytest.mark.parametrize(
    ("row", "tier"),
    [
        # (exposed, in KEV, automatable, total control)
        ((True, True, True, True), Tier.TRIAGE_3D),
        ((True, True, False, True), Tier.TRIAGE_3D),
        ((False, True, True, True), Tier.TRIAGE_3D),
        ((False, True, False, True), Tier.DAYS_14),  # KEV, total, but internal and manual
        ((True, False, True, True), Tier.DAYS_3),  # not yet in KEV: no triage
        ((True, True, True, False), Tier.DAYS_3),
        ((True, True, False, False), Tier.DAYS_14),
        ((True, False, False, False), Tier.DAYS_60),
        ((False, False, True, True), Tier.DAYS_60),
        ((False, False, False, True), Tier.UPGRADE),
        ((False, False, False, False), Tier.UPGRADE),
    ],
)
def test_rows_named_by_the_directive(row: tuple[bool, bool, bool, bool], tier: Tier) -> None:
    assert TABLE[row] is tier


def test_triage_only_ever_comes_with_kev_and_total_control() -> None:
    for (_exposed, kev, _automatable, total), tier in TABLE.items():
        if tier.forensic_triage:
            assert kev
            assert total


def test_more_risk_never_gives_a_later_deadline() -> None:
    # Turning any one fact to the riskier answer never moves the deadline later.
    for row, tier in TABLE.items():
        for i in range(4):
            if not row[i]:
                riskier = tuple(True if j == i else v for j, v in enumerate(row))
                assert TABLE[riskier].rank <= tier.rank, (row, riskier)  # type: ignore[index]


def test_unknown_facts_are_the_riskier_answer_and_say_so() -> None:
    d = decide(Facts(exposure=Exposure.UNKNOWN, in_kev=False), OPENED)
    assert d.tier is Tier.DAYS_3
    assert d.due_at == OPENED + timedelta(days=3)
    assert "publicly exposed (assumed: exposure not set)" in d.basis
    assert "automatable (assumed: not scored by CISA)" in d.basis
    assert "total control (assumed: not scored by CISA)" in d.basis


def test_known_facts_are_used_as_they_are() -> None:
    d = decide(
        Facts(
            exposure=Exposure.INTERNAL,
            in_kev=True,
            kev_added="2021-12-10",
            automatable=False,
            total_control=False,
        ),
        OPENED,
    )
    assert d.tier is Tier.DAYS_14
    assert d.basis == "internal · in KEV since 2021-12-10 · not automatable · partial control"


def test_the_upgrade_tier_has_no_deadline() -> None:
    d = decide(
        Facts(exposure=Exposure.INTERNAL, in_kev=False, automatable=False, total_control=True),
        OPENED,
    )
    assert (d.tier, d.due_at) == (Tier.UPGRADE, None)
    assert Tier.UPGRADE.label == "at the next system upgrade"


# --- results without a CVE (ADR-0020) --------------------------------------------------------


def test_the_bod_table_never_uses_the_non_cve_tiers() -> None:
    assert not {Tier.DAYS_30, Tier.DAYS_90} & set(TABLE.values())


@pytest.mark.parametrize(
    ("score", "exposure", "tier"),
    [
        (9.8, Exposure.EXPOSED, Tier.DAYS_14),
        (9.8, Exposure.INTERNAL, Tier.DAYS_30),
        (7.5, Exposure.EXPOSED, Tier.DAYS_14),
        (7.0, Exposure.INTERNAL, Tier.DAYS_30),
        (6.9, Exposure.EXPOSED, Tier.DAYS_60),
        (4.0, Exposure.INTERNAL, Tier.DAYS_90),
        (3.9, Exposure.EXPOSED, Tier.UPGRADE),
        (0.1, Exposure.INTERNAL, Tier.UPGRADE),
    ],
)
def test_a_result_without_a_cve_follows_its_score_and_exposure(
    score: float, exposure: Exposure, tier: Tier
) -> None:
    deadline = decide_non_cve(exposure, score, OPENED)
    assert deadline.tier is tier
    assert deadline.policy is Policy.NON_CVE
    assert deadline.due_at == (None if tier.days is None else OPENED + timedelta(days=tier.days))
    assert not tier.forensic_triage
    assert deadline.basis.startswith("no CVE · ")


def test_unknown_exposure_counts_as_internal_and_says_so() -> None:
    # The opposite of the BOD 26-04 rule, on purpose: no 14-day deadline on a guess (ADR-0020).
    deadline = decide_non_cve(Exposure.UNKNOWN, 9.0, OPENED)
    assert deadline.tier is Tier.DAYS_30
    assert "internal (assumed: exposure not set)" in deadline.basis
    assert decide(Facts(Exposure.UNKNOWN, in_kev=False), OPENED).basis.startswith(
        "publicly exposed (assumed"
    )


def test_a_result_without_a_score_counts_as_high() -> None:
    deadline = decide_non_cve(Exposure.EXPOSED, None, OPENED)
    assert deadline.tier is Tier.DAYS_14
    assert "high (assumed: not scored)" in deadline.basis


def test_the_non_cve_table_covers_every_band_and_exposure() -> None:
    assert set(NON_CVE_TABLE) == {
        (band, exposed)
        for band in ("critical", "high", "medium", "low")
        for exposed in (True, False)
    }


def test_every_bod_deadline_is_stamped_with_its_policy() -> None:
    assert decide(Facts(Exposure.INTERNAL, in_kev=True), OPENED).policy is Policy.BOD_26_04

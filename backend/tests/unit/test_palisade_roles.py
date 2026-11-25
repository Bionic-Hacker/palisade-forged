"""Palisade Forged roles (ADR-0031): the role set, who must use MFA, and who reads everything.

Route-level access for every role is swept in tests/security/test_authz_matrix.py; these tests
pin the role-level decisions that the sweep cannot see.
"""

from __future__ import annotations

from app.models.user import ROLES_REQUIRING_MFA, Role
from app.services import ai, applications, governance, risk_governance, vulnerabilities


def test_the_role_set_is_exactly_palisade_forgeds() -> None:
    assert {r.value for r in Role} == {
        "ADMIN",
        "SECURITY_ENGINEER",
        "ANALYST",
        "VULNERABILITY_MANAGER",
        "AUDITOR",
        "EXECUTIVE",
        "DEVELOPER",
    }


def test_roles_with_risk_decisions_or_audit_access_must_use_mfa() -> None:
    assert {
        Role.ADMIN,
        Role.SECURITY_ENGINEER,
        Role.VULNERABILITY_MANAGER,
        Role.AUDITOR,
    } <= ROLES_REQUIRING_MFA


def test_only_application_owners_are_scoped_to_their_own_applications() -> None:
    for module in (applications, ai, vulnerabilities, governance, risk_governance):
        assert frozenset(Role) - module.SEES_ALL == {Role.DEVELOPER}, module.__name__


def test_read_only_roles_never_remediate_or_accept_risk() -> None:
    read_only = {Role.AUDITOR, Role.EXECUTIVE}
    assert not read_only & vulnerabilities.REMEDIATORS
    assert not read_only & vulnerabilities.LEADS
    assert not read_only & ai.ANALYSERS


def test_the_vulnerability_manager_accepts_risk_but_does_not_decide_exceptions() -> None:
    assert Role.VULNERABILITY_MANAGER in vulnerabilities.LEADS
    assert Role.VULNERABILITY_MANAGER not in risk_governance.LEADS

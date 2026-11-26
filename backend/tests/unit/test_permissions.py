"""The rules the permission matrix must keep (app/security/permissions.py)."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.models.user import Role
from app.security.permissions import (
    DESCRIPTIONS,
    ROLE_PERMISSIONS,
    Permission,
    has_permission,
    permissions_for,
    render_markdown,
    roles_with,
)

MATRIX_DOC = Path(__file__).resolve().parents[3] / "docs" / "security" / "permission-matrix.md"


def test_every_role_has_an_entry() -> None:
    assert set(ROLE_PERMISSIONS) == set(Role)


def test_unknown_roles_hold_nothing() -> None:
    assert permissions_for("ROOT") == frozenset()
    assert not has_permission("ROOT", Permission.REPORTS_READ)


@pytest.mark.parametrize("role", [Role.AUDITOR, Role.EXECUTIVE])
def test_read_only_roles_change_nothing(role: Role) -> None:
    writes = sorted(p for p in permissions_for(role) if not p.is_read_only)
    assert writes == [], f"{role} must be read-only; holds {writes}"


def test_no_role_both_requests_and_approves_an_exception() -> None:
    both = roles_with(Permission.EXCEPTIONS_REQUEST) & roles_with(Permission.EXCEPTIONS_APPROVE)
    assert both == frozenset()


def test_account_management_is_separate_from_security_decisions() -> None:
    assert roles_with(Permission.USERS_MANAGE) == {Role.ADMINISTRATOR}
    writes = {p for p in permissions_for(Role.ADMINISTRATOR) if not p.is_read_only}
    assert writes == {Permission.USERS_MANAGE}


def test_response_actions_belong_to_the_security_engineer_alone() -> None:
    assert roles_with(Permission.RESPONSE_EXECUTE) == {Role.SECURITY_ENGINEER}


def test_every_permission_is_held_and_described() -> None:
    assert [p for p in Permission if not roles_with(p)] == []
    assert set(DESCRIPTIONS) == set(Permission)


def test_permission_names_are_domain_and_action() -> None:
    for permission in Permission:
        assert permission.value == f"{permission.domain}:{permission.action}"
        assert permission.value.islower()


def test_reading_a_domain_comes_with_any_right_to_change_it() -> None:
    """Nobody acts blind: holding <domain>:<write> implies holding <domain>:read."""
    names = {p.value for p in Permission}
    for role, held in ROLE_PERMISSIONS.items():
        for permission in held:
            read = f"{permission.domain}:read"
            if read in names:
                assert Permission(read) in held, f"{role} holds {permission} without {read}"


def test_the_published_matrix_matches_the_code() -> None:
    assert MATRIX_DOC.read_text(encoding="utf-8") == render_markdown(), (
        "docs/security/permission-matrix.md is stale; regenerate it with `make permissions-matrix`"
    )

"""The permission model (spec §28): what each of the six roles may do.

Routes never check roles. Each route declares one permission (``require_permission``) and this
module is the single place that maps roles to permissions. Changing who may do what is a one-line
diff here, reviewed like code, and the tests in tests/security pin the rules a change must keep:

* deny by default: a permission no role holds is unreachable, and an unknown role holds nothing;
* read-only roles (Auditor, Executive) hold no permission that changes state;
* separation of duties: no role both requests and approves a risk exception, and the people who
  manage accounts are not the people who make security decisions;
* every permission is held by someone, so nothing in the matrix is dead weight.

Permissions are declared for the whole Phase 1-3 surface, including domains whose endpoints arrive
in later slices (assets, scans, alerts, ...). The matrix is the design; the routes fill it in.
``python -m app.security.permissions`` prints it as Markdown (docs/security/permission-matrix.md,
which a test keeps identical to this file).
"""

from __future__ import annotations

import sys
from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType

from app.models.user import Role


class Permission(StrEnum):
    """``<domain>:<action>``. The action says whether it changes state (see ``READ_ACTIONS``)."""

    # Platform administration
    USERS_READ = "users:read"
    USERS_MANAGE = "users:manage"
    AUDIT_READ = "audit:read"
    AUDIT_VERIFY = "audit:verify"
    INTEGRATIONS_READ = "integrations:read"
    INTEGRATIONS_MANAGE = "integrations:manage"

    # Vulnerability management
    ASSETS_READ = "assets:read"
    ASSETS_MANAGE = "assets:manage"
    SCANS_READ = "scans:read"
    SCANS_RUN = "scans:run"
    SCANS_CONFIGURE = "scans:configure"
    VULNERABILITIES_READ = "vulnerabilities:read"
    VULNERABILITIES_TRIAGE = "vulnerabilities:triage"
    EXCEPTIONS_READ = "exceptions:read"
    EXCEPTIONS_REQUEST = "exceptions:request"
    EXCEPTIONS_APPROVE = "exceptions:approve"

    # Security monitoring and response
    ALERTS_READ = "alerts:read"
    ALERTS_TRIAGE = "alerts:triage"
    CASES_READ = "cases:read"
    CASES_MANAGE = "cases:manage"
    RESPONSE_EXECUTE = "response:execute"

    # Reporting
    REPORTS_READ = "reports:read"
    REPORTS_EXPORT = "reports:export"
    REPORTS_CONFIGURE = "reports:configure"

    @property
    def domain(self) -> str:
        return self.value.split(":", 1)[0]

    @property
    def action(self) -> str:
        return self.value.split(":", 1)[1]

    @property
    def is_read_only(self) -> bool:
        return self.action in READ_ACTIONS


# Actions that only read. Export is a read: it produces a copy and changes nothing.
READ_ACTIONS = frozenset({"read", "verify", "export"})

DESCRIPTIONS: Mapping[Permission, str] = MappingProxyType(
    {
        Permission.USERS_READ: "View accounts, their roles and their MFA status",
        Permission.USERS_MANAGE: "Create, change, deactivate and delete accounts; reset passwords",
        Permission.AUDIT_READ: "Read the audit log",
        Permission.AUDIT_VERIFY: "Verify the audit log's hash chain",
        Permission.INTEGRATIONS_READ: "See connected tools (Wazuh, Velociraptor) and their health",
        Permission.INTEGRATIONS_MANAGE: "Connect, configure, disconnect tools; rotate credentials",
        Permission.ASSETS_READ: "View the asset inventory",
        Permission.ASSETS_MANAGE: "Add, edit, retire and re-owner assets",
        Permission.SCANS_READ: "View scan schedules and results",
        Permission.SCANS_RUN: "Launch a scan within an approved scope",
        Permission.SCANS_CONFIGURE: "Define scan scopes, schedules and credentials",
        Permission.VULNERABILITIES_READ: "View vulnerabilities and their evidence",
        Permission.VULNERABILITIES_TRIAGE: (
            "Evaluate findings (FedRAMP's exploitability, reachability and agency impact)"
        ),
        Permission.EXCEPTIONS_READ: "View risk exceptions and their expiry",
        Permission.EXCEPTIONS_REQUEST: "Request a risk exception for a finding",
        Permission.EXCEPTIONS_APPROVE: "Approve or reject a risk exception",
        Permission.ALERTS_READ: "View detections and alerts",
        Permission.ALERTS_TRIAGE: "Acknowledge, assign, suppress and close alerts",
        Permission.CASES_READ: "View investigation cases",
        Permission.CASES_MANAGE: "Open, update and close cases; attach evidence",
        Permission.RESPONSE_EXECUTE: "Run a response action on an endpoint (isolate, collect)",
        Permission.REPORTS_READ: "View dashboards and reports",
        Permission.REPORTS_EXPORT: "Export reports and evidence packages",
        Permission.REPORTS_CONFIGURE: (
            "Set how reports are produced: the FedRAMP certification class and package link"
        ),
    }
)

_P = Permission

ROLE_PERMISSIONS: Mapping[Role, frozenset[Permission]] = MappingProxyType(
    {
        # Runs the platform: accounts and the audit trail. Sees security data so it can support
        # the team, but makes no security decisions (separation of duties).
        Role.ADMINISTRATOR: frozenset(
            {
                _P.USERS_READ,
                _P.USERS_MANAGE,
                _P.AUDIT_READ,
                _P.AUDIT_VERIFY,
                _P.INTEGRATIONS_READ,
                _P.ASSETS_READ,
                _P.SCANS_READ,
                _P.VULNERABILITIES_READ,
                _P.EXCEPTIONS_READ,
                _P.ALERTS_READ,
                _P.CASES_READ,
                _P.REPORTS_READ,
            }
        ),
        # Builds and runs the tooling: integrations, scanning, inventory, and response actions.
        Role.SECURITY_ENGINEER: frozenset(
            {
                _P.INTEGRATIONS_READ,
                _P.INTEGRATIONS_MANAGE,
                _P.ASSETS_READ,
                _P.ASSETS_MANAGE,
                _P.SCANS_READ,
                _P.SCANS_RUN,
                _P.SCANS_CONFIGURE,
                _P.VULNERABILITIES_READ,
                _P.VULNERABILITIES_TRIAGE,
                _P.EXCEPTIONS_READ,
                _P.EXCEPTIONS_REQUEST,
                _P.ALERTS_READ,
                _P.ALERTS_TRIAGE,
                _P.CASES_READ,
                _P.CASES_MANAGE,
                _P.RESPONSE_EXECUTE,
                _P.REPORTS_READ,
            }
        ),
        # Works the monitoring queue: alerts and cases. Response actions go through an engineer.
        Role.SECURITY_ANALYST: frozenset(
            {
                _P.ASSETS_READ,
                _P.SCANS_READ,
                _P.VULNERABILITIES_READ,
                _P.EXCEPTIONS_READ,
                _P.EXCEPTIONS_REQUEST,
                _P.ALERTS_READ,
                _P.ALERTS_TRIAGE,
                _P.CASES_READ,
                _P.CASES_MANAGE,
                _P.REPORTS_READ,
            }
        ),
        # Owns the vulnerability program: prioritization, SLAs, and risk acceptance. Approves
        # exceptions, so does not request them.
        Role.VULNERABILITY_MANAGER: frozenset(
            {
                _P.ASSETS_READ,
                _P.SCANS_READ,
                _P.SCANS_RUN,
                _P.VULNERABILITIES_READ,
                _P.VULNERABILITIES_TRIAGE,
                _P.EXCEPTIONS_READ,
                _P.EXCEPTIONS_APPROVE,
                _P.REPORTS_READ,
                _P.REPORTS_EXPORT,
                _P.REPORTS_CONFIGURE,
            }
        ),
        # Independent assurance: can see everything that is evidence, change nothing.
        Role.AUDITOR: frozenset(
            {
                _P.USERS_READ,
                _P.AUDIT_READ,
                _P.AUDIT_VERIFY,
                _P.INTEGRATIONS_READ,
                _P.ASSETS_READ,
                _P.SCANS_READ,
                _P.VULNERABILITIES_READ,
                _P.EXCEPTIONS_READ,
                _P.ALERTS_READ,
                _P.CASES_READ,
                _P.REPORTS_READ,
                _P.REPORTS_EXPORT,
            }
        ),
        # Posture and trend reporting only; no raw evidence.
        Role.EXECUTIVE: frozenset({_P.REPORTS_READ}),
    }
)


def permissions_for(role: Role | str) -> frozenset[Permission]:
    """The role's permissions; an unknown role holds none (deny by default)."""
    try:
        return ROLE_PERMISSIONS[Role(role)]
    except ValueError:
        return frozenset()


def has_permission(role: Role | str, permission: Permission) -> bool:
    return permission in permissions_for(role)


def roles_with(permission: Permission) -> frozenset[Role]:
    return frozenset(role for role, held in ROLE_PERMISSIONS.items() if permission in held)


_ROLE_HEADINGS = {
    Role.ADMINISTRATOR: "Admin",
    Role.SECURITY_ENGINEER: "Engineer",
    Role.SECURITY_ANALYST: "Analyst",
    Role.VULNERABILITY_MANAGER: "Vuln Mgr",
    Role.AUDITOR: "Auditor",
    Role.EXECUTIVE: "Exec",
}


def render_markdown() -> str:
    """The matrix as Markdown. docs/security/permission-matrix.md is this output, verbatim."""
    roles = list(Role)
    lines = [
        "# Permission matrix",
        "",
        "<!-- Generated by `python -m app.security.permissions` from"
        " backend/app/security/permissions.py.",
        "     Do not edit by hand: a test fails when this file and the code disagree. -->",
        "",
        "Routes declare a permission, never a role. This table is the only mapping from roles to"
        " permissions.",
        "Permissions for domains whose endpoints arrive in later slices are part of the design now,"
        " so the",
        "matrix can be reviewed as a whole.",
        "",
        "| Permission | Changes state | " + " | ".join(_ROLE_HEADINGS[r] for r in roles) + " |",
        "|---|:-:|" + ":-:|" * len(roles),
    ]
    for permission in Permission:
        marks = " | ".join("●" if permission in ROLE_PERMISSIONS[r] else "" for r in roles)
        changes = "" if permission.is_read_only else "yes"
        lines.append(f"| `{permission.value}` — {DESCRIPTIONS[permission]} | {changes} | {marks} |")
    lines += [
        "",
        "## Rules the tests enforce",
        "",
        "- Deny by default: an unknown role holds no permission; a route without a declaration"
        " fails the build.",
        "- Auditor and Executive hold read-only permissions only.",
        "- No role both requests and approves a risk exception.",
        "- Only the Administrator manages accounts, and that is the Administrator's only"
        " state-changing permission.",
        "- Response actions on endpoints (`response:execute`) belong to the Security Engineer"
        " alone.",
        "- Every permission is held by at least one role.",
        "- Every route that requires a permission answers 403 to exactly the roles without it"
        " (route sweep).",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":  # pragma: no cover - exercised by the drift test via render_markdown
    sys.stdout.write(render_markdown())

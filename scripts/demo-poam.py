#!/usr/bin/env python3
"""Mock data for trying the OSCAL POA&M export (ADR-0021): make demo-poam (make dev first).

Creates a throwaway tenant, "Demo POA&M <run>", and fills it the way a real one fills, through
the API, with Palisade's built-in SIMULATED tools: a simulated Wazuh (hosts), a simulated Wazuh
indexer (package vulnerabilities and alerts) and a simulated Greenbone (network vulnerabilities,
and results without a CVE). Then it does what people do:

- an engineer marks web01 as publicly exposed, which tightens its deadlines;
- the engineer asks to accept the risk of two findings; a Vulnerability Manager approves one,
  and the other stays waiting, so the POA&M shows both deviation states;
- the engineer records FedRAMP evaluations on four findings: a critical one rated PAIN-4 and
  then partially mitigated to PAIN-2, the exposed default login at PAIN-3, and a false positive;
- the manager downloads the POA&M with simulated data included, and it is checked against
  NIST's OSCAL 1.2.3 schema and saved to lab/demo/;
- the manager sets FedRAMP Class C and a package link, and downloads FedRAMP's Vulnerability
  Detail Report and Accepted Vulnerability Info with simulated data included, each entry marked
  SIMULATED, checked against FedRAMP's schemas, and saved to lab/demo/;
- the engineer proposes a scan scope on the simulated Greenbone (ADR-0023), a second engineer
  approves it, and the manager queues a scan of web01 inside it, which the worker runs on its
  next pass (a simulated scan touches no network).

Everything is labelled SIMULATED, in Palisade and in the document's title. Nothing touches a
network or a real tool. At the end it prints four sign-ins for the demo tenant (each needs an
authenticator code: the TOTP secret is printed to add to an authenticator app), so the data can
be browsed in the interface and the POA&M downloaded from Manager Report.

A finding can only close on proof from a tool, and the simulated tools never stop reporting
what they report, so this data has no closed items. The integration tests cover closing
(backend/tests/integration/test_poam.py).
"""

from __future__ import annotations

import importlib.util
import json
import secrets
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
spec = importlib.util.spec_from_file_location("smoke_auth", HERE / "smoke-auth.py")
if spec is None or spec.loader is None:
    sys.exit("scripts/smoke-auth.py is missing")
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)
check, Client = smoke.check, smoke.Client

OUT = ROOT / "lab" / "demo"
WEB01 = "web01.corp.example"


def next_totp_step() -> None:
    """Each sign-in needs a code from a new 30-second step: a code is never accepted twice."""
    time.sleep(30 - time.time() % 30 + 1)


def fedramp_errors(kind: str, document: object) -> list[str] | None:
    """FedRAMP's schema check, when the backend's development tools are installed here."""
    sys.path.insert(0, str(ROOT / "backend"))
    try:
        from tests import fedramp_schemas  # optional: needs jsonschema
    except ImportError:
        return None
    return fedramp_schemas.errors(kind, document)  # type: ignore[arg-type]


def schema_errors(document: dict[str, object]) -> list[str] | None:
    """NIST's schema check, when the backend's development tools are installed here."""
    sys.path.insert(0, str(ROOT / "backend"))
    try:
        from tests.oscal import errors  # optional: needs jsonschema
    except ImportError:
        return None
    return errors(document)


def main() -> int:
    smoke.log_to("demo-poam")
    print(f"Palisade Forged POA&M demo data, against {smoke.WEB}")
    run = secrets.token_hex(3)
    tenant = f"demo-poam-{run}"
    smoke.cli(
        smoke.OWNER_CLI,
        "create-tenant",
        "--slug",
        tenant,
        "--name",
        f"Demo POA&M {run}",
    )
    check(f"{tenant}: a tenant of its own for the demo", True)

    admin, admin_creds = smoke.onboard(f"demo-admin-{run}@example.com", tenant)
    next_totp_step()
    admin_token = smoke.mfa_sign_in(admin, admin_creds, tenant)
    people = {}
    for role, who in (
        ("SECURITY_ENGINEER", "engineer"),
        ("VULNERABILITY_MANAGER", "manager"),
        ("SECURITY_ENGINEER", "reviewer"),
    ):
        status, issued = admin.call(
            "POST",
            "/api/v1/users",
            {
                "email": f"demo-{who}-{run}@example.com",
                "display_name": f"Demo {who.title()}",
                "role": role,
            },
            admin_token,
        )
        check(f"administrator creates the demo {who}", status == 201, str(status))
        people[who] = smoke.finish_setup(
            issued["user"]["email"], issued["temporary_password"], tenant
        )

    engineer, engineer_creds = people["engineer"]
    next_totp_step()
    token = smoke.mfa_sign_in(engineer, engineer_creds, tenant)

    # 1. The simulated tools, synced: hosts first, so findings find their assets.
    integrations: dict[str, str] = {}
    for connector, name in (
        ("wazuh", "Wazuh (simulated)"),
        ("wazuh_indexer", "Wazuh indexer (simulated)"),
        ("openvas", "Greenbone (simulated)"),
    ):
        status, integration = engineer.call(
            "POST",
            "/api/v1/integrations",
            {"connector": connector, "name": name, "mode": "SIMULATED"},
            token,
        )
        check(f"engineer adds {name}", status == 201, str(integration))
        integrations[connector] = str(integration.get("id", ""))
        status, synced = engineer.call(
            "POST", f"/api/v1/integrations/{integration['id']}/sync", token=token
        )
        check(f"{name} synced: {synced.get('detail', '')}", status == 200, str(synced))

    # 2. web01 is internet-facing: its deadlines tighten.
    status, assets = engineer.call("GET", "/api/v1/assets?limit=200", token=token)
    web01 = next((a for a in assets.get("items", []) if a["hostname"] == WEB01), None)
    check(
        "the simulated hosts are on Assets",
        status == 200 and web01 is not None,
        str(status),
    )
    status, _ = engineer.call(
        "PUT", f"/api/v1/assets/{web01['id']}/exposure", {"exposure": "exposed"}, token
    )
    check(f"engineer marks {WEB01} publicly exposed", status == 200, str(status))

    # 3. Two risk exceptions: one approved, one left waiting.
    status, found = engineer.call(
        "GET", "/api/v1/vulnerabilities?limit=200", token=token
    )
    items = found.get("items", [])
    check(
        f"{len(items)} findings to plan for",
        status == 200 and len(items) >= 6,
        str(status),
    )

    def pick(predicate: object) -> dict[str, object]:
        return next(v for v in items if predicate(v) and not v.get("forensic_triage"))  # type: ignore[operator]

    no_cve = pick(
        lambda v: v["kind"] == "network_weakness" and v["severity"] == "medium"
    )
    package = pick(lambda v: v["kind"] == "package_vulnerability")
    asked = []
    for finding, reason, days in (
        (no_cve, "Legacy host, replaced in the next hardware refresh.", 60),
        (
            package,
            "Vendor patch breaks the line-of-business app; waiting on their fix.",
            30,
        ),
    ):
        status, request = engineer.call(
            "POST",
            f"/api/v1/vulnerabilities/{finding['id']}/exceptions",
            {"reason": reason, "days": days},
            token,
        )
        check(
            f"engineer asks to accept the risk of {finding['title'][:60]}",
            status == 202,
            str(request),
        )
        asked.append(request)

    # 3b. FedRAMP evaluations (ADR-0022): the engineer's judgments on three findings.
    soon = (datetime.now(UTC) + timedelta(days=3)).isoformat()
    critical = pick(lambda v: v["severity"] == "critical" and v["status"] == "open")
    default_login = pick(lambda v: str(v["title"]).startswith("Default credentials"))
    other_package = pick(
        lambda v: (
            v["kind"] == "package_vulnerability"
            and v["id"] not in (package["id"], critical["id"])
        )
    )
    for finding, body, what in (
        (critical, {"internet_reachable": True, "likely_exploitable": True, "pain": 4,
                    "potential_agency_impact": "Code execution on a shared host could expose "
                    "several agencies' data.", "next_reduction_at": soon,
                    "next_reduction_target": 2}, "PAIN-4, likely exploitable, reachable"),
        (critical, {"internet_reachable": True, "likely_exploitable": True, "pain": 2,
                    "mitigation": "partial", "notes": "WAF rule blocks the known payloads."},
         "then partially mitigated to PAIN-2"),
        (default_login, {"internet_reachable": True, "likely_exploitable": True, "pain": 3},
         "PAIN-3 on the exposed console"),
        (other_package, {"internet_reachable": False, "likely_exploitable": False,
                         "false_positive": True, "notes": "The vulnerable module is not loaded."},
         "a false positive"),
    ):  # fmt: skip
        status, saved = engineer.call(
            "POST", f"/api/v1/vulnerabilities/{finding['id']}/evaluations", body, token
        )
        check(
            f"engineer evaluates {str(finding['title'])[:40]}: {what}",
            status == 201,
            str(saved),
        )

    manager, manager_creds = people["manager"]
    next_totp_step()
    manager_token = smoke.mfa_sign_in(manager, manager_creds, tenant)
    status, decided = manager.call(
        "POST", f"/api/v1/approvals/{asked[0]['id']}/approve", {}, manager_token
    )
    check(
        "manager approves the first; the second stays waiting",
        status == 200,
        str(decided),
    )

    # 4. The POA&M, with simulated data included (it is all simulated here).
    status, document = manager.call(
        "GET",
        "/api/v1/reports/poam?include_simulated=true&closed_days=90",
        token=manager_token,
    )
    check("manager downloads the POA&M", status == 200, str(status))
    poam = document["plan-of-action-and-milestones"]
    statuses = sorted({r["status"] for r in poam["risks"]})
    check(
        f"POA&M: {len(poam['poam-items'])} items, risk states {', '.join(statuses)}",
        {"open", "deviation-approved", "deviation-requested"} <= set(statuses),
        str(statuses),
    )
    check(
        "its title says it includes SIMULATED data",
        "SIMULATED" in poam["metadata"]["title"],
    )
    found_errors = schema_errors(document)
    if found_errors is None:
        print(
            "  NOTE  NIST schema check skipped: run inside the backend's venv (make install)"
        )
    else:
        check(
            "valid against NIST's OSCAL 1.2.3 POA&M schema",
            not found_errors,
            "; ".join(found_errors[:3]),
        )
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"poam-{tenant}.json"
    path.write_text(json.dumps(document, indent=2))
    print(f"\nSaved: {path.relative_to(ROOT)}")

    # 5. FedRAMP's two vulnerability reports (ADR-0022), simulated entries marked.
    status, _ = manager.call(
        "PUT",
        "/api/v1/fedramp/settings",
        {
            "certification_class": "C",
            "package_uri": f"https://trust.example.com/{tenant}.json",
        },
        manager_token,
    )
    check(
        "manager sets FedRAMP Class C and the package link", status == 200, str(status)
    )
    for kind, key in (("vdt", "vulnerabilities"), ("avi", "acceptedVulnerabilities")):
        status, report = manager.call(
            "GET",
            f"/api/v1/fedramp/reports/{kind}?include_simulated=true",
            token=manager_token,
        )
        entries = report.get(key, []) if isinstance(report, dict) else []
        marked = all(str(e.get("providerTrackingId", e.get("vulnerabilityDetail", {}).get(
            "providerTrackingId", ""))).startswith("PF-SIM-") for e in entries)  # fmt: skip
        check(f"FedRAMP {kind.upper()}: {len(entries)} entries, all marked SIMULATED",
              status == 200 and bool(entries) and marked, str(status))  # fmt: skip
        problems = fedramp_errors(kind, report)
        if problems is None:
            print("  NOTE  FedRAMP schema check skipped: jsonschema is not installed here")
        else:
            check(f"valid against FedRAMP's {kind.upper()} schema", not problems,
                  "; ".join(problems[:3]))  # fmt: skip
        out = OUT / f"fedramp-{kind}-{tenant}.json"
        out.write_text(json.dumps(report, indent=2))
        print(f"Saved: {out.relative_to(ROOT)}")

    # 6. Scans under approval (ADR-0023): a scope needs a second engineer; a scan runs inside it.
    hours = {"days": 127, "start_minute": 0, "end_minute": 1440, "timezone": "UTC"}
    status, asked = engineer.call(
        "POST",
        "/api/v1/scans/scopes",
        {
            "integration_id": integrations["openvas"],
            "name": "Simulated lab",
            "networks": ["10.20.0.0/16"],
            "excluded": ["10.20.0.1/32"],
            **hours,
            "cadence_days": 7,
            "reason": "Weekly coverage of the simulated lab's hosts",
        },
        token,
    )
    check("engineer proposes a scan scope: it waits for approval", status == 202, str(asked))
    approval = str(asked.get("id", "")) if isinstance(asked, dict) else ""
    status, _ = engineer.call("POST", f"/api/v1/approvals/{approval}/approve", token=token)
    check("the engineer cannot approve their own scope", status == 409, str(status))
    reviewer, reviewer_creds = people["reviewer"]
    next_totp_step()
    reviewer_token = smoke.mfa_sign_in(reviewer, reviewer_creds, tenant)
    status, _ = reviewer.call(
        "POST", f"/api/v1/approvals/{approval}/approve", token=reviewer_token
    )
    check("a second engineer approves the scope", status == 200, str(status))
    scope_id = asked.get("payload", {}).get("scope_id", "") if isinstance(asked, dict) else ""
    status, queued = manager.call(
        "POST",
        "/api/v1/scans/runs",
        {"scope_id": scope_id, "targets": ["10.20.1.15/32"], "reason": "check web01"},
        manager_token,
    )
    check("manager queues a scan of web01 inside it", status == 201, str(queued))
    print("  NOTE  The worker starts the scan on its next pass (Scans shows it).")

    print(f"\nTo browse it, sign in at {smoke.WEB} to the tenant {tenant}:")
    for label, creds in (
        ("Administrator", admin_creds),
        ("Security Engineer", engineer_creds),
        ("Vulnerability Manager", manager_creds),
        ("Second Security Engineer", reviewer_creds),
    ):
        email, password, secret = creds.split("\n")
        print(f"  {label}: {email}  password {password}  TOTP secret {secret}")
    print(
        "Add a TOTP secret to an authenticator app (enter the key by hand) for its codes."
    )
    print("Manager Report has the POA&M download; tick 'Include simulated data'.")
    print("These are throwaway lab accounts: never reuse the passwords.")
    return 1 if smoke.failures else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""End to end against the Wazuh lab (`make dev`, then `make wazuh`). Standard library only.

As a person would, through the browser entry point:
  1. an administrator creates a Security Engineer, who finishes setup and signs in with MFA;
  2. the engineer registers the lab Wazuh (https://wazuh.manager:55000, the read-only `palisade`
     user `make wazuh` created). Its health check is refused a login until the certificate is
     trusted;
  3. the engineer reads the server's certificate through Palisade Forged and compares it with the
     fingerprint read from inside the Wazuh manager; a wrong fingerprint is refused; the right
     one is pinned;
  4. the health check signs in to Wazuh; a sync brings Wazuh's agents into Assets, labelled LIVE,
     including the lab-linux-01 agent once it has enrolled;
  5. the same for the Wazuh indexer: its certificate compared and pinned, a signed-in health
     check, and a sync that brings Wazuh's alerts into Detections, labelled LIVE and linked to the
     lab's assets, and reads its vulnerability index completely (findings checked once Wazuh has
     reported some: a new lab downloads its vulnerability feed first). With
     PALISADE_SYNC_INTERVAL_SECONDS of 60 or less (CI), it also waits for the worker to sync on
     its own;
  6. Palisade's own audit trail in Wazuh (ADR-0011): a burst of failed sign-ins from one address
     comes back from the indexer as the Palisade brute-force detection (rule 100202), LIVE, in
     this tenant only.

Everything happens in a throwaway tenant, so a run never adds accounts or integrations to the
real lab tenant. Set PALISADE_SMOKE_AUDIT_ALERTS=0 to skip step 6 (a stand-in Wazuh has no agent
reading the audit export).
"""

from __future__ import annotations

import importlib.util
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("smoke_auth", HERE / "smoke-auth.py")
if spec is None or spec.loader is None:
    sys.exit("scripts/smoke-auth.py is missing")
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)
check, Client = smoke.check, smoke.Client

STATE = HERE.parent / "lab" / "wazuh" / "state" / "wazuh.env"
# Overridable for a stand-in Wazuh (the script's own test); by default, the lab's.
WAZUH_URL = os.environ.get("PALISADE_WAZUH_URL", "https://wazuh.manager:55000")
INDEXER_URL = os.environ.get("PALISADE_INDEXER_URL", "https://wazuh.indexer:9200")


def lab_setting(name: str) -> str:
    if given := os.environ.get(name):
        return given
    if not STATE.exists():
        sys.exit("The Wazuh lab is not set up here: run make wazuh first.")
    for line in STATE.read_text().splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1]
    sys.exit(f"{name} is missing from {STATE}: run make wazuh again.")


def server_fingerprint(which: str = "api") -> str:
    if given := os.environ.get(f"PALISADE_{which.upper()}_FINGERPRINT"):
        return given
    result = subprocess.run(  # noqa: S603 - a fixed script of this repository
        [str(HERE / "wazuh.sh"), "fingerprint", which], capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        sys.exit(f"Could not read the Wazuh server certificate: {result.stderr.strip()}")
    return result.stdout.strip()


def next_totp_step() -> None:
    # A TOTP code is accepted once per 30-second step: wait for a fresh one.
    time.sleep(30 - time.time() % 30 + 1)


def main() -> int:
    print(f"Palisade Forged Wazuh smoke test against {smoke.WEB}")
    run = secrets.token_hex(3)
    password = lab_setting("PALISADE_WAZUH_PASSWORD")
    expected = server_fingerprint()

    tenant = f"smoke-wazuh-{run}"
    smoke.cli(smoke.OWNER_CLI, "create-tenant", "--slug", tenant, "--name", f"Smoke Wazuh {run}")
    check(f"{tenant}: a throwaway tenant for this run", True)
    admin, admin_creds = smoke.onboard(f"wazuh-admin-{run}@example.com", tenant)
    next_totp_step()
    admin_token = smoke.mfa_sign_in(admin, admin_creds, tenant)
    status, issued = admin.call(
        "POST",
        "/api/v1/users",
        {
            "email": f"engineer-{run}@example.com",
            "display_name": "Smoke Engineer",
            "role": "SECURITY_ENGINEER",
        },
        admin_token,
    )
    check(f"{tenant}: administrator creates a Security Engineer", status == 201, str(status))
    engineer, engineer_creds = smoke.finish_setup(
        issued["user"]["email"], issued["temporary_password"], tenant
    )
    next_totp_step()
    token = smoke.mfa_sign_in(engineer, engineer_creds, tenant)

    status, integration = engineer.call(
        "POST",
        "/api/v1/integrations",
        {
            "connector": "wazuh",
            "name": f"Wazuh lab {run}",
            "mode": "LIVE",
            "base_url": WAZUH_URL,
            "credential": f"palisade:{password}",
        },
        token,
    )
    check(
        "engineer registers the lab Wazuh with its read-only login", status == 201, str(integration)
    )
    base = f"/api/v1/integrations/{integration['id']}"
    check("a new integration has no pinned certificate", integration["tls_pin"] is None)

    status, health = engineer.call("POST", f"{base}/health-check", token=token)
    check(
        "before trusting the certificate, no login is sent (the CA check refuses it)",
        status == 200 and health["outcome"] == "DOWN" and "pin it" in health["detail"],
        str(health),
    )

    status, cert = engineer.call("POST", f"{base}/tls/inspect", token=token)
    check(
        "the certificate Palisade reads matches the one inside the Wazuh manager",
        status == 200 and cert["sha256"] == expected,
        f"{cert.get('sha256')} != {expected}",
    )
    wrong = "00:" * 31 + "00"
    status, refused = engineer.call("PUT", f"{base}/tls/pin", {"sha256": wrong}, token)
    check("a fingerprint the server does not present is refused", status == 409, str(refused))
    status, pinned = engineer.call("PUT", f"{base}/tls/pin", {"sha256": cert["sha256"]}, token)
    check("the right fingerprint is pinned", status == 200 and pinned["tls_trusted"], str(pinned))

    status, health = engineer.call("POST", f"{base}/health-check", token=token)
    check(
        "the health check signs in to Wazuh as the read-only user",
        health.get("outcome") == "HEALTHY" and health["detail"].startswith("signed in as palisade"),
        str(health),
    )
    print(f"        {health.get('detail')}")

    hosts: dict[str, dict[str, str]] = {}
    for _ in range(12):  # the lab agent can take a minute or two to enroll
        status, sync = engineer.call("POST", f"{base}/sync", token=token)
        if status != 200:
            break
        status, page = engineer.call(
            "GET", f"/api/v1/assets?integration_id={integration['id']}", token=token
        )
        hosts = {a["hostname"]: a for a in page["items"]}
        if hosts.get("lab-linux-01", {}).get("agent_status") == "active":
            break
        time.sleep(15)
    check(
        "a sync brings Wazuh's agents into Assets",
        status == 200 and len(hosts) >= 2,
        str(hosts.keys()),
    )
    check(
        "every synced asset is labelled LIVE and names this integration",
        all(
            a["provenance"] == "LIVE" and a["integration_id"] == integration["id"]
            for a in hosts.values()
        ),
    )
    check(
        "the lab-linux-01 agent enrolled and is active",
        hosts.get("lab-linux-01", {}).get("agent_status") == "active",
        str({h: a["agent_status"] for h, a in hosts.items()}),
    )
    print(f"        {sync.get('detail') if isinstance(sync, dict) else sync}")

    # --- Alerts: the Wazuh indexer ---------------------------------------------------------
    status, indexer = engineer.call(
        "POST",
        "/api/v1/integrations",
        {
            "connector": "wazuh_indexer",
            "name": f"Wazuh indexer {run}",
            "mode": "LIVE",
            "base_url": INDEXER_URL,
            "credential": f"palisade:{lab_setting('PALISADE_INDEXER_PASSWORD')}",
        },
        token,
    )
    check(
        "engineer registers the Wazuh indexer with its alerts-only login",
        status == 201,
        str(indexer),
    )
    ibase = f"/api/v1/integrations/{indexer['id']}"
    status, cert = engineer.call("POST", f"{ibase}/tls/inspect", token=token)
    expected_indexer = server_fingerprint("indexer")
    check(
        "the indexer certificate Palisade reads matches the one Wazuh generated",
        status == 200 and cert["sha256"] == expected_indexer,
        f"{cert.get('sha256')} != {expected_indexer}",
    )
    engineer.call("PUT", f"{ibase}/tls/pin", {"sha256": cert["sha256"]}, token)
    status, health = engineer.call("POST", f"{ibase}/health-check", token=token)
    check(
        "the indexer health check signs in and counts recent alerts",
        health.get("outcome") == "HEALTHY" and health["detail"].startswith("signed in as palisade"),
        str(health),
    )
    print(f"        {health.get('detail')}")

    detections: list[dict[str, object]] = []
    for _ in range(16):  # a fresh lab writes its first alerts within a few minutes
        status, sync = engineer.call("POST", f"{ibase}/sync", token=token)
        status, page = engineer.call("GET", "/api/v1/detections?provenance=LIVE", token=token)
        detections = [d for d in page.get("items", []) if d["integration_id"] == indexer["id"]]
        if detections:
            break
        time.sleep(15)
    check("a sync brings Wazuh's alerts into Detections", bool(detections), str(sync))
    print(f"        {sync.get('detail') if isinstance(sync, dict) else sync}")
    check(
        "detections are labelled LIVE, with a severity and the agent's host",
        all(d["provenance"] == "LIVE" and d["severity"] and d["host_name"] for d in detections),
    )
    check(
        "detections from the lab's agents link to their assets",
        any(d["asset_id"] for d in detections),
        str({d["host_name"] for d in detections}),
    )

    vulnerabilities(engineer, token, ibase, indexer["id"])

    interval = int(os.environ.get("PALISADE_SYNC_INTERVAL_SECONDS", "300"))
    if interval <= 60:
        status, before = engineer.call("GET", ibase, token=token)
        time.sleep(interval * 2 + 10)
        status, after = engineer.call("GET", ibase, token=token)
        check(
            "the worker syncs on its own schedule",
            after["last_synced_at"] != before["last_synced_at"],
            f"{before['last_synced_at']} -> {after['last_synced_at']}",
        )
    else:
        print(
            f"  SKIP  the worker's schedule (every {interval}s; "
            "PALISADE_SYNC_INTERVAL_SECONDS=60 or less checks it)"
        )

    if os.environ.get("PALISADE_SMOKE_AUDIT_ALERTS", "1") != "0":
        audit_alerts(admin, admin_token, engineer, token, ibase, indexer["id"], tenant, run)
    else:
        print("  SKIP  Palisade's audit trail in Wazuh (PALISADE_SMOKE_AUDIT_ALERTS=0)")

    if smoke.failures:
        print(f"{smoke.failures} Wazuh check(s) FAILED")
        return 1
    print("All Wazuh connector checks passed")
    return 0


def vulnerabilities(engineer: Client, token: str, ibase: str, indexer_id: str) -> None:
    """The indexer sync reads Wazuh's vulnerability state index too (ADR-0012)."""
    status, out = engineer.call("POST", f"{ibase}/sync", token=token)
    v = out.get("vulnerabilities") if isinstance(out, dict) else None
    check(
        "the indexer sync reads the vulnerability index completely, as the read-only user",
        status == 200 and isinstance(v, dict) and v["complete"] is True,
        str(v),
    )
    if not isinstance(v, dict) or not v["total"]:
        print(
            "  SKIP  vulnerability findings (Wazuh has not reported any yet: a new lab downloads "
            "its vulnerability feed first)"
        )
        return
    print(f"        {v['detail']}")
    _, page = engineer.call(
        "GET", "/api/v1/vulnerabilities?provenance=LIVE&status=all&limit=500", token=token
    )
    mine = [i for i in (page or {}).get("items", []) if i["integration_id"] == indexer_id]
    check(
        "findings are LIVE, each with a CVE, a package and a host",
        bool(mine) and all(i["cve"] and i["package_name"] and i["host_name"] for i in mine),
        str(len(mine)),
    )
    _, groups = engineer.call("GET", "/api/v1/vulnerabilities/by-package", token=token)
    check(
        "findings group into remediations by package",
        bool((groups or {}).get("total")),
        str((groups or {}).get("total")),
    )
    _, assets = engineer.call("GET", "/api/v1/assets?q=lab-linux-01", token=token)
    counts = [
        (a.get("open_vulnerabilities") or {}).get("total", 0)
        for a in (assets or {}).get("items", [])
    ]
    check(
        "lab-linux-01 shows its open findings in Assets",
        any(n > 0 for n in counts),
        str(counts),
    )


FAILED_SIGN_IN_RULE = "100201"
BRUTE_FORCE_RULE = "100202"


def audit_alerts(
    admin: Client,
    admin_token: str,
    engineer: Client,
    token: str,
    ibase: str,
    indexer_id: str,
    tenant: str,
    run: str,
) -> None:
    """Failed sign-ins -> audit log -> worker export -> Wazuh agent -> rule 100202 -> Detections."""
    # Three accounts, four wrong passwords each: twelve failures from this address, enough for the
    # brute-force rule (8 within 2 minutes), while no account reaches its lockout (5).
    targets = []
    for n in (1, 2, 3):
        status, made = admin.call(
            "POST",
            "/api/v1/users",
            {
                "email": f"target{n}-{run}@example.com",
                "display_name": f"Smoke Target {n}",
                "role": "SECURITY_ANALYST",
            },
            admin_token,
        )
        targets.append(made["user"]["email"])
    refused = 0
    for _ in range(4):
        for email in targets:
            status, _ = Client().call(
                "POST", "/api/v1/auth/login", {"email": email, "password": "not-the-password"}
            )
            refused += status == 401
    check("twelve wrong passwords are refused (401)", refused == 12, f"{refused} of 12")

    def palisade_detections(rule: str) -> list[dict[str, object]]:
        _, page = engineer.call("GET", f"/api/v1/detections?provenance=LIVE&q={rule}", token=token)
        return [
            d
            for d in (page or {}).get("items", [])
            if d["integration_id"] == indexer_id and d["rule_id"] == rule
        ]

    single: list[dict[str, object]] = []
    found: list[dict[str, object]] = []
    for _ in range(24):  # export (30 s tick) -> agent -> manager -> indexer: a minute or two
        engineer.call("POST", f"{ibase}/sync", token=token)
        single = single or palisade_detections(FAILED_SIGN_IN_RULE)
        found = palisade_detections(BRUTE_FORCE_RULE)
        if found:
            break
        time.sleep(15)
    # Two checks, so a failure says where the chain stopped: nothing from the audit trail reached
    # Wazuh (export, agent, rules), or single events did but the correlation rule did not fire.
    check(
        "a failed sign-in reaches Wazuh and comes back as rule 100201",
        bool(single),
    )
    check(
        "the burst comes back as Palisade's brute-force detection (rule 100202)",
        bool(found),
    )
    if not found:
        return
    detection = found[0]
    print(f"        {detection['severity']}: {detection['title']}")
    check(
        "it is LIVE, mapped to MITRE T1110, and raised on the palisade-forged audit agent",
        detection["provenance"] == "LIVE"
        and any(str(t).startswith("T1110") for t in detection["mitre_techniques"])  # type: ignore[attr-defined]
        and detection["host_name"] == "palisade-forged",
        str(detection),
    )
    check(
        f"the alert is this tenant's own ({tenant} appears in the event)",
        tenant in str(detection.get("full_log") or ""),
        str(detection.get("full_log"))[:200],
    )


if __name__ == "__main__":
    raise SystemExit(main())

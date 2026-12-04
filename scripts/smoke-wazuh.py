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
  5b. remediation deadlines (ADR-0013): every finding has one when it opens; after
     `refresh-intel` reads the real CISA and FIRST feeds, Log4Shell (a real CVE on a fixture
     package) is in KEV and due in three days with forensic triage; an engineer records a host's
     internet exposure. PALISADE_SMOKE_INTEL=0 skips the feeds (no internet);
  5c. a risk exception (ADR-0014): an engineer asks, a Vulnerability Manager approves, the
     finding shows it with its deadline unchanged; Log4Shell (forensic triage) is refused;
  6. Palisade's own audit trail in Wazuh (ADR-0011), including rules 100214 (a host marked
     internal) and 100215 (a risk exception granted): a burst of failed sign-ins from one address
     comes back from the indexer as the Palisade brute-force detection (rule 100202), LIVE, in
     this tenant only.

Everything happens in a throwaway tenant, so a run never adds accounts or integrations to the
real lab tenant. Set PALISADE_SMOKE_AUDIT_ALERTS=0 to skip step 6 (a stand-in Wazuh has no agent
reading the audit export).
"""

from __future__ import annotations

import importlib.util
import json
import os
import secrets
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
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
    smoke.log_to("smoke-wazuh")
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
    # A second person, for the four-eyes risk exception (ADR-0014).
    status, issued = admin.call(
        "POST",
        "/api/v1/users",
        {
            "email": f"vuln-manager-{run}@example.com",
            "display_name": "Smoke Vulnerability Manager",
            "role": "VULNERABILITY_MANAGER",
        },
        admin_token,
    )
    check(f"{tenant}: administrator creates a Vulnerability Manager", status == 201, str(status))
    manager, manager_creds = smoke.finish_setup(
        issued["user"]["email"], issued["temporary_password"], tenant
    )
    next_totp_step()
    manager_token = smoke.mfa_sign_in(manager, manager_creds, tenant)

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
    started = time.monotonic()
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
        f"{list(hosts)} after waiting {time.monotonic() - started:.0f} s",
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
    started = time.monotonic()
    for _ in range(16):  # a fresh lab writes its first alerts within a few minutes
        status, sync = engineer.call("POST", f"{ibase}/sync", token=token)
        status, page = engineer.call("GET", "/api/v1/detections?provenance=LIVE", token=token)
        detections = [d for d in page.get("items", []) if d["integration_id"] == indexer["id"]]
        if detections:
            break
        time.sleep(15)
    check(
        "a sync brings Wazuh's alerts into Detections",
        bool(detections),
        f"{sync} after waiting {time.monotonic() - started:.0f} s",
    )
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

    vulnerabilities(engineer, token, ibase)
    fixture_vulnerabilities(engineer, token, run, (manager, manager_token))
    exposure(engineer, token)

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


def vulnerabilities(engineer: Client, token: str, ibase: str) -> None:
    """The indexer sync reads Wazuh's own vulnerability state indices completely (ADR-0012).

    How many findings that gives depends on the lab: the official agent images are kept
    patched, so a healthy lab often has none. That is reported, not checked; the lifecycle is
    checked against a fixture index instead (``fixture_vulnerabilities``)."""
    status, out = engineer.call("POST", f"{ibase}/sync", token=token)
    v = out.get("vulnerabilities") if isinstance(out, dict) else None
    check(
        "the indexer sync reads Wazuh's vulnerability indices completely, as the read-only user",
        status == 200 and isinstance(v, dict) and v["complete"] is True,
        str(v),
    )
    if isinstance(v, dict):
        print(
            f"        Wazuh reports {v['total']} findings in this lab"
            + ("" if v["total"] else " (its agents' packages have no known CVEs)")
        )


FIXTURE_PACKAGE = "palisade-smoke-fixture"
FIXTURE_HOST, FIXTURE_AGENT = "smoke-fixture", "990"
# More than one scroll page (Palisade reads 1,000 per page), so paging is proven too.
FIXTURE_BULK = int(os.environ.get("PALISADE_SMOKE_FIXTURE_BULK", "1200"))


def fixture_doc(
    cve: str, package: str, version: str, severity: str, score: float, condition: str
) -> dict[str, object]:
    """One finding shaped as Wazuh 4.14 stores it, on the synthetic smoke-fixture host."""
    return {
        "_id": f"{FIXTURE_AGENT}_{package}-{version}-x86_64_{cve}",
        "_source": {
            "agent": {"id": FIXTURE_AGENT, "name": FIXTURE_HOST, "type": "Wazuh"},
            "package": {
                "name": package,
                "version": version,
                "architecture": "x86_64",
                "path": f"/opt/{package}",
                "type": "rpm",
            },
            "vulnerability": {
                "id": cve,
                "severity": severity,
                "score": {"base": score, "version": "3.1"},
                "category": "Packages",
                "classification": "CVSS",
                "enumeration": "CVE",
                "description": "Palisade Forged smoke test fixture: not a real vulnerability.",
                "detected_at": "2026-11-30T00:00:00.000Z",
                "published_at": "2099-01-01T00:00:00Z",
                "reference": "https://example.invalid/palisade-smoke-fixture",
                "under_evaluation": False,
                "scanner": {
                    "vendor": "Wazuh",
                    "condition": condition,
                    "source": "Palisade Forged smoke test",
                },
            },
            "wazuh": {
                "cluster": {"name": "wazuh.manager"},
                "schema": {"version": "1.0"},
            },
        },
    }


def fixture(*args: str, documents: list[dict[str, object]] | None = None) -> None:
    """scripts/wazuh.sh fixture: writes and removes only the named palisade-fixture- index."""
    stdin = "".join(json.dumps(d) + "\n" for d in documents) if documents is not None else None
    result = subprocess.run(  # noqa: S603 - a fixed script of this repository
        [str(HERE / "wazuh.sh"), "fixture", *args],
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        sys.exit(f"wazuh.sh fixture {args[0]} failed: {result.stderr.strip()}")


def fixture_vulnerabilities(
    engineer: Client, token: str, run: str, approver: tuple[Client, str]
) -> None:
    """Findings open, resolve and reopen, read through the real indexer as the read-only user,
    from a fixture index this run writes and then removes (ADR-0012). Only an integration
    registered with this index reads it, so no other tenant ever sees these findings."""
    index = f"palisade-fixture-vulnerabilities-{run}"
    fixed = fixture_doc(
        "CVE-2099-90001",
        FIXTURE_PACKAGE,
        "1.0.0",
        "Critical",
        9.8,
        "Package less than 1.0.1",
    )
    high = fixture_doc(
        "CVE-2099-90002",
        FIXTURE_PACKAGE,
        "1.0.0",
        "High",
        7.5,
        "Package less than 1.0.1",
    )
    unfixed = fixture_doc(
        "CVE-2099-90003",
        f"{FIXTURE_PACKAGE}-tools",
        "2.0.0",
        "Medium",
        5.3,
        "Package less than or equal to 2.0.0",
    )
    bulk = [
        fixture_doc(
            f"CVE-2099-{n:05d}",
            f"{FIXTURE_PACKAGE}-bulk",
            "3.0.0",
            "Low",
            3.1,
            "Package less than 3.0.1",
        )
        for n in range(FIXTURE_BULK)
    ]
    # A real CVE on a synthetic package: the finding is the fixture's, but what CISA and FIRST
    # say about Log4Shell is real, so the deadline check reads the real feeds (ADR-0013).
    log4shell = fixture_doc(
        LOG4SHELL,
        f"{FIXTURE_PACKAGE}-log4j",
        "2.14.1",
        "Critical",
        10.0,
        "Package less than 2.15.0",
    )
    fixture("load", index, documents=[fixed, high, unfixed, log4shell, *bulk])
    try:
        fixture_lifecycle(engineer, token, run, index, unfixed, approver)
    finally:
        fixture("drop", index)


def fixture_lifecycle(
    engineer: Client,
    token: str,
    run: str,
    index: str,
    unfixed: dict[str, object],
    approver: tuple[Client, str],
) -> None:
    expected = 4 + FIXTURE_BULK
    status, created = engineer.call(
        "POST",
        "/api/v1/integrations",
        {
            "connector": "wazuh_indexer",
            "name": f"Wazuh indexer fixture {run}",
            "mode": "LIVE",
            "base_url": INDEXER_URL,
            "credential": f"palisade:{lab_setting('PALISADE_INDEXER_PASSWORD')}",
            "vulnerability_index": index,
        },
        token,
    )
    check(
        "an indexer registered with this run's fixture index reads that index alone",
        status == 201 and created.get("vulnerability_index") == index,
        str(created),
    )
    base = f"/api/v1/integrations/{created['id']}"
    engineer.call("PUT", f"{base}/tls/pin", {"sha256": server_fingerprint("indexer")}, token)

    def sync() -> dict[str, object]:
        status, out = engineer.call("POST", f"{base}/sync", token=token)
        v = out.get("vulnerabilities") if status == 200 and isinstance(out, dict) else None
        return v if isinstance(v, dict) else {"error": out}

    v = sync()
    # The worker may sync this integration between these steps too, so every check below is on
    # the state after a sync (open_now, a finding's status and history), never on one sync's
    # counts of what changed.
    check(
        f"a sync opens all {expected} fixture findings, read over several pages",
        v.get("complete") is True and v.get("open_now") == expected,
        str(v),
    )
    print(f"        {v.get('detail')}")
    _, page = engineer.call(
        "GET",
        f"/api/v1/vulnerabilities?package={FIXTURE_PACKAGE}&limit=50",
        token=token,
    )
    items = [i for i in (page or {}).get("items", []) if i["integration_id"] == created["id"]]
    by_cve = {i["cve"]: i for i in items}
    check(
        "fixture findings are LIVE, on the smoke-fixture host, with the fixed version Wazuh names",
        bool(items)
        and all(i["provenance"] == "LIVE" and i["host_name"] == FIXTURE_HOST for i in items)
        and by_cve.get("CVE-2099-90001", {}).get("fixed_version") == "1.0.1",
        str([(i["cve"], i["fixed_version"]) for i in items]),
    )
    _, groups = engineer.call(
        "GET", f"/api/v1/vulnerabilities/by-package?q={FIXTURE_PACKAGE}", token=token
    )
    named = {g["package_name"]: g for g in (groups or {}).get("items", [])}
    tools = named.get(f"{FIXTURE_PACKAGE}-tools", {})
    check(
        "they group into one remediation per package, with no fix claimed where Wazuh names none",
        named.get(FIXTURE_PACKAGE, {}).get("finding_count") == 2
        and tools.get("finding_count") == 1
        and tools.get("fixed_version") is None,
        str({k: (g.get("finding_count"), g.get("fixed_version")) for k, g in named.items()}),
    )

    deadlines(engineer, token, created["id"])
    risk_exception(engineer, token, approver, created["id"])
    report(engineer, token, approver)

    def the_unfixed_finding() -> dict[str, object]:
        _, page = engineer.call(
            "GET", "/api/v1/vulnerabilities?cve=CVE-2099-90003&status=all", token=token
        )
        mine = [i for i in (page or {}).get("items", []) if i["integration_id"] == created["id"]]
        if not mine:
            return {}
        _, detail = engineer.call("GET", f"/api/v1/vulnerabilities/{mine[0]['id']}", token=token)
        return detail if isinstance(detail, dict) else {}

    fixture("delete", index, str(unfixed["_id"]))
    v = sync()
    gone = the_unfixed_finding()
    check(
        "a finding gone from a complete read is resolved",
        v.get("complete") is True
        and v.get("open_now") == expected - 1
        and gone.get("status") == "resolved",
        f"{v} {gone.get('status')}",
    )
    fixture("load", index, documents=[unfixed])
    v = sync()
    back = the_unfixed_finding()
    events = [e["kind"] for e in back.get("events") or []]  # type: ignore[union-attr]
    check(
        "the same finding back again is reopened, with the history opened, resolved, reopened",
        v.get("open_now") == expected
        and back.get("status") == "open"
        and events == ["opened", "resolved", "reopened"],
        f"{v} {back.get('status')} {events}",
    )

    fixture("drop", index)
    v = sync()
    check(
        "an index that disappears is an incomplete read, and resolves nothing",
        v.get("complete") is False and v.get("open_now") == expected,
        str(v),
    )


LOG4SHELL = "CVE-2021-44228"  # in CISA KEV since 2021-12-10


def deadlines(engineer: Client, token: str, integration_id: str) -> None:
    """BOD 26-04 deadlines from the real public feeds (ADR-0013): Palisade reads CISA KEV,
    CISA Vulnrichment and FIRST EPSS from the internet, and Log4Shell, on a host whose exposure
    nobody has set, must get three days with forensic triage."""
    _, page = engineer.call("GET", "/api/v1/vulnerabilities?limit=500", token=token)
    mine = [i for i in (page or {}).get("items", []) if i["integration_id"] == integration_id]
    check(
        "every fixture finding has a deadline as soon as it opens",
        bool(mine) and all(i["remediation_tier"] and i["remediation_basis"] for i in mine),
        str({i["remediation_tier"] for i in mine}),
    )
    if os.environ.get("PALISADE_SMOKE_INTEL", "1") == "0":
        print("  SKIP  the public feeds (PALISADE_SMOKE_INTEL=0)")
        return
    # Exit status 1 only says a feed failed; the checks below say which, and whether it matters.
    result = subprocess.run(  # noqa: S603 - a fixed command of this repository
        [*smoke.CLI, "refresh-intel", "--force"],
        capture_output=True,
        text=True,
        check=False,
    )
    print(f"        {(result.stdout or result.stderr).strip()[:300]}")
    _, page = engineer.call("GET", f"/api/v1/vulnerabilities?cve={LOG4SHELL}", token=token)
    found = [i for i in (page or {}).get("items", []) if i["integration_id"] == integration_id]
    log4shell = found[0] if found else {}
    check(
        "Log4Shell is in CISA KEV, read from the internet, since 2021-12-10",
        log4shell.get("kev") is True and log4shell.get("kev_date_added") == "2021-12-10",
        str({k: log4shell.get(k) for k in ("kev", "kev_date_added")}),
    )
    check(
        "so its deadline is three days, with forensic triage, and says why",
        log4shell.get("remediation_tier") == "3d_triage"
        and log4shell.get("forensic_triage") is True
        and "in KEV since 2021-12-10" in str(log4shell.get("remediation_basis")),
        str(log4shell.get("remediation_basis")),
    )
    _, status = engineer.call("GET", "/api/v1/vulnerabilities/intelligence", token=token)
    feeds = {f["feed"]: f for f in (status or {}).get("feeds", [])}
    check(
        "the KEV catalog's version and source are recorded",
        bool(feeds.get("kev", {}).get("version"))
        and str(feeds.get("kev", {}).get("detail", "")).startswith("read from"),
        str(feeds.get("kev")),
    )
    if log4shell.get("epss") is not None:
        check("FIRST's EPSS score arrived", 0 < float(log4shell["epss"]) <= 1, str(log4shell))
        print(f"        EPSS {log4shell['epss']}, percentile {log4shell.get('epss_percentile')}")
    else:
        # FIRST's API is a convenience for ordering, not an input to the deadline.
        print(f"  SKIP  EPSS ({feeds.get('epss', {}).get('detail')})")


def risk_exception(
    engineer: Client, token: str, approver: tuple[Client, str], integration_id: str
) -> None:
    """An engineer asks to accept a finding's risk; a Vulnerability Manager approves it on
    Approvals; the finding then shows the exception, its deadline unchanged (ADR-0014)."""
    manager, manager_token = approver

    def mine(path: str) -> list[dict[str, object]]:
        _, page = engineer.call("GET", path, token=token)
        return [i for i in (page or {}).get("items", []) if i["integration_id"] == integration_id]

    high = mine("/api/v1/vulnerabilities?cve=CVE-2099-90002")
    if not high:
        check("the fixture's high finding is there to except", False)
        return
    finding = high[0]
    reason = "Smoke test: the fixture package has no fixed build yet."
    status, asked = engineer.call(
        "POST",
        f"/api/v1/vulnerabilities/{finding['id']}/exceptions",
        {"reason": reason, "days": 30},
        token,
    )
    check(
        "an engineer asks to accept a finding's risk for 30 days; it waits for approval",
        status == 202 and asked.get("status") == "PENDING",
        f"{status} {asked}",
    )
    status, _ = engineer.call("POST", f"/api/v1/approvals/{asked.get('id')}/approve", {}, token)
    check("the engineer cannot approve it", status in (403, 404, 409), str(status))
    status, approved = manager.call(
        "POST", f"/api/v1/approvals/{asked.get('id')}/approve", {}, manager_token
    )
    check(
        "a Vulnerability Manager approves it on Approvals",
        status == 200 and approved.get("status") == "APPROVED",
        f"{status} {approved}",
    )
    _, detail = engineer.call("GET", f"/api/v1/vulnerabilities/{finding['id']}", token=token)
    exception = (detail or {}).get("exception") or {}
    check(
        "the finding shows the exception in force, approved by someone else, deadline unchanged",
        exception.get("status") == "active"
        and exception.get("days") == 30
        and exception.get("approved_by") != exception.get("requested_by")
        and detail.get("due_at") == finding["due_at"],
        str(exception),
    )
    if os.environ.get("PALISADE_SMOKE_INTEL", "1") != "0":
        log4shell = mine(f"/api/v1/vulnerabilities?cve={LOG4SHELL}")
        if log4shell:
            status, body = engineer.call(
                "POST",
                f"/api/v1/vulnerabilities/{log4shell[0]['id']}/exceptions",
                {"reason": "Smoke test: this must be refused outright.", "days": 7},
                token,
            )
            check(
                "an exception for Log4Shell (forensic triage) is refused outright",
                status == 409
                and (body or {}).get("error", {}).get("code") == "triage_not_exceptable",
                f"{status} {body}",
            )


def report(engineer: Client, token: str, approver: tuple[Client, str]) -> None:
    """The manager report counts this run's deadlines, the exception among them, and its export
    is the evidence behind the numbers (ADR-0015)."""
    manager, manager_token = approver
    today = datetime.now(UTC).date()
    period = f"from={today - timedelta(days=1)}&to={today + timedelta(days=100)}"
    status, body = engineer.call("GET", f"/api/v1/reports/vulnerabilities?{period}", token=token)
    outcomes = (body or {}).get("outcomes", {})
    check(
        "the manager report counts this run's deadlines, with the accepted risk shown apart",
        status == 200 and outcomes.get("due", 0) > 0 and outcomes.get("excepted", 0) >= 1,
        str(outcomes),
    )
    status, text = manager.call_text(
        "GET", f"/api/v1/reports/vulnerabilities/export?{period}", token=manager_token
    )
    rows = [line.split(",") for line in text.splitlines()] if status == 200 else []
    check(
        "a Vulnerability Manager exports the evidence: the excepted finding is a row, as excepted",
        bool(rows)
        and rows[0][:2] == ["cve", "package"]
        and any(r[0] == "CVE-2099-90002" and "excepted" in r for r in rows[1:]),
        f"{status} {text[:200]}",
    )
    status, _ = engineer.call(
        "GET", f"/api/v1/reports/vulnerabilities/export?{period}", token=token
    )
    check("an engineer cannot export it (reports:export)", status == 403, str(status))


def exposure(engineer: Client, token: str) -> None:
    """A person says whether a host is internet-facing; it is recorded and shown (ADR-0013)."""
    _, assets = engineer.call("GET", "/api/v1/assets?q=lab-linux-01", token=token)
    items = (assets or {}).get("items", [])
    if not items:
        print("  SKIP  internet exposure (lab-linux-01 is not in Assets)")
        return
    status, changed = engineer.call(
        "PUT",
        f"/api/v1/assets/{items[0]['id']}/exposure",
        {"exposure": "internal", "reason": "smoke test: a lab container"},
        token,
    )
    check(
        "an engineer records that lab-linux-01 is internal, and it shows who said so",
        status == 200
        and changed.get("exposure") == "internal"
        and bool(changed.get("exposure_set_by")),
        str(changed),
    )


FAILED_SIGN_IN_RULE = "100201"
BRUTE_FORCE_RULE = "100202"
EXPOSURE_RELAXED_RULE = "100214"
EXCEPTION_GRANTED_RULE = "100215"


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
    relaxed: list[dict[str, object]] = []
    excepted: list[dict[str, object]] = []
    started = time.monotonic()
    for _ in range(24):  # export (30 s tick) -> agent -> manager -> indexer: a minute or two
        engineer.call("POST", f"{ibase}/sync", token=token)
        single = single or palisade_detections(FAILED_SIGN_IN_RULE)
        found = found or palisade_detections(BRUTE_FORCE_RULE)
        relaxed = relaxed or palisade_detections(EXPOSURE_RELAXED_RULE)
        excepted = excepted or palisade_detections(EXCEPTION_GRANTED_RULE)
        if found and relaxed and excepted:
            break
        time.sleep(15)
    waited = f"not back after waiting {time.monotonic() - started:.0f} s"
    # Earlier in this run a host was marked internal and a risk exception was granted: both must
    # reach the people watching Wazuh, not only the people who did them.
    check(
        "marking a host internal comes back from Wazuh as rule 100214",
        bool(relaxed),
        str(relaxed[0]["title"]) if relaxed else waited,
    )
    check(
        "granting a risk exception comes back from Wazuh as rule 100215, naming the CVE",
        bool(excepted) and "CVE-2099-90002" in str(excepted[0]["title"]),
        str(excepted[0]["title"]) if excepted else waited,
    )
    # Two checks, so a failure says where the chain stopped: nothing from the audit trail reached
    # Wazuh (export, agent, rules), or single events did but the correlation rule did not fire.
    check(
        "a failed sign-in reaches Wazuh and comes back as rule 100201",
        bool(single),
        waited,
    )
    check(
        "the burst comes back as Palisade's brute-force detection (rule 100202)",
        bool(found),
        waited,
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

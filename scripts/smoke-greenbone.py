#!/usr/bin/env python3
"""End to end against Greenbone (`make dev`, then `make greenbone`). Standard library only.

As a person would, through the browser entry point (ADR-0017):
  1. an administrator creates a Security Engineer, who finishes setup and signs in with MFA;
  2. the engineer registers the lab's Greenbone (https://greenbone-gmp:9390, the read-only
     `palisade` Observer that `make greenbone` created). Until the certificate is trusted, the
     CA check refuses the connection before any login is sent;
  3. the engineer reads the certificate through Palisade Forged and compares it with the one
     `make greenbone` made; a wrong fingerprint is refused; the right one is pinned;
  4. the health check signs in as the Observer and counts the scan tasks it may read;
  5. a fixture report is imported into Greenbone: Log4Shell, found by a real Greenbone test from
     the lab's own feed, on 192.0.2.10 (a documentation address, never a real host). A sync opens
     it as a LIVE network finding with a deadline;
  6. a second report scans the same host and finds nothing: the next sync resolves the finding,
     because its host was scanned again. Then the fixture is deleted, and nothing reopens.

Everything happens in a throwaway tenant. With PALISADE_GREENBONE_CONTROL set (CI's stand-in
gvmd, backend/tests/fake_gmp.py), the fixture is arranged through the stand-in's control port
instead of scripts/greenbone.sh.
"""

from __future__ import annotations

import importlib.util
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("smoke_auth", HERE / "smoke-auth.py")
if spec is None or spec.loader is None:
    sys.exit("scripts/smoke-auth.py is missing")
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)
check, Client = smoke.check, smoke.Client

STATE = HERE.parent / "lab" / "greenbone" / "state" / "greenbone.env"
GMP_URL = os.environ.get("PALISADE_GREENBONE_URL", "https://greenbone-gmp:9390")
CONTROL = os.environ.get("PALISADE_GREENBONE_CONTROL")  # the stand-in's, in CI
TEST_HOST = "192.0.2.10"
LOG4SHELL = "CVE-2021-44228"


def lab_setting(name: str) -> str:
    if given := os.environ.get(name):
        return given
    if not STATE.exists():
        sys.exit("Greenbone is not set up here: run make greenbone first.")
    for line in STATE.read_text().splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1]
    sys.exit(f"{name} is missing from {STATE}: run make greenbone again.")


def control(path: str, body: dict[str, object] | None = None) -> dict[str, object]:
    assert CONTROL is not None  # noqa: S101 - only called in stand-in mode
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(  # noqa: S310 - the stand-in's local control port
        f"{CONTROL}{path}", data=data, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310  # nosec B310
        result: dict[str, object] = json.loads(response.read())
        return result


def fingerprint() -> str:
    if given := os.environ.get("PALISADE_GREENBONE_FINGERPRINT"):
        return given
    if CONTROL:
        return str(control("/")["sha256"])
    result = subprocess.run(  # noqa: S603 - a fixed script of this repository
        [str(HERE / "greenbone.sh"), "fingerprint"], capture_output=True, text=True, check=False
    )
    if result.returncode != 0:
        sys.exit(f"Could not read the GMP relay's certificate: {result.stderr.strip()}")
    return result.stdout.strip()


class Fixture:
    """The smoke test's imported report: on the lab through greenbone.sh, or on the stand-in."""

    def __init__(self, run: str) -> None:
        self.name = f"smoke-{run}"
        self.task_id: str | None = None

    def _sh(self, action: str) -> None:
        result = subprocess.run(  # noqa: S603 - a fixed script of this repository
            [str(HERE / "greenbone.sh"), "fixture", action, self.name],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            sys.exit(f"greenbone.sh fixture {action} failed: {result.stderr.strip()}")
        print(f"        {result.stdout.strip()}")

    def load(self) -> None:
        if CONTROL is None:
            self._sh("load")
            return
        finding = {"host": TEST_HOST, "cves": [LOG4SHELL], "port": "8080/tcp", "severity": 10.0,
                   "name": "Apache Log4j Remote Code Execution (Log4Shell)"}  # fmt: skip
        out = control("/task", {"name": f"palisade-fixture-{self.name}", "hosts": [TEST_HOST],
                                "results": [finding]})  # fmt: skip
        self.task_id = str(out["task_id"])

    def rescan_clean(self) -> None:
        if CONTROL is None:
            self._sh("rescan")
            return
        control("/rescan", {"task_id": self.task_id, "hosts": [TEST_HOST], "results": []})

    def delete(self) -> None:
        if CONTROL is None:
            self._sh("delete")


def next_totp_step() -> None:
    time.sleep(30 - time.time() % 30 + 1)


def main() -> int:
    smoke.log_to("smoke-greenbone")
    print(f"Palisade Forged Greenbone smoke test against {smoke.WEB}")
    run = secrets.token_hex(3)
    password = lab_setting("PALISADE_GREENBONE_PASSWORD")
    expected = fingerprint().replace(":", "").lower()

    tenant = f"smoke-greenbone-{run}"
    smoke.cli(
        smoke.OWNER_CLI, "create-tenant", "--slug", tenant, "--name", f"Smoke Greenbone {run}"
    )
    check(f"{tenant}: a throwaway tenant for this run", True)
    admin, admin_creds = smoke.onboard(f"greenbone-admin-{run}@example.com", tenant)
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

    # 2. Register; before the certificate is trusted, no login is sent.
    status, integration = engineer.call(
        "POST",
        "/api/v1/integrations",
        {
            "connector": "openvas",
            "name": f"Greenbone lab {run}",
            "mode": "LIVE",
            "base_url": GMP_URL,
            "credential": f"palisade:{password}",
        },
        token,
    )
    check(
        "engineer registers Greenbone with its read-only Observer", status == 201, str(integration)
    )
    base = f"/api/v1/integrations/{integration['id']}"
    status, health = engineer.call("POST", f"{base}/health-check", token=token)
    check(
        "before trusting the certificate, no login is sent (the CA check refuses it)",
        status == 200 and health.get("outcome") == "DOWN" and "pin it" in str(health.get("detail")),
        str(health),
    )
    status, refused = engineer.call("POST", f"{base}/sync", token=token)
    check(
        "and a sync fails at the same check, before any login",
        status == 502 and "TLS verification failed" in str(refused),
        str(refused),
    )

    # 3. Compare, refuse a wrong pin, pin the right one.
    status, cert = engineer.call("POST", f"{base}/tls/inspect", token=token)
    presented = str(cert.get("sha256", "")).replace(":", "").lower()
    check(
        "the certificate Palisade reads is the one make greenbone made",
        status == 200 and presented == expected,
        f"{presented} vs {expected}",
    )
    status, _ = engineer.call("PUT", f"{base}/tls/pin", {"sha256": "ab" * 32}, token)
    check("a fingerprint the relay does not present is refused", status == 409, str(status))
    status, _ = engineer.call("PUT", f"{base}/tls/pin", {"sha256": expected}, token)
    check("the right fingerprint is pinned", status == 200, str(status))

    # 4. Signed in as the Observer.
    status, health = engineer.call("POST", f"{base}/health-check", token=token)
    detail = str(health.get("detail"))
    check(
        "the health check signs in to Greenbone as the Observer",
        status == 200 and health.get("outcome") == "HEALTHY" and "signed in as palisade" in detail,
        detail,
    )
    print(f"        {detail}")

    fixture = Fixture(run)
    try:
        lifecycle(engineer, token, base, fixture)
    finally:
        fixture.delete()  # the lab is left as it was found, even after a failure
    if smoke.failures:
        print(f"{smoke.failures} Greenbone check(s) FAILED")
        return 1
    print("All Greenbone connector checks passed")
    return 0


def lifecycle(engineer: Client, token: str, base: str, fixture: Fixture) -> None:
    def sync() -> dict[str, object]:
        status, out = engineer.call("POST", f"{base}/sync", token=token)
        if status != 200:
            return {"error": out}
        print(f"        {out.get('detail')}")
        v = out.get("vulnerabilities")
        return v if isinstance(v, dict) else {}

    def the_finding(status: str = "open") -> dict[str, object] | None:
        _, page = engineer.call(
            "GET",
            f"/api/v1/vulnerabilities?kind=network_vulnerability&cve={LOG4SHELL}&status={status}",
            token=token,
        )
        items = [
            v for v in page.get("items", []) if (v.get("network") or {}).get("host_ip") == TEST_HOST
        ]
        return items[0] if items else None

    # 5. The fixture report, imported; a sync opens it.
    fixture.load()
    v = sync()
    finding = the_finding()
    check(
        "a sync opens Log4Shell on the fixture host as a LIVE network finding",
        finding is not None and finding.get("provenance") == "LIVE" and v.get("complete") is True,
        str(v),
    )
    if finding is None:
        return
    network = finding.get("network") or {}
    check(
        "it names where it was found: the address, 8080/tcp, and Greenbone's test",
        network.get("port_label") == "8080/tcp" and bool(network.get("nvt_oid")),
        str(network),
    )
    print(f"        test {network.get('nvt_oid')}: {network.get('nvt_name')}")
    check(
        "it has a deadline as soon as it opens",
        finding.get("remediation_tier") is not None,
        str(finding.get("remediation_basis")),
    )
    print(f"        {finding.get('remediation_tier')}: {finding.get('remediation_basis')}")

    # 6. The host scanned again, nothing found: resolved. Then the fixture is removed.
    fixture.rescan_clean()
    sync()
    resolved = the_finding("resolved")
    check(
        "the host scanned again without it: the finding resolves",
        resolved is not None and resolved.get("resolved_at") is not None,
        str(resolved),
    )
    if resolved is not None:
        _, detail = engineer.call("GET", f"/api/v1/vulnerabilities/{resolved['id']}", token=token)
        kinds = [e.get("kind") for e in detail.get("events", [])]
        check(
            "with its history: opened, then resolved",
            kinds[:2] == ["opened", "resolved"],
            str(kinds),
        )
    fixture.delete()
    sync()
    check(
        "once the fixture is gone, nothing reopens",
        the_finding("open") is None,
        "the finding came back",
    )


if __name__ == "__main__":
    raise SystemExit(main())

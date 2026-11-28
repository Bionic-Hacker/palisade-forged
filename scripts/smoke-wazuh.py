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
     including the lab-linux-01 agent once it has enrolled.

Each run registers a new integration with a unique name.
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


def lab_setting(name: str) -> str:
    if given := os.environ.get(name):
        return given
    if not STATE.exists():
        sys.exit("The Wazuh lab is not set up here: run make wazuh first.")
    for line in STATE.read_text().splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1]
    sys.exit(f"{name} is missing from {STATE}: run make wazuh again.")


def server_fingerprint() -> str:
    if given := os.environ.get("PALISADE_WAZUH_FINGERPRINT"):
        return given
    result = subprocess.run(  # noqa: S603 - a fixed script of this repository
        [str(HERE / "wazuh.sh"), "fingerprint"], capture_output=True, text=True, check=False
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

    admin, admin_creds = smoke.onboard(f"wazuh-admin-{run}@example.com", "lab")
    next_totp_step()
    admin_token = smoke.mfa_sign_in(admin, admin_creds, "lab")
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
    check("lab: administrator creates a Security Engineer", status == 201, str(status))
    engineer, engineer_creds = smoke.finish_setup(
        issued["user"]["email"], issued["temporary_password"], "lab"
    )
    next_totp_step()
    token = smoke.mfa_sign_in(engineer, engineer_creds, "lab")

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

    if smoke.failures:
        print(f"{smoke.failures} Wazuh check(s) FAILED")
        return 1
    print("All Wazuh connector checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

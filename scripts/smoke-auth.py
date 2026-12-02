#!/usr/bin/env python3
"""End-to-end identity and tenancy smoke test of a running stack (`make dev` first).

Standard library only, so it runs on any machine with Python 3.10+. Through the browser entry point
(the web container, :8080) it:

  1. provisions two throwaway tenants and an ADMINISTRATOR in each (CLI), so a run never adds
     accounts or tools to a real tenant such as lab
  2. signs each in with the one-time password, changes it, enrolls TOTP MFA, signs in again with
     a TOTP code, and creates a user
  3. proves each tenant sees only its own users, and another tenant's user ID answers 404
  4. proves refresh tokens rotate, and that reusing one revokes the session
  5. verifies every tenant's audit chain (CLI)

Each run creates new accounts with unique addresses in the local database.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shlex
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any

WEB = os.environ.get("PALISADE_WEB_URL")
if not WEB:
    port = ""
    if os.path.exists(".env"):
        match = re.search(r"^PALISADE_WEB_PORT=(\d+)", open(".env").read(), re.M)  # noqa: SIM115
        port = match.group(1) if match else ""
    WEB = f"http://localhost:{port or '8080'}"
CLI = shlex.split(os.environ.get("PALISADE_CLI", "docker compose exec -T api python -m app.cli"))
OWNER_CLI = shlex.split(
    os.environ.get("PALISADE_OWNER_CLI", "docker compose run --rm -T migrate python -m app.cli")
)
COOKIE = "__Host-palisade_refresh"
failures = 0


class _Tee:
    """Everything printed goes to the terminal and to a log file."""

    def __init__(self, stream: Any, path: str) -> None:
        self._stream = stream
        self._file = open(path, "a", encoding="utf-8")  # noqa: SIM115 - open for the whole run

    def write(self, text: str) -> int:
        self._file.write(text)
        self._file.flush()
        return int(self._stream.write(text))

    def flush(self) -> None:
        self._stream.flush()
        self._file.flush()


def log_to(name: str) -> str:
    """Keep this run's output in logs/<name>-<UTC time>.log (git-ignored), so a check that fails
    once and passes on a rerun can still be looked at afterwards."""
    folder = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs")
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, f"{name}-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}.log")
    sys.stdout = _Tee(sys.stdout, path)
    print(f"(this run is also written to {os.path.relpath(path)})")
    return path


def check(description: str, ok: bool, detail: str = "") -> None:
    global failures
    print(
        f"  {'PASS' if ok else 'FAIL'}  {description}"
        + (f"  ({detail})" if detail and not ok else "")
    )
    failures += 0 if ok else 1


def totp(secret: str, at: float | None = None) -> str:
    """RFC 6238 TOTP (SHA-1, 30-second steps, 6 digits), as authenticator apps compute it."""
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    counter = int((at or time.time()) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


class Client:
    """One browser-like client: same-origin headers, the refresh cookie kept by hand (the stdlib
    cookie jar will not send a Secure cookie over plain http, even to localhost)."""

    def __init__(self) -> None:
        self.refresh: str | None = None

    def _send(
        self,
        method: str,
        path: str,
        body: Any = None,
        token: str | None = None,
        cookie: str | None = None,
    ) -> tuple[int, bytes]:
        headers = {"Accept": "application/json", "Origin": WEB, "X-Palisade-CSRF": "1"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        refresh = cookie if cookie is not None else self.refresh
        if refresh:
            headers["Cookie"] = f"{COOKIE}={refresh}"
        if not WEB.startswith(("http://", "https://")):
            raise SystemExit("PALISADE_WEB_URL must be an http(s) URL")
        # Scheme checked above: only http(s), never file: or custom schemes.
        request = urllib.request.Request(  # noqa: S310
            f"{WEB}{path}", data=data, method=method, headers=headers
        )
        try:
            with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310
                status, raw, set_cookie = (
                    response.status,
                    response.read(),
                    response.headers.get_all("Set-Cookie"),
                )
        except urllib.error.HTTPError as error:
            status, raw, set_cookie = error.code, error.read(), error.headers.get_all("Set-Cookie")
        for header in set_cookie or []:
            if header.startswith(f"{COOKIE}="):
                self.refresh = header.split(";", 1)[0].split("=", 1)[1]
        return status, raw

    def call(
        self,
        method: str,
        path: str,
        body: Any = None,
        token: str | None = None,
        cookie: str | None = None,
    ) -> tuple[int, Any]:
        status, raw = self._send(method, path, body, token, cookie)
        if not raw:
            return status, None
        try:
            return status, json.loads(raw)
        except ValueError:
            # Not the API answering: typically the web proxy's own error page (502 when it cannot
            # reach the API). Say so, instead of a JSON traceback.
            text = raw.decode("utf-8", "replace").strip().replace("\n", " ")[:200]
            raise SystemExit(
                f"{method} {path} got HTTP {status} that is not from the API: {text}\n"
                "Check that the stack is up (docker compose ps). If only requests through the web "
                "proxy fail, restart it after the API: docker compose restart web"
            ) from None

    def call_text(
        self, method: str, path: str, body: Any = None, token: str | None = None
    ) -> tuple[int, str]:
        """For an answer that is not JSON, such as a CSV export."""
        status, raw = self._send(method, path, body, token)
        return status, raw.decode("utf-8", errors="replace")


def cli(command: list[str], *args: str) -> str:
    result = subprocess.run([*command, *args], capture_output=True, text=True, check=False)  # noqa: S603
    if result.returncode != 0:
        sys.exit(f"CLI failed ({' '.join(args)}): {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


def onboard(email: str, tenant: str) -> tuple[Client, str]:
    """create-admin, then the first sign-in (finish_setup)."""
    out = cli(CLI, "create-admin", "--email", email, "--tenant", tenant)
    one_time = re.search(r"One-time password: (\S+)", out).group(1)  # type: ignore[union-attr]
    return finish_setup(email, one_time, tenant)


def finish_setup(email: str, one_time: str, tenant: str) -> tuple[Client, str]:
    """First sign-in with a one-time password: replace it and enroll MFA."""
    client = Client()
    status, body = client.call("POST", "/api/v1/auth/login", {"email": email, "password": one_time})
    check(f"{tenant}: one-time password signs in", status == 200, str(status))
    token = body["access_token"]
    status, me = client.call("GET", "/api/v1/auth/me", token=token)
    check(
        f"{tenant}: setup is required first (password change, MFA)",
        me.get("pending_steps") == ["mfa_enrollment", "password_change"],
        str(me),
    )
    status, _ = client.call("GET", "/api/v1/users", token=token)
    check(f"{tenant}: nothing else is reachable until setup is done", status == 403, str(status))
    chosen = "Smoke-" + secrets.token_urlsafe(18)
    status, _ = client.call(
        "POST",
        "/api/v1/auth/password/change",
        {"current_password": one_time, "new_password": chosen},
        token,
    )
    check(f"{tenant}: password changed", status == 204, str(status))
    status, enrollment = client.call("POST", "/api/v1/auth/mfa/enroll", token=token)
    secret = enrollment["secret"]
    status, _ = client.call(
        "POST", "/api/v1/auth/mfa/enroll/confirm", {"code": totp(secret)}, token
    )
    check(f"{tenant}: MFA enrolled", status == 200, str(status))
    return client, f"{email}\n{chosen}\n{secret}"


def mfa_sign_in(client: Client, credentials: str, tenant: str) -> str:
    email, password, secret = credentials.split("\n")
    status, body = client.call("POST", "/api/v1/auth/login", {"email": email, "password": password})
    check(
        f"{tenant}: password alone now yields an MFA challenge",
        status == 200 and "challenge_token" in body,
    )
    status, body = client.call(
        "POST",
        "/api/v1/auth/mfa/verify",
        {"challenge_token": body["challenge_token"], "code": totp(secret)},
    )
    check(f"{tenant}: TOTP code completes sign-in", status == 200, str(status))
    return str(body["access_token"])


def main() -> int:
    print(f"Palisade Forged identity and tenancy smoke test against {WEB}")
    run = secrets.token_hex(3)
    # Both tenants are throwaways: the smoke test never adds accounts or tools to a real tenant.
    home = f"smoke-{run}-home"
    slug = f"smoke-{run}"
    cli(OWNER_CLI, "create-tenant", "--slug", home, "--name", f"Smoke {run} home")
    cli(OWNER_CLI, "create-tenant", "--slug", slug, "--name", f"Smoke {run}")
    check("throwaway tenants provisioned by the schema owner", True)

    lab_client, lab_creds = onboard(f"lab-admin-{run}@example.com", home)
    other_client, other_creds = onboard(f"admin-{run}@{slug}.example", slug)

    # A TOTP code is accepted once per 30-second step (replay protection), and enrollment just
    # used the current one. Wait for the next step before signing in with MFA.
    time.sleep(30 - time.time() % 30 + 1)
    lab_token = mfa_sign_in(lab_client, lab_creds, home)
    other_token = mfa_sign_in(other_client, other_creds, slug)

    analyst_email = f"analyst-{run}@example.com"
    status, issued = lab_client.call(
        "POST",
        "/api/v1/users",
        {"email": analyst_email, "display_name": "Smoke Analyst", "role": "SECURITY_ANALYST"},
        lab_token,
    )
    check(
        "home: administrator creates a user with a temporary password", status == 201, str(status)
    )

    status, lab_users = lab_client.call("GET", "/api/v1/users", token=lab_token)
    status, other_users = other_client.call("GET", "/api/v1/users", token=other_token)
    lab_emails = {u["email"] for u in lab_users["items"]}
    other_emails = {u["email"] for u in other_users["items"]}
    check(
        f"{slug}: sees only its own users",
        other_emails == {f"admin-{run}@{slug}.example"},
        str(other_emails),
    )
    check("home: does not see the other tenant's users", not lab_emails & other_emails)
    lab_admin_id = next(
        u["id"] for u in lab_users["items"] if u["email"] == f"lab-admin-{run}@example.com"
    )
    status, _ = other_client.call("GET", f"/api/v1/users/{lab_admin_id}", token=other_token)
    check(f"{slug}: another tenant's user ID answers 404", status == 404, str(status))

    # Permissions (Slice 3): the analyst signs in for real and is held to the analyst's rights.
    # Before the refresh checks below: reuse detection deliberately revokes the home session.
    status, admin_me = lab_client.call("GET", "/api/v1/auth/me", token=lab_token)
    check(
        "home: the administrator's profile lists users:manage",
        "users:manage" in admin_me.get("permissions", []),
        str(admin_me.get("permissions")),
    )
    check(
        "home: the profile names its own tenant (for the interface's header)",
        (admin_me.get("tenant") or {}).get("slug") == home,
        str(admin_me.get("tenant")),
    )
    analyst_client, analyst_creds = finish_setup(
        analyst_email, issued["temporary_password"], "home analyst"
    )
    # A second home-tenant administrator, for four-eyes approvals (Slice 4). The CLI is the break-glass
    # path: through the API, granting administrator access itself needs a second approver.
    out = cli(CLI, "create-admin", "--email", f"approver-{run}@example.com", "--tenant", home)
    one_time = re.search(r"One-time password: (\S+)", out).group(1)  # type: ignore[union-attr]
    approver_client, approver_creds = finish_setup(
        f"approver-{run}@example.com", one_time, "home approver"
    )
    # Two security engineers, for the integration registry and its four-eyes rule (Slice 5).
    engineers = []
    for n in (1, 2):
        status, made = lab_client.call(
            "POST",
            "/api/v1/users",
            {
                "email": f"engineer{n}-{run}@example.com",
                "display_name": f"Smoke Engineer {n}",
                "role": "SECURITY_ENGINEER",
            },
            lab_token,
        )
        engineers.append(
            finish_setup(made["user"]["email"], made["temporary_password"], f"home engineer {n}")
        )
    time.sleep(30 - time.time() % 30 + 1)  # next TOTP step (see above), shared by all
    analyst_token = mfa_sign_in(analyst_client, analyst_creds, "home analyst")
    approver_token = mfa_sign_in(approver_client, approver_creds, "home approver")
    status, analyst_me = analyst_client.call("GET", "/api/v1/auth/me", token=analyst_token)
    perms = analyst_me.get("permissions", [])
    check(
        "home analyst: profile lists analyst permissions only",
        "alerts:triage" in perms and "users:read" not in perms and "users:manage" not in perms,
        str(perms),
    )
    status, _ = analyst_client.call("GET", "/api/v1/users", token=analyst_token)
    check("home analyst: listing accounts is refused (403)", status == 403, str(status))
    status, _ = analyst_client.call("GET", "/api/v1/audit-logs", token=analyst_token)
    check("home analyst: reading the audit log is refused (403)", status == 403, str(status))
    status, _ = analyst_client.call(
        "GET", f"/api/v1/users/{issued['user']['id']}", token=analyst_token
    )
    check("home analyst: can read their own record", status == 200, str(status))
    status, denials = lab_client.call(
        "GET", "/api/v1/audit-logs?action=authz.denied", token=lab_token
    )
    denied = [
        e
        for e in (denials.get("items", []) if status == 200 else [])
        if e.get("actor_id") == issued["user"]["id"]
    ]
    check(
        "home: both of the analyst's refusals are in the audit log",
        sorted(e["resource_id"] for e in denied) == ["GET /api/v1/audit-logs", "GET /api/v1/users"],
        str([e.get("resource_id") for e in denied]),
    )

    # Four-eyes approvals (Slice 4): promoting the analyst waits for a second administrator.
    analyst_id = issued["user"]["id"]
    status, pending = lab_client.call(
        "PATCH",
        f"/api/v1/users/{analyst_id}",
        {"role": "ADMINISTRATOR", "reason": "smoke test"},
        lab_token,
    )
    check(
        "home: granting administrator access becomes a pending request (202)",
        status == 202 and pending.get("status") == "PENDING",
        f"{status} {pending.get('status')}",
    )
    request_id = pending.get("id", "missing")
    status, _ = analyst_client.call("GET", f"/api/v1/approvals/{request_id}", token=analyst_token)
    check("home analyst: cannot see a request about themselves (404)", status == 404, str(status))
    status, own = lab_client.call("POST", f"/api/v1/approvals/{request_id}/approve", {}, lab_token)
    check(
        "home: the requester cannot approve their own request",
        status == 409 and own.get("error", {}).get("code") == "self_approval",
        str(status),
    )
    status, analyst_me = analyst_client.call("GET", "/api/v1/auth/me", token=analyst_token)
    check(
        "home analyst: still an analyst while the request waits",
        analyst_me.get("role") == "SECURITY_ANALYST",
        str(analyst_me.get("role")),
    )
    status, approved = approver_client.call(
        "POST", f"/api/v1/approvals/{request_id}/approve", {"note": "confirmed"}, approver_token
    )
    check(
        "home approver: a second administrator approves",
        status == 200 and approved.get("status") == "APPROVED",
        f"{status} {approved.get('status')}",
    )
    status, record = approver_client.call(
        "GET", f"/api/v1/users/{analyst_id}", token=approver_token
    )
    check(
        "home: the approved change took effect (now an administrator)",
        record.get("role") == "ADMINISTRATOR",
        str(record.get("role")),
    )
    status, _ = analyst_client.call("GET", "/api/v1/auth/me", token=analyst_token)
    check("home analyst: the role change ended their old session (401)", status == 401, str(status))

    first = lab_client.refresh
    status, _ = lab_client.call("POST", "/api/v1/auth/refresh")
    second = lab_client.refresh
    check("refresh rotates the refresh token", status == 200 and second != first, str(status))
    status, _ = lab_client.call("POST", "/api/v1/auth/refresh", cookie=first)
    check("reusing a spent refresh token is refused", status == 401, str(status))
    status, _ = lab_client.call("POST", "/api/v1/auth/refresh", cookie=second)
    check("...and revokes the whole session (the newer token dies too)", status == 401, str(status))

    status, chain = other_client.call("GET", "/api/v1/audit-logs/verify", token=other_token)
    check(
        f"{slug}: audit chain verifies through the API",
        status == 200 and chain["intact"],
        str(chain),
    )
    # Integration registry and provenance (Slice 5).
    (eng1, eng1_creds), (eng2, eng2_creds) = engineers
    eng1_token = mfa_sign_in(eng1, eng1_creds, "home engineer 1")
    eng2_token = mfa_sign_in(eng2, eng2_creds, "home engineer 2")
    status, catalog = eng1.call("GET", "/api/v1/integrations/connectors", token=eng1_token)
    keys = {c["key"] for c in catalog.get("items", [])}
    check(
        "home engineer: the catalog lists the open-source tools",
        {"wazuh", "velociraptor", "fleet", "openvas", "suricata", "zeek", "nuclei"} <= keys,
        str(sorted(keys)),
    )
    status, sim = eng1.call(
        "POST",
        "/api/v1/integrations",
        {"connector": "wazuh", "name": f"Demo Wazuh {run}", "mode": "SIMULATED"},
        eng1_token,
    )
    status, sim_check = eng1.call(
        "POST", f"/api/v1/integrations/{sim.get('id')}/health-check", {}, eng1_token
    )
    check(
        "home engineer: a simulated tool's health check is labelled SIMULATED",
        status == 200
        and sim_check.get("provenance") == "SIMULATED"
        and sim_check.get("source_integration_id") is None,
        f"{status} {sim_check.get('provenance')}",
    )
    secret = f"palisade:smoke-credential-{run}"  # a Wazuh login is username:password
    status, live = eng1.call(
        "POST",
        "/api/v1/integrations",
        {
            "connector": "wazuh",
            "name": f"Wazuh {run}",
            "base_url": "https://169.254.169.254",
            "credential": secret,
        },
        eng1_token,
    )
    check(
        "home engineer: a live tool is registered; its credential is never echoed back",
        status == 201 and live.get("credential_set") is True and secret not in json.dumps(live),
        str(status),
    )
    status, blocked = eng1.call(
        "POST", f"/api/v1/integrations/{live.get('id')}/health-check", {}, eng1_token
    )
    check(
        "home engineer: a probe aimed at the cloud metadata address is refused",
        blocked.get("outcome") == "DOWN" and blocked.get("detail", "").startswith("refused"),
        str(blocked.get("detail")),
    )
    status, asked = eng1.call(
        "POST", f"/api/v1/integrations/{live.get('id')}/disconnect", {}, eng1_token
    )
    check(
        "home engineer: disconnecting a live tool waits for a second engineer (202)",
        status == 202 and asked.get("status") == "PENDING",
        str(status),
    )
    status, _ = eng2.call("POST", f"/api/v1/approvals/{asked.get('id')}/approve", {}, eng2_token)
    status, gone = eng1.call("GET", f"/api/v1/integrations/{live.get('id')}", token=eng1_token)
    check(
        "home engineer 2: approves; the tool is disconnected and its credential destroyed",
        gone.get("status") == "DISCONNECTED" and gone.get("credential_set") is False,
        f"{gone.get('status')} {gone.get('credential_set')}",
    )
    status, _ = approver_client.call(
        "POST",
        "/api/v1/integrations",
        {"connector": "wazuh", "name": "admin attempt", "mode": "SIMULATED"},
        approver_token,
    )
    check("home administrator: can't register tools (403)", status == 403, str(status))

    # Rate limiting (Slice 4): failed sign-ins to one account are throttled, and the real password
    # would not help. A random address, so reruns do not collide; successes never count.
    target = {"email": f"nobody-{run}@example.com", "password": "not the password, clearly"}
    statuses = [lab_client.call("POST", "/api/v1/auth/login", target)[0] for _ in range(10)]
    status, limited = lab_client.call("POST", "/api/v1/auth/login", target)
    check(
        "failed sign-ins to one account are throttled (429 after 10)",
        statuses == [401] * 10 and status == 429,
        f"{statuses[-1]} then {status}",
    )
    check(
        "...with a Retry-After hint",
        "seconds" in limited.get("error", {}).get("message", ""),
        str(limited.get("error")),
    )

    out = cli(CLI, "verify-audit")
    broken = [line for line in out.splitlines() if "BROKEN" in line]
    check("every tenant's audit chain verifies (CLI)", not broken, "; ".join(broken))

    if failures:
        print(f"{failures} check(s) failed")
        return 1
    print("All identity and tenancy checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

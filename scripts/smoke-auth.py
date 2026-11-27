#!/usr/bin/env python3
"""End-to-end identity and tenancy smoke test of a running stack (`make dev` first).

Standard library only, so it runs on any machine with Python 3.10+. Through the browser entry point
(the web container, :8080) it:

  1. provisions a throwaway tenant and an ADMINISTRATOR in it and in the lab tenant (CLI)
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

    def call(
        self,
        method: str,
        path: str,
        body: Any = None,
        token: str | None = None,
        cookie: str | None = None,
    ) -> tuple[int, Any]:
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
        return status, json.loads(raw) if raw else None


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
    slug = f"smoke-{run}"
    cli(OWNER_CLI, "create-tenant", "--slug", slug, "--name", f"Smoke {run}")
    check("tenant provisioned by the schema owner", True)

    lab_client, lab_creds = onboard(f"lab-admin-{run}@example.com", "lab")
    other_client, other_creds = onboard(f"admin-{run}@{slug}.example", slug)

    # A TOTP code is accepted once per 30-second step (replay protection), and enrollment just
    # used the current one. Wait for the next step before signing in with MFA.
    time.sleep(30 - time.time() % 30 + 1)
    lab_token = mfa_sign_in(lab_client, lab_creds, "lab")
    other_token = mfa_sign_in(other_client, other_creds, slug)

    analyst_email = f"analyst-{run}@example.com"
    status, issued = lab_client.call(
        "POST",
        "/api/v1/users",
        {"email": analyst_email, "display_name": "Smoke Analyst", "role": "SECURITY_ANALYST"},
        lab_token,
    )
    check("lab: administrator creates a user with a temporary password", status == 201, str(status))

    status, lab_users = lab_client.call("GET", "/api/v1/users", token=lab_token)
    status, other_users = other_client.call("GET", "/api/v1/users", token=other_token)
    lab_emails = {u["email"] for u in lab_users["items"]}
    other_emails = {u["email"] for u in other_users["items"]}
    check(
        f"{slug}: sees only its own users",
        other_emails == {f"admin-{run}@{slug}.example"},
        str(other_emails),
    )
    check("lab: does not see the other tenant's users", not lab_emails & other_emails)
    lab_admin_id = next(
        u["id"] for u in lab_users["items"] if u["email"] == f"lab-admin-{run}@example.com"
    )
    status, _ = other_client.call("GET", f"/api/v1/users/{lab_admin_id}", token=other_token)
    check(f"{slug}: another tenant's user ID answers 404", status == 404, str(status))

    # Permissions (Slice 3): the analyst signs in for real and is held to the analyst's rights.
    # Before the refresh checks below: reuse detection deliberately revokes the lab session.
    status, admin_me = lab_client.call("GET", "/api/v1/auth/me", token=lab_token)
    check(
        "lab: the administrator's profile lists users:manage",
        "users:manage" in admin_me.get("permissions", []),
        str(admin_me.get("permissions")),
    )
    analyst_client, analyst_creds = finish_setup(
        analyst_email, issued["temporary_password"], "lab analyst"
    )
    # A second lab administrator, for four-eyes approvals (Slice 4). The CLI is the break-glass
    # path: through the API, granting administrator access itself needs a second approver.
    out = cli(CLI, "create-admin", "--email", f"approver-{run}@example.com", "--tenant", "lab")
    one_time = re.search(r"One-time password: (\S+)", out).group(1)  # type: ignore[union-attr]
    approver_client, approver_creds = finish_setup(
        f"approver-{run}@example.com", one_time, "lab approver"
    )
    time.sleep(30 - time.time() % 30 + 1)  # next TOTP step (see above), shared by both
    analyst_token = mfa_sign_in(analyst_client, analyst_creds, "lab analyst")
    approver_token = mfa_sign_in(approver_client, approver_creds, "lab approver")
    status, analyst_me = analyst_client.call("GET", "/api/v1/auth/me", token=analyst_token)
    perms = analyst_me.get("permissions", [])
    check(
        "lab analyst: profile lists analyst permissions only",
        "alerts:triage" in perms and "users:read" not in perms and "users:manage" not in perms,
        str(perms),
    )
    status, _ = analyst_client.call("GET", "/api/v1/users", token=analyst_token)
    check("lab analyst: listing accounts is refused (403)", status == 403, str(status))
    status, _ = analyst_client.call("GET", "/api/v1/audit-logs", token=analyst_token)
    check("lab analyst: reading the audit log is refused (403)", status == 403, str(status))
    status, _ = analyst_client.call(
        "GET", f"/api/v1/users/{issued['user']['id']}", token=analyst_token
    )
    check("lab analyst: can read their own record", status == 200, str(status))
    status, denials = lab_client.call(
        "GET", "/api/v1/audit-logs?action=authz.denied", token=lab_token
    )
    denied = [
        e
        for e in (denials.get("items", []) if status == 200 else [])
        if e.get("actor_id") == issued["user"]["id"]
    ]
    check(
        "lab: both of the analyst's refusals are in the audit log",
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
        "lab: granting administrator access becomes a pending request (202)",
        status == 202 and pending.get("status") == "PENDING",
        f"{status} {pending.get('status')}",
    )
    request_id = pending.get("id", "missing")
    status, _ = analyst_client.call("GET", f"/api/v1/approvals/{request_id}", token=analyst_token)
    check("lab analyst: cannot see a request about themselves (404)", status == 404, str(status))
    status, own = lab_client.call("POST", f"/api/v1/approvals/{request_id}/approve", {}, lab_token)
    check(
        "lab: the requester cannot approve their own request",
        status == 409 and own.get("error", {}).get("code") == "self_approval",
        str(status),
    )
    status, analyst_me = analyst_client.call("GET", "/api/v1/auth/me", token=analyst_token)
    check(
        "lab analyst: still an analyst while the request waits",
        analyst_me.get("role") == "SECURITY_ANALYST",
        str(analyst_me.get("role")),
    )
    status, approved = approver_client.call(
        "POST", f"/api/v1/approvals/{request_id}/approve", {"note": "confirmed"}, approver_token
    )
    check(
        "lab approver: a second administrator approves",
        status == 200 and approved.get("status") == "APPROVED",
        f"{status} {approved.get('status')}",
    )
    status, record = approver_client.call(
        "GET", f"/api/v1/users/{analyst_id}", token=approver_token
    )
    check(
        "lab: the approved change took effect (now an administrator)",
        record.get("role") == "ADMINISTRATOR",
        str(record.get("role")),
    )
    status, _ = analyst_client.call("GET", "/api/v1/auth/me", token=analyst_token)
    check("lab analyst: the role change ended their old session (401)", status == 401, str(status))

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

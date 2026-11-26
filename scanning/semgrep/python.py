# Test cases for python.yml (`semgrep --test scanning/semgrep`). Not imported or executed.
# ruff: noqa
import logging
import os
import pickle
import subprocess

import httpx
import jwt
import requests
import sqlalchemy
import yaml

logger = logging.getLogger(__name__)


def sql(db, name, table):
    # ruleid: palisade-sql-built-from-strings
    sqlalchemy.text(f"SELECT * FROM users WHERE name = '{name}'")
    # ruleid: palisade-sql-built-from-strings
    sqlalchemy.text("SELECT * FROM " + table)
    # ruleid: palisade-sql-built-from-strings
    db.execute("DELETE FROM sessions WHERE id = '%s'" % name)
    # ok: palisade-sql-built-from-strings
    sqlalchemy.text("SELECT * FROM users WHERE name = :name")
    # ok: palisade-sql-built-from-strings
    db.execute(sqlalchemy.text("SELECT 1 WHERE :x"), {"x": name})


def outbound(url):
    # ruleid: palisade-outbound-http-without-egress-guard
    httpx.get(url)
    # ruleid: palisade-outbound-http-without-egress-guard
    requests.post(url, json={})
    # ruleid: palisade-outbound-http-without-egress-guard
    client = httpx.Client(timeout=5)
    return client


def deserialize(blob, text):
    # ruleid: palisade-unsafe-deserialization
    pickle.loads(blob)
    # ruleid: palisade-unsafe-deserialization
    yaml.load(text)
    # ok: palisade-unsafe-deserialization
    yaml.load(text, Loader=yaml.SafeLoader)
    # ok: palisade-unsafe-deserialization
    yaml.safe_load(text)


def tokens(token, key):
    # ruleid: palisade-jwt-without-verification
    jwt.decode(token, key, options={"verify_signature": False}, algorithms=["HS256"])
    # ruleid: palisade-jwt-without-verification
    jwt.decode(token, key)
    # ok: palisade-jwt-without-verification
    jwt.decode(token, key, algorithms=["HS256"], audience="palisade")


def commands(path):
    # ruleid: palisade-shell-command
    subprocess.run(f"ls {path}", shell=True)
    # ruleid: palisade-shell-command
    os.system("ls " + path)
    # ok: palisade-shell-command
    subprocess.run(["ls", path], check=True)


def logging_cases(user, password, refresh_token):
    # ruleid: palisade-secret-in-log
    logger.info("sign-in for %s with %s", user, password)
    # ruleid: palisade-secret-in-log
    logger.warning("refresh failed: %s", refresh_token)
    # ok: palisade-secret-in-log
    logger.info("refresh token reuse detected for %s", user)


def authorization_by_role(principal, Role, Permission):
    # ruleid: palisade-authorization-by-role
    if principal.user.role != Role.ADMINISTRATOR:
        return False
    # ruleid: palisade-authorization-by-role
    if principal.user.role in {Role.AUDITOR, Role.EXECUTIVE}:
        return False
    # ruleid: palisade-authorization-by-role
    guard = require_roles(Role.ADMINISTRATOR)
    # ok: palisade-authorization-by-role
    return principal.can(Permission.USERS_READ) and guard

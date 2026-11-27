"""Rate limiting (spec §27, threats T-AUTH-01 and T-API-04; ADR-0005).

Fixed windows counted in PostgreSQL, so every API replica shares one count and the lab needs no
extra service. Each count is a single atomic statement (INSERT ... ON CONFLICT DO UPDATE ...
RETURNING) on its own short transaction: a request that later fails or rolls back still counts,
and the count is never lost to a race between replicas. Window boundaries come from the
database clock, so replicas with skewed clocks agree on them.

Two ways to use a rule:
  * failures: ``check`` before the expensive work (Argon2, TOTP) and ``record_failure`` after a
    failed attempt. Successful sign-ins never count, so one NAT address full of legitimate users
    is not throttled, while password spraying from it is.
  * requests: ``consume`` counts every request (authenticated API traffic per user).

Subjects (IP addresses, emails, user IDs) are stored only as HMAC-SHA256 keyed with a secret
derived from the token signing key: the counter table cannot be turned back into addresses or
accounts, and buckets for one deployment mean nothing in another.

Refusals are audited once per window, when the limit is first crossed, so an attacker hammering a
limit cannot flood the audit log (that would be a second denial of service).
"""

from __future__ import annotations

import hashlib
import hmac
import math
from dataclasses import dataclass

from sqlalchemy import Engine, text

from app.core.config import Settings
from app.core.errors import ApiError


@dataclass(frozen=True)
class RateRule:
    name: str
    window_seconds: int
    limit_setting: str  # the Settings field holding the limit
    counts: str  # "failures" or "requests", for the documentation table


LOGIN_FAILURES_PER_IP = RateRule("login.ip", 300, "rate_limit_login_failures_per_ip", "failures")
LOGIN_FAILURES_PER_ACCOUNT = RateRule(
    "login.account", 300, "rate_limit_login_failures_per_account", "failures"
)
MFA_FAILURES_PER_IP = RateRule("mfa.ip", 300, "rate_limit_mfa_failures_per_ip", "failures")
REFRESH_FAILURES_PER_IP = RateRule(
    "refresh.ip", 300, "rate_limit_refresh_failures_per_ip", "failures"
)
API_REQUESTS_PER_USER = RateRule("api.user", 60, "rate_limit_api_requests_per_user", "requests")
# Each probe makes an outbound connection: capped so the server cannot be turned into a scanner.
PROBES_PER_USER = RateRule("probe.user", 300, "rate_limit_probes_per_user", "requests")

RULES = (
    LOGIN_FAILURES_PER_IP,
    LOGIN_FAILURES_PER_ACCOUNT,
    MFA_FAILURES_PER_IP,
    REFRESH_FAILURES_PER_IP,
    API_REQUESTS_PER_USER,
    PROBES_PER_USER,
)

# Counters older than this are pruned; it must exceed the longest window.
_KEEP_SECONDS = 3600

# Literal SQL only, every value a bound parameter. The window start is
# floor(now / window) * window on the database clock; retry_after is the seconds left in it.
_COUNT = text(
    "SELECT hits, "
    "extract(epoch FROM (window_start + make_interval(secs => :window) - now())) AS retry_after "
    "FROM palisade.rate_limit_counters "
    "WHERE bucket = :bucket "
    "AND window_start = to_timestamp(floor(extract(epoch FROM now()) / :window) * :window)"
)
_HIT = text(
    "INSERT INTO palisade.rate_limit_counters AS c (bucket, window_start, hits) "
    "VALUES (:bucket, to_timestamp(floor(extract(epoch FROM now()) / :window) * :window), 1) "
    "ON CONFLICT (bucket, window_start) DO UPDATE SET hits = c.hits + 1 "
    "RETURNING c.hits, "
    "extract(epoch FROM (c.window_start + make_interval(secs => :window) - now())) AS retry_after"
)
_PRUNE = text(
    "DELETE FROM palisade.rate_limit_counters "
    "WHERE window_start < now() - make_interval(secs => :keep)"
)


@dataclass(frozen=True)
class Count:
    hits: int
    limit: int
    retry_after: int  # seconds until the window resets

    @property
    def exceeded(self) -> bool:
        """Over the limit: for request counting, this request is refused."""
        return self.hits > self.limit

    def first_refusal(self, *, counts_failures: bool) -> bool:
        """True exactly once per window, so refusals are audited once, not once per attempt.

        Failure counting refuses from the *next* attempt once hits reach the limit; request
        counting refuses the request that goes over it.
        """
        return self.hits == (self.limit if counts_failures else self.limit + 1)


def rate_limited(retry_after: int) -> ApiError:
    seconds = max(1, retry_after)
    return ApiError(
        429,
        "rate_limited",
        f"Too many attempts. Try again in {seconds} seconds.",
        headers={"Retry-After": str(seconds)},
    )


class RateLimiter:
    def __init__(self, engine: Engine, settings: Settings) -> None:
        self.engine = engine
        self.settings = settings
        signing = settings.jwt_signing_key.get_secret_value() if settings.jwt_signing_key else ""
        # A dedicated key, derived so that it is never the signing key itself.
        self._key = hmac.new(signing.encode(), b"palisade.rate-limit.v1", hashlib.sha256).digest()

    def limit(self, rule: RateRule) -> int:
        value = getattr(self.settings, rule.limit_setting)
        if not isinstance(value, int):  # pragma: no cover - guarded by test_rules_are_configured
            raise TypeError(f"{rule.limit_setting} is not an integer setting")
        return value

    def bucket(self, rule: RateRule, subject: str) -> str:
        digest = hmac.new(self._key, subject.encode(), hashlib.sha256).hexdigest()
        return f"{rule.name}:{digest}"

    def _params(self, rule: RateRule, subject: str) -> dict[str, object]:
        return {"bucket": self.bucket(rule, subject), "window": rule.window_seconds}

    def _count(self, hits: int, rule: RateRule, retry_after: float) -> Count:
        return Count(hits=hits, limit=self.limit(rule), retry_after=math.ceil(retry_after))

    def current(self, rule: RateRule, subject: str) -> Count:
        with self.engine.begin() as conn:
            row = conn.execute(_COUNT, self._params(rule, subject)).first()
        if row is None:
            return Count(hits=0, limit=self.limit(rule), retry_after=rule.window_seconds)
        return self._count(row.hits, rule, row.retry_after)

    def add(self, rule: RateRule, subject: str) -> Count:
        with self.engine.begin() as conn:
            row = conn.execute(_HIT, self._params(rule, subject)).one()
            if row.hits == 1:
                # A new window started for this bucket: a cheap moment to drop stale counters.
                conn.execute(_PRUNE, {"keep": _KEEP_SECONDS})
        return self._count(row.hits, rule, row.retry_after)

    # --- the two usage patterns -----------------------------------------------------------

    def check(self, rule: RateRule, subject: str) -> None:
        """Refuse before doing the work if the subject already used up its failures."""
        count = self.current(rule, subject)
        if count.hits >= count.limit:
            raise rate_limited(count.retry_after)

    def record_failure(self, rule: RateRule, subject: str) -> Count:
        """Count a failed attempt. ``first_refusal`` marks the failure that used up the
        allowance: the moment to audit (later attempts are refused by ``check``)."""
        return self.add(rule, subject)

    def consume(self, rule: RateRule, subject: str) -> Count:
        """Count a request. The caller refuses it when ``exceeded`` (and audits it when
        ``first_refusal``)."""
        return self.add(rule, subject)

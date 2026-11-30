# syntax=docker/dockerfile:1.7
# Palisade Forged API image.
# - Multi-stage: build tooling never reaches the runtime image.
# - Hash-pinned dependencies (pip --require-hashes).
# - Non-root UID, no shell needed at runtime, read-only root FS compatible.
# - Scanned by Trivy on every CI run (scripts/scan.sh, ADR-0020). Debian 13 (trixie), the
#   current stable release: Debian 12 is oldstable and receives fewer security fixes.

ARG PYTHON_IMAGE=python:3.12-slim-trixie@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b

# checkov:skip=CKV_DOCKER_7: the base image is a build argument whose default above is pinned
FROM ${PYTHON_IMAGE} AS builder
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY requirements.txt .
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes --no-deps -r requirements.txt

FROM ${PYTHON_IMAGE} AS runtime
# OS security fixes published since the pinned base image was built (the scan gate blocks on a
# fixable high or critical package vulnerability, ADR-0020).
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*
ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
RUN groupadd --system --gid 10001 palisade \
 && useradd --system --uid 10001 --gid palisade --no-create-home --shell /usr/sbin/nologin palisade \
 # The worker's audit export (ADR-0011): a fresh named volume copies this ownership.
 && mkdir -p /var/lib/palisade/audit-export \
 && chown 10001:10001 /var/lib/palisade/audit-export \
 && chmod 0750 /var/lib/palisade/audit-export
COPY --from=builder /opt/venv /opt/venv
WORKDIR /srv
COPY --chown=root:root app ./app
COPY --chown=root:root alembic.ini ./
COPY --chown=root:root alembic ./alembic
# Certificate authorities for verified TLS to RDS in AWS (backend/certs/README.md).
COPY --chown=root:root certs /srv/certs
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=2).status == 200 else 1)"]
# --no-server-header: don't advertise uvicorn. --no-proxy-headers: the app's own
# ClientIpMiddleware decides which proxies to trust (PALISADE_TRUSTED_PROXY_CIDRS, T-ORG-02).
CMD ["uvicorn", "--factory", "app.main:create_app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--no-access-log", "--no-proxy-headers"]

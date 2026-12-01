# syntax=docker/dockerfile:1.7
# Palisade Forged database server for the local stack: the official PostgreSQL image, plus the OS
# security fixes published since it was built (the Trivy gate blocks on a fixable HIGH or
# CRITICAL finding, ADR-0008).
#
# The image drops from root to the postgres user with gosu, a Go binary whose bundled Go runtime
# lags behind Go's security releases. It is replaced by su-exec, Alpine's small C equivalent with
# the same command line (`gosu postgres cmd` == `su-exec postgres cmd`), so the entrypoint is
# unchanged. In AWS the database is RDS and none of this ships.

# checkov:skip=CKV_DOCKER_2: the health check is defined in docker-compose.yml (pg_isready over TCP)
# checkov:skip=CKV_DOCKER_3: the entrypoint starts as root only to chown the data directory, then drops to postgres
FROM postgres:19-alpine@sha256:cac45fb483caee3668946088a1c0532db89d5285c28dbfeac889b4068296e06f
# The Go binary is deleted (an image layer records the deletion, so scanners see it gone) and a
# two-line script takes its name in /usr/local/sbin, which comes first on the default PATH.
RUN apk upgrade --no-cache \
 && apk add --no-cache su-exec \
 && rm /usr/local/bin/gosu \
 && mkdir -p /usr/local/sbin \
 && printf '#!/bin/sh\nexec su-exec "$@"\n' >/usr/local/sbin/gosu \
 && chmod 0755 /usr/local/sbin/gosu \
 && gosu postgres true

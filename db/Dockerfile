# syntax=docker/dockerfile:1.7
# Palisade Forged dbadmin image: creates the application's database roles and schema on RDS, once
# per deploy window, as the ECS task "dbadmin" (planned with the AWS deployment, Phase 7). It runs
# exactly the script used locally and in CI, with libpq's PG* variables and verified TLS (sslmode
# verify-full). The major version matches the server's: PostgreSQL 18, which RDS supports.
#
# Build (scripts/images-push.sh does this):
#   docker build -f db/Dockerfile --build-context certs=backend/certs db
#
# The PostgreSQL image is used only for its client; no server runs in this container.

# checkov:skip=CKV_DOCKER_2: a one-off task that runs a script and exits; it serves nothing a health check could probe, and ECS judges it by its exit code
FROM postgres:18-alpine@sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71
COPY --chown=root:root --chmod=0755 bootstrap-roles.sh /usr/local/bin/bootstrap-roles.sh
COPY --from=certs --chown=root:root rds-global-bundle.pem /srv/certs/rds-global-bundle.pem
# The image's own unprivileged postgres user (UID 70); the task also runs it read-only.
USER 70:70
ENTRYPOINT ["/usr/local/bin/bootstrap-roles.sh"]

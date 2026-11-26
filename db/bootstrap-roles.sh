#!/usr/bin/env bash
# Create Palisade Forged's database roles and schema (ADR-0015). Idempotent: safe to re-run, and
# re-running rotates both role passwords to the values supplied.
#
# Used in three places, so the database privilege model is identical everywhere:
#   - docker-compose: mounted into /docker-entrypoint-initdb.d, runs on first start of `db`
#   - CI and local tests: run against a throwaway PostgreSQL
#   - AWS (Phase 4): run once per deploy window against RDS, as the dbadmin task with the RDS
#     master credentials. That master is not a superuser, which the role attributes and the
#     schema hand-over below allow for.
#
# Connection uses standard libpq variables (PGHOST, PGPORT, PGUSER, PGDATABASE, PGPASSWORD).
# Inside the postgres image's init phase, PGUSER/PGDATABASE fall back to POSTGRES_USER/POSTGRES_DB.
#
# Roles:
#   palisade_migrator  owns the `palisade` schema; runs Alembic; never used by the running API
#   palisade_app       runtime role; only the per-table grants each migration gives it
set -euo pipefail

: "${PALISADE_DB_MIGRATOR_PASSWORD:?PALISADE_DB_MIGRATOR_PASSWORD must be set}"
: "${PALISADE_DB_APP_PASSWORD:?PALISADE_DB_APP_PASSWORD must be set}"
export PGUSER="${PGUSER:-${POSTGRES_USER:-postgres}}"
export PGDATABASE="${PGDATABASE:-${POSTGRES_DB:-postgres}}"

# The bootstrap identity must be a separate administrative role. If it were one of the roles
# this script restricts, the script would strip its own privileges mid-run.
case "$PGUSER" in
  palisade_app | palisade_migrator)
    echo "Refusing to bootstrap as '$PGUSER': use a separate admin role (e.g. palisade_admin)." >&2
    echo "If your .env predates Phase 2, regenerate it: see docs/local-development.md." >&2
    exit 1
    ;;
esac

psql --no-psqlrc --quiet -v ON_ERROR_STOP=1 \
  -v migrator_password="$PALISADE_DB_MIGRATOR_PASSWORD" \
  -v app_password="$PALISADE_DB_APP_PASSWORD" \
  -v dbname="$PGDATABASE" <<'SQL'
-- Roles: login only, no superuser, no role/database creation, no RLS bypass, no replication.
SELECT 'CREATE ROLE palisade_migrator'
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'palisade_migrator') \gexec
SELECT 'CREATE ROLE palisade_app'
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'palisade_app') \gexec

ALTER ROLE palisade_migrator WITH LOGIN NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD :'migrator_password';
ALTER ROLE palisade_app WITH LOGIN NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD :'app_password';

-- SUPERUSER, REPLICATION and BYPASSRLS can be changed only by a role that has them. A superuser
-- (local, CI) clears them explicitly. RDS's master is not a superuser and could never have set
-- them, so there they are checked instead, and the run fails if either role has any of them.
SELECT format('ALTER ROLE %I WITH NOSUPERUSER NOREPLICATION NOBYPASSRLS', r)
  FROM unnest(ARRAY['palisade_migrator', 'palisade_app']) AS r
 WHERE (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) \gexec
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles
              WHERE rolname IN ('palisade_migrator', 'palisade_app')
                AND (rolsuper OR rolreplication OR rolbypassrls)) THEN
    RAISE EXCEPTION 'an application role has SUPERUSER, REPLICATION or BYPASSRLS';
  END IF;
END
$$;

-- Handing the schema to palisade_migrator needs the right to SET ROLE to it. A superuser has it
-- already; RDS's master (PostgreSQL 16 and later) needs the membership granted, without
-- inheriting the role's privileges.
SELECT format('GRANT palisade_migrator TO %I WITH INHERIT FALSE, SET TRUE', current_user)
 WHERE NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) \gexec

-- Only these two roles may connect to the application database.
REVOKE ALL ON DATABASE :"dbname" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"dbname" TO palisade_migrator, palisade_app;

-- Nobody creates objects in `public`; the application lives in its own schema.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS palisade AUTHORIZATION palisade_migrator;
ALTER SCHEMA palisade OWNER TO palisade_migrator;
-- Grants on the schema are made by its owner (a non-superuser master has no rights on it).
SET ROLE palisade_migrator;
REVOKE ALL ON SCHEMA palisade FROM PUBLIC;
GRANT USAGE ON SCHEMA palisade TO palisade_app;
RESET ROLE;

-- Per-database role settings.
ALTER ROLE palisade_migrator IN DATABASE :"dbname" SET search_path = palisade;
ALTER ROLE palisade_app IN DATABASE :"dbname" SET search_path = palisade;
-- Bound runaway or abusive queries from the API (resource-consumption defense, T-API-04).
ALTER ROLE palisade_app IN DATABASE :"dbname" SET statement_timeout = '15s';
ALTER ROLE palisade_app IN DATABASE :"dbname" SET idle_in_transaction_session_timeout = '30s';
SQL

echo "Palisade Forged database roles and schema are in place for database '$PGDATABASE'."

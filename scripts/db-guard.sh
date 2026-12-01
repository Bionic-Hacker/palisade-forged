#!/usr/bin/env bash
# Refuse to start the stack on an empty PostgreSQL 18 volume while the data is still in the
# PostgreSQL 17 one (docs/runbooks/database-upgrade.md). Without this check, `make dev` after the
# upgrade lands would start a fresh, empty database and Palisade would look wiped (it is not: the
# old volume is untouched, but nobody should have to find that out under pressure).
set -euo pipefail

old=palisade_db-data
new=palisade_db-data-18

command -v docker >/dev/null || exit 0 # make dev reports a missing docker itself

if docker volume inspect "$old" >/dev/null 2>&1 && ! docker volume inspect "$new" >/dev/null 2>&1; then
  cat >&2 <<EOF
Your database is still on PostgreSQL 17 (volume $old), and this version of Palisade runs
PostgreSQL 18. Starting now would open an empty database.

Move your data across first (it is backed up, restored and checked; the old volume is kept):

  make upgrade-db

Starting fresh instead, with no data kept: docker volume rm $old && make dev
EOF
  exit 1
fi

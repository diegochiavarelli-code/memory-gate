#!/bin/sh
# One-shot initialisation of the demo database, run by the `init` service on every `docker compose up`.
# Idempotent: the schema files can be re-applied, the database and roles are created only when missing, and the
# passwords are reset to the values in demo/.env. Secrets come from the environment and are never printed.
#
# The schema is applied by the Postgres admin (a superuser) to keep the demo short. In production use a dedicated
# owner with CREATEROLE that is not a superuser (schema/README.md).
set -eu

: "${POSTGRES_PASSWORD:?missing}" "${MG_DEMO_SYNC_PASSWORD:?missing}"
: "${MG_DEMO_ALICE_PASSWORD:?missing}" "${MG_DEMO_BOB_PASSWORD:?missing}"
: "${MG_DEMO_APPROVER_PASSWORD:?missing}" "${MG_DEMO_WRITER_PASSWORD:?missing}"
# Warnings and errors only: re-applying the schema prints harmless notices.
export PGHOST=db PGPORT=5432 PGUSER=postgres PGCONNECT_TIMEOUT=5 PGOPTIONS='-c client_min_messages=warning'
export PGPASSWORD="$POSTGRES_PASSWORD"

echo "init: waiting for Postgres"
i=0
until psql -d postgres -qtAc 'SELECT 1' >/dev/null 2>&1; do
  i=$((i + 1))
  if [ "$i" -ge 30 ]; then
    echo "init: cannot log in to Postgres (if demo/.env was regenerated, run: docker compose ... down -v)" >&2
    exit 1
  fi
  sleep 1
done

echo "init: database"
if [ "$(psql -d postgres -qtAc "SELECT 1 FROM pg_catalog.pg_database WHERE datname = 'memorygate'")" != "1" ]; then
  psql -d postgres -q -v ON_ERROR_STOP=1 -c 'CREATE DATABASE memorygate'
fi

echo "init: schema 001-004, scopes, demo roles"
psql -d memorygate -q -o /dev/null -v ON_ERROR_STOP=1 \
  -f /schema/001_core.sql -f /schema/002_proposals.sql -f /schema/003_outcomes.sql -f /schema/004_pending.sql \
  -f /init/demo.sql

echo "init: done"

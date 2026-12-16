#!/usr/bin/env bash
# Proves the chain applies to a populated database, not only to an empty one.
#
# CI has always built the schema from nothing, so a constraint that rejects a value
# the deployed database already holds passes every test and fails the deploy. This
# run mirrors the deploy: a scratch database is returned to the state the deployed
# one was in (base migrations applied, this branch's migrations not yet), rows are
# seeded carrying every value the older vocabularies allow, and then the whole
# chain is applied over them. The assertion then proves the rows came out unchanged
# and that the new columns were populated rather than left null.
set -euo pipefail

: "${DB_URL:?DB_URL must be set}"

scratch=populated_upgrade
psql_base=(psql "$DB_URL" -X -q -v ON_ERROR_STOP=1)

# The scratch database is cloned from postgres so it carries the Supabase schemas,
# roles and extensions the chain expects. Only this run connects to it.
"${psql_base[@]}" -c "select pg_terminate_backend(pid) from pg_stat_activity
                       where datname = current_database() and pid <> pg_backend_pid()" >/dev/null
"${psql_base[@]}" -c "drop database if exists $scratch" >/dev/null
"${psql_base[@]}" -c "create database $scratch template postgres" >/dev/null
scratch_url="${DB_URL%/*}/$scratch"
psql_scratch=(psql "$scratch_url" -X -q -v ON_ERROR_STOP=1)

# Back to the deployed state: base migrations applied, this branch's not yet. The
# branch's rollbacks are the only supported way back and they are proven by the
# rollback parity check, so they are what returns the clone.
if [ "$(psql "$scratch_url" -X -q -t -A -c "select count(*) from information_schema.columns
        where table_schema = 'core' and table_name = 'tenants' and column_name = 'code'")" = "1" ]; then
  for f in $(ls supabase/rollbacks/20261215*.rollback.sql | sort -r); do
    "${psql_scratch[@]}" -f "$f"
  done
fi

echo "seeding the state the deployed database is in"
"${psql_scratch[@]}" -f scripts/fixtures/populated_upgrade_seed.sql

echo "applying the whole chain over the seeded rows"
for f in $(ls supabase/migrations/20261215*.sql | sort); do
  "${psql_scratch[@]}" -f "$f"
done

echo "asserting the rows survived the chain unchanged"
"${psql_scratch[@]}" -f scripts/fixtures/populated_upgrade_assert.sql

"${psql_base[@]}" -c "drop database if exists $scratch" >/dev/null
echo "populated upgrade: PASS"

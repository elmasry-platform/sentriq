#!/usr/bin/env bash
# Proves the chain applies to a populated database, not only to an empty one.
#
# CI has always built the schema from nothing, so a constraint that rejects a value
# the deployed database already holds passes every test and fails the deploy. This
# run mirrors the deploy: the database is returned to the state the deployed one was
# in (base migrations applied, this branch's migrations not yet), rows are seeded
# carrying every value the older vocabularies allow, and then the whole chain is
# applied over them. The assertion then proves the rows came out unchanged and that
# the new columns were populated rather than left null.
set -euo pipefail

: "${DB_URL:?DB_URL must be set}"

# The run works on the job's own database and leaves it fully migrated again. It is
# the last step before the stack stops, so nothing after it reads the schema, and a
# scratch database cannot be cloned here: the local stack holds connections to
# postgres and the job's database user cannot terminate them.
psql_db=(psql "$DB_URL" -X -q -v ON_ERROR_STOP=1)

# Back to the deployed state: base migrations applied, this branch's not yet. The
# branch's rollbacks are the only supported way back and they are proven by the
# rollback parity check, so they are what returns the database.
if [ "$(psql "$DB_URL" -X -q -t -A -c "select count(*) from information_schema.columns
        where table_schema = 'core' and table_name = 'tenants' and column_name = 'code'")" = "1" ]; then
  # Newest series first: a migration must be undone before the migrations it builds on. 202612200022 creates a view
  # over core.tenant_entitlements.expires_date, and the 202612150007 rollback drops that column, so the view has to go
  # before that rollback runs. Listing the series explicitly keeps the order visible; a new series has to be added here.
  for f in $(ls supabase/rollbacks/20261223*.rollback.sql supabase/rollbacks/20261220*.rollback.sql supabase/rollbacks/20261215*.rollback.sql | sort -r); do
    "${psql_db[@]}" -f "$f"
  done
fi

echo "seeding the state the deployed database is in"
"${psql_db[@]}" -f scripts/fixtures/populated_upgrade_seed.sql

echo "applying the whole chain over the seeded rows"
for f in $(ls supabase/migrations/20261215*.sql supabase/migrations/20261220*.sql supabase/migrations/20261223*.sql | sort); do
  "${psql_db[@]}" -f "$f"
done

echo "asserting the rows survived the chain unchanged"
"${psql_db[@]}" -f scripts/fixtures/populated_upgrade_assert.sql

echo "populated upgrade: PASS"

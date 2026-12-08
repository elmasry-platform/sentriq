#!/usr/bin/env bash
# Post-apply verification for an authorised deployment of the migration workflow.
#
# Read-only: every query runs with default_transaction_read_only on, so the server itself refuses a
# write. It fails closed: a ledger that does not match the expected set, or a private table that lost
# its RLS/FORCE flags once 202612050002 is applied, is an error, not a warning.
#
# usage: db_verify_after_apply.sh <expected-file> <ledger-count-before> <ledger-head-before>

set -euo pipefail

PROG=$(basename "$0")

die() { local code=$1; shift; printf '%s: %s\n' "$PROG" "$*" >&2; exit "$code"; }
note() { printf '%s: %s\n' "$PROG" "$*"; }

[ "$#" -eq 3 ] || { printf 'usage: %s <expected-file> <ledger-count-before> <ledger-head-before>\n' "$PROG" >&2; exit 2; }
expected_file=$1
count_before=$2
head_before=$3

: "${SUPABASE_PROJECT_REF:?SUPABASE_PROJECT_REF must be set}"
: "${SUPABASE_DB_PASSWORD:?SUPABASE_DB_PASSWORD must be set}"
: "${SUPABASE_POOLER_HOST:?SUPABASE_POOLER_HOST must be set}"
command -v psql >/dev/null 2>&1 || die 2 "psql is required for the post-apply verification and it is not installed"
[ -f "$expected_file" ] || die 2 "the expected file $expected_file is missing"
printf '%s' "$count_before" | grep -qE '^[0-9]+$' || die 2 "the ledger count before apply is not a number: $count_before"

expected_versions=$(sed -E 's/^([0-9]{12,14})_.*$/\1/' "$expected_file" | grep -E '^[0-9]{12,14}$' | sort -u || true)
expected_count=$(printf '%s\n' "$expected_versions" | grep -c . || true)

# One statement per call: psql -c prints only the last statement's rows, so begin/select/rollback in a
# single -c would silently drop the result. Read-only is enforced through PGOPTIONS instead.
psql_q() {
  PGOPTIONS='-c default_transaction_read_only=on' PGPASSWORD="$SUPABASE_DB_PASSWORD" psql \
    "host=$SUPABASE_POOLER_HOST port=5432 dbname=postgres user=postgres.$SUPABASE_PROJECT_REF sslmode=require" \
    -At -v ON_ERROR_STOP=1 -c "$1" 2>&1
}

set +e
ledger_raw=$(psql_q "select version from supabase_migrations.schema_migrations order by version")
rc=$?
set -e
[ "$rc" -eq 0 ] || die 5 "reading the ledger after apply failed: $ledger_raw"
ledger=$(printf '%s\n' "$ledger_raw" | grep -E '^[0-9]{12,14}$' || true)
[ -n "$ledger" ] || die 2 "the ledger came back empty after apply"

count_after=$(printf '%s\n' "$ledger" | grep -c . || true)
head_after=$(printf '%s\n' "$ledger" | tail -n1)

# 1. Nothing unexpected was applied: the ledger grew by exactly the expected number of rows.
want_count=$((count_before + expected_count))
[ "$count_after" -eq "$want_count" ] \
  || die 3 "the ledger holds $count_after rows, expected $want_count ($count_before before + $expected_count applied); something else touched the migration history"

# 2. Every expected migration is recorded.
while IFS= read -r v; do
  [ -n "$v" ] || continue
  printf '%s\n' "$ledger" | grep -qx "$v" || die 3 "the expected migration $v is not in the ledger after apply"
done <<< "$expected_versions"

# 3. The head is the last migration this push introduced (or unchanged when the push applied nothing).
if [ "$expected_count" -gt 0 ]; then
  want_head=$(printf '%s\n' "$expected_versions" | tail -n1)
  [ "$head_after" = "$want_head" ] || die 3 "the ledger head is $head_after, expected $want_head"
else
  [ "$head_after" = "$head_before" ] \
    || die 3 "the ledger head moved from $head_before to $head_after although this push applied nothing"
fi

# 4. Read-only check of the private internal tables: RLS and FORCE on, no policies. Only meaningful
#    once 202612050002 is in the ledger; until then both flags are false by design.
if printf '%s\n' "$ledger" | grep -qx '202612050002'; then
  rls_enforced=yes
else
  rls_enforced=no
fi

# boolean || text renders as 'true'/'false', so the flags are projected explicitly as t/f.
rls_query="select c.relname || '|' || (case when c.relrowsecurity then 't' else 'f' end) || '|' || (case when c.relforcerowsecurity then 't' else 'f' end) || '|' || (select count(*) from pg_catalog.pg_policies p where p.schemaname = 'private' and p.tablename = c.relname) from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid = c.relnamespace where n.nspname = 'private' and c.relname in ('inspection_review_ok','inspection_reassign_ok','schedule_timezones') order by c.relname"
set +e
rls=$(psql_q "$rls_query" | grep -E '^[a-z_]+\|(t|f)\|(t|f)\|[0-9]+$')
rc=$?
set -e
[ "$rc" -eq 0 ] || die 5 "the read-only RLS check failed to run"

if [ "$rls_enforced" = "yes" ]; then
  rows=$(printf '%s\n' "$rls" | grep -c . || true)
  [ "$rows" -eq 3 ] || die 3 "expected 3 private tables in the RLS check, found $rows: $(printf '%s' "$rls" | tr '\n' ' ')"
  while IFS='|' read -r name rls_on force_on policies; do
    [ -n "$name" ] || continue
    [ "$rls_on" = "t" ] || die 3 "private.$name does not have row level security enabled"
    [ "$force_on" = "t" ] || die 3 "private.$name does not have FORCE row level security enabled"
    [ "$policies" = "0" ] || die 3 "private.$name has $policies policy/policies; it must stay default-deny"
  done <<< "$rls"
fi

note "project ref: $SUPABASE_PROJECT_REF"
note "applied: ${expected_count} migration(s)"
while IFS= read -r v; do
  [ -n "$v" ] || continue
  note "  applied version: $v"
done <<< "$expected_versions"
note "ledger: $count_before rows -> $count_after rows, head $head_before -> $head_after"
if [ "$rls_enforced" = "yes" ]; then
  while IFS='|' read -r name rls_on force_on policies; do
    [ -n "$name" ] || continue
    note "  private.$name rls=$rls_on force=$force_on policies=$policies"
  done <<< "$rls"
else
  note "  private table RLS: not asserted (202612050002 is not in the ledger yet, so the flags are still false)"
fi
note "post-apply verification passed"

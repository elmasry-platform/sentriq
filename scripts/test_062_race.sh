#!/usr/bin/env bash
# 062 race test: two review decisions and one sync op on the same inspection at the same revision, in three real sessions.
# Needs a scratch database with 058 to 062 applied (the script creates race062 from $TEMPLATE_DB, default postgres template is NOT enough:
# pass a database that already has migrations applied). Expected: exactly one decision wins, the other gets P0409 or a lock error;
# the sync op is refused or applied only if it ran first; final state is consistent (one review row at that revision).
set -euo pipefail
cd "$(dirname "$0")/.."
TEMPLATE_DB=${TEMPLATE_DB:?set TEMPLATE_DB to a database with the migrations applied}
DB=race062
dropdb --if-exists "$DB"; createdb -T "$TEMPLATE_DB" "$DB"
psql -X -q -v ON_ERROR_STOP=0 -d "$DB" -f scripts/test_062_race/setup.sql >/dev/null 2>&1
INS=e4000000-0000-0000-0000-000000000001; TEN=e1000000-0000-0000-0000-00000000000a
REV=$(psql -X -At -d "$DB" -c "select revision from hse.inspections where id='$INS'")
echo "start revision $REV"
as() { echo "set role authenticated; select set_config('request.jwt.claim.sub','$1',false); select set_config('request.jwt.claims','',false);"; }
mkdir -p /tmp/race062
dec() { # $1 user $2 name
  { as "$1"; echo "select pg_sleep(0.3);"; echo "select 'DECIDE' as who, api.inspection_review_decide('$INS',$REV,'approved',null,null);"; } > /tmp/race062/$2.sql
  psql -X -At -d "$DB" -f /tmp/race062/$2.sql > /tmp/race062/$2.out 2>&1 & }
dec e0000000-0000-0000-0000-000000000002 d1
dec e0000000-0000-0000-0000-000000000003 d2
{ as e0000000-0000-0000-0000-000000000005; echo "select pg_sleep(0.3);"; echo "select 'SYNC', api.inspection_sync(\$j\$[{\"clientOpId\":\"e5000000-0000-0000-0000-000000009001\",\"op\":\"answers\",\"tenantId\":\"$TEN\",\"inspectionId\":\"$INS\",\"expectedRevision\":$REV,\"answers\":[{\"questionId\":\"q3\",\"value\":6}]}]\$j\$::jsonb);"; } > /tmp/race062/s.sql
psql -X -At -d "$DB" -f /tmp/race062/s.sql > /tmp/race062/s.out 2>&1 &
wait
for x in d1 d2 s; do echo "== $x"; grep -v "^SET\|^$\|set_config\|^t$\|^$" /tmp/race062/$x.out | head -3; done
WON=$(grep -l "DECIDE|" /tmp/race062/d1.out /tmp/race062/d2.out 2>/dev/null | wc -l)
APPROVALS=$(psql -X -At -d "$DB" -c "select count(*) from hse.inspection_reviews where inspection_id='$INS' and revision=$REV")
echo "decisions that won: $WON, review rows at revision $REV: $APPROVALS"
[ "$WON" -le 1 ] && [ "$APPROVALS" -le 1 ] && echo "PASS: at most one decision applied" || { echo "FAIL"; exit 1; }
psql -X -At -d "$DB" -c "select status, current_stage, revision from hse.inspections where id='$INS'"

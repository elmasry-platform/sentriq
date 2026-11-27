#!/usr/bin/env bash
# 062 race test, looped (default 20 rounds), three real sessions per round.
# Scenario A (submitted inspection): two api.inspection_review_decide calls at the same revision plus one sync answers op.
#   Pass: exactly one decision wins, the other is refused, exactly one review row at that revision.
# Scenario B (returned inspection): a sync answers op, api.inspection_resubmit and api.inspection_reassign at the same revision.
#   Pass: exactly one of the three succeeds and the revision moved by exactly one.
# Scenario C (two plain review INSERTs): one commits, the loser gets P0409 inspection_review_stale (not 40001), one review row.
# Needs TEMPLATE_DB = a database with 058 to 062 applied (the script builds its own base databases from it).
set -uo pipefail
cd "$(dirname "$0")/.."
TEMPLATE_DB=${TEMPLATE_DB:?set TEMPLATE_DB to a database with the migrations applied}
ROUNDS=${ROUNDS:-20}
INS=e4000000-0000-0000-0000-000000000001; TEN=e1000000-0000-0000-0000-00000000000a
U2=e0000000-0000-0000-0000-000000000002; U3=e0000000-0000-0000-0000-000000000003; U5=e0000000-0000-0000-0000-000000000005
mkdir -p /tmp/race062
dropdb --if-exists race062a >/dev/null 2>&1; createdb -T "$TEMPLATE_DB" race062a
psql -X -q -d race062a -f scripts/test_062_race/setup.sql >/dev/null 2>&1
dropdb --if-exists race062b >/dev/null 2>&1; createdb -T race062a race062b
psql -X -q -d race062b >/dev/null 2>&1 <<SQL
set role authenticated; select set_config('request.jwt.claim.sub','$U2',false); select set_config('request.jwt.claims','',false);
select api.inspection_review_decide('$INS',3,'returned','race base state',array['q3']::text[]);
SQL
as() { echo "set role authenticated; select set_config('request.jwt.claim.sub','$1',false); select set_config('request.jwt.claims','',false);"; }
fail=0
for r in $(seq 1 "$ROUNDS"); do
  # ---- scenario A
  dropdb --if-exists race062r >/dev/null 2>&1; createdb -T race062a race062r
  REV=$(psql -X -At -d race062r -c "select revision from hse.inspections where id='$INS'")
  for u in $U2 $U3; do { as $u; echo "select pg_sleep(0.2);"; echo "select 'DECIDE', api.inspection_review_decide('$INS',$REV,'approved',null,null);"; } > /tmp/race062/d$u.sql
    psql -X -At -d race062r -f /tmp/race062/d$u.sql > /tmp/race062/d$u.out 2>&1 & done
  { as $U5; echo "select pg_sleep(0.2);"; echo "select 'SYNC', api.inspection_sync(\$j\$[{\"clientOpId\":\"e5000000-0000-0000-0000-0000000090$(printf %02d $r)\",\"op\":\"answers\",\"tenantId\":\"$TEN\",\"inspectionId\":\"$INS\",\"expectedRevision\":$REV,\"answers\":[{\"questionId\":\"q3\",\"value\":6}]}]\$j\$::jsonb);"; } > /tmp/race062/sa.sql
  psql -X -At -d race062r -f /tmp/race062/sa.sql > /tmp/race062/sa.out 2>&1 &
  wait
  WON=$(cat /tmp/race062/d$U2.out /tmp/race062/d$U3.out | grep -c "^DECIDE|")
  ROWS=$(psql -X -At -d race062r -c "select count(*) from hse.inspection_reviews where inspection_id='$INS' and revision=$REV")
  NEWREV=$(psql -X -At -d race062r -c "select revision from hse.inspections where id='$INS'")
  SYNCOK=$(grep -c '"status": "applied"' /tmp/race062/sa.out)
  if [ "$WON" -eq 1 ] && [ "$ROWS" -eq 1 ] && [ "$NEWREV" -eq $((REV+1)) ] && [ "$SYNCOK" -eq 0 ]; then :; else echo "A round $r FAIL: won=$WON rows=$ROWS rev $REV->$NEWREV syncOk=$SYNCOK"; fail=1; fi
  # ---- scenario B
  dropdb --if-exists race062r >/dev/null 2>&1; createdb -T race062b race062r
  REV=$(psql -X -At -d race062r -c "select revision from hse.inspections where id='$INS'")
  M8=$(psql -X -At -d race062r -c "select id from iam.memberships where user_id='e0000000-0000-0000-0000-000000000008' and tenant_id='$TEN'")
  { as $U5; echo "select pg_sleep(0.2);"; echo "select 'SYNC', api.inspection_sync(\$j\$[{\"clientOpId\":\"e5000000-0000-0000-0000-0000000091$(printf %02d $r)\",\"op\":\"answers\",\"tenantId\":\"$TEN\",\"inspectionId\":\"$INS\",\"expectedRevision\":$REV,\"answers\":[{\"questionId\":\"q3\",\"value\":6}]}]\$j\$::jsonb);"; } > /tmp/race062/sb.sql
  { as $U5; echo "select pg_sleep(0.2);"; echo "select 'RESUBMIT', api.inspection_resubmit('$INS',$REV,'a long enough reply');"; } > /tmp/race062/rb.sql
  { as $U3; echo "select pg_sleep(0.2);"; echo "select 'REASSIGN', api.inspection_reassign('$INS',$REV,'$M8');"; } > /tmp/race062/ab.sql
  psql -X -At -d race062r -f /tmp/race062/sb.sql > /tmp/race062/sb.out 2>&1 &
  psql -X -At -d race062r -f /tmp/race062/rb.sql > /tmp/race062/rb.out 2>&1 &
  psql -X -At -d race062r -f /tmp/race062/ab.sql > /tmp/race062/ab.out 2>&1 &
  wait
  OK=$(( $(grep -c '"status": "applied"' /tmp/race062/sb.out) + $(grep -c "^RESUBMIT|" /tmp/race062/rb.out) + $(grep -c "^REASSIGN|" /tmp/race062/ab.out) ))
  NEWREV=$(psql -X -At -d race062r -c "select revision from hse.inspections where id='$INS'")
  if [ "$OK" -eq 1 ] && [ "$NEWREV" -eq $((REV+1)) ]; then :; else echo "B round $r FAIL: successes=$OK rev $REV->$NEWREV"; fail=1; fi
  # ---- scenario C: two plain INSERTs of a review for the same stage and revision (the trigger path, not the RPC)
  dropdb --if-exists race062r >/dev/null 2>&1; createdb -T race062a race062r
  REV=$(psql -X -At -d race062r -c "select revision from hse.inspections where id='$INS'")
  INS_SQL="insert into hse.inspection_reviews(tenant_id, inspection_id, stage, decision, actor_membership_id, actor_user_id, reason, revision, flagged_question_ids) values ('$TEN','$INS','reviewer_1','approved',private.current_membership_id('$TEN'),auth.uid(),null,$REV,'{}')"
  for u in $U2 $U3; do { echo '\set VERBOSITY verbose'; as $u; echo "begin;"; echo "$INS_SQL;"; echo "select pg_sleep(0.6);"; echo "commit;"; } > /tmp/race062/c$u.sql
    psql -X -At -d race062r -f /tmp/race062/c$u.sql > /tmp/race062/c$u.out 2>&1 & done
  wait
  CWON=$(cat /tmp/race062/c$U2.out /tmp/race062/c$U3.out | grep -c "^COMMIT")
  CSTALE=$(cat /tmp/race062/c$U2.out /tmp/race062/c$U3.out | grep -c "P0409: inspection_review_stale")
  CROWS=$(psql -X -At -d race062r -c "select count(*) from hse.inspection_reviews where inspection_id='$INS' and revision=$REV")
  if [ "$CWON" -eq 1 ] && [ "$CSTALE" -eq 1 ] && [ "$CROWS" -eq 1 ]; then :; else echo "C round $r FAIL: commits=$CWON stale=$CSTALE rows=$CROWS"; fail=1; fi
done
dropdb --if-exists race062r >/dev/null 2>&1
if [ $fail -eq 0 ]; then echo "PASS: $ROUNDS rounds of A (exactly one winner), B (exactly one success, revision +1), C (two plain review INSERTs: one commits, the other gets P0409 inspection_review_stale)"; else echo FAIL; exit 1; fi

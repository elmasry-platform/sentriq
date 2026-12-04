#!/usr/bin/env bash
# 064 lock test: session A holds the row lock on a form, session B calls api.form_submit_for_approval.
# Expected: B fails after about 3 seconds with form_locked_try_again (SQLSTATE 55P03), not after 5+ seconds, and not a hang.
set -euo pipefail
cd "$(dirname "$0")/.."
TEMPLATE_DB=${TEMPLATE_DB:?set TEMPLATE_DB to a database with 058 to 064 applied}
DB=lock064; dropdb --if-exists "$DB"; createdb -T "$TEMPLATE_DB" "$DB"
TEN=e1000000-0000-0000-0000-00000000000a
psql -X -q -d "$DB" -f scripts/test_064_lock/fixtures.sql >/dev/null 2>&1
psql -X -q -d "$DB" >/dev/null 2>&1 <<SQL
set role authenticated;
select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',false);
select api.form_create_draft('$TEN','{"en":"Lock","ar":"x"}','Safety','{"sections":[],"questions":[]}'::jsonb);
SQL
FORM=$(psql -X -At -d "$DB" -c "select id from hse.form_templates where status='draft' limit 1")
[ -n "$FORM" ] || { echo "no draft form in $TEMPLATE_DB: create one first"; exit 2; }
REV=$(psql -X -At -d "$DB" -c "select revision from hse.form_templates where id='$FORM'")
OWNER=$(psql -X -At -d "$DB" -c "select user_id from iam.memberships m where tenant_id=(select tenant_id from hse.form_templates where id='$FORM') and member_role='company_superadmin' and status='active' limit 1")
( psql -X -q -d "$DB" -c "begin; select 1 from hse.form_templates where id='$FORM' for update; select pg_sleep(6); rollback;" >/dev/null 2>&1 ) &
sleep 1
START=$(date +%s.%N)
set +e
OUT=$(psql -X -At -d "$DB" 2>&1 <<SQL
\\set VERBOSITY verbose
set role authenticated;
select set_config('request.jwt.claim.sub','$OWNER',false);
select api.form_submit_for_approval('$FORM',$REV,'lock test note');
SQL
)
set -e
END=$(date +%s.%N); wait
SECS=$(echo "$END - $START" | bc 2>/dev/null || python3 -c "print($END-$START)")
echo "$OUT" | grep -v "^SET\|^$" | head -3; echo "seconds: $SECS"
echo "$OUT" | grep -q "form_locked_try_again" && echo "$OUT" | grep -q "55P03" && python3 -c "import sys; sys.exit(0 if 2.5 <= $SECS <= 4.5 else 1)" && echo "PASS: form_locked_try_again, SQLSTATE 55P03, after about 3 seconds" || { echo FAIL; exit 1; }

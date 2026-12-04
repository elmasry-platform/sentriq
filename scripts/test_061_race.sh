#!/usr/bin/env bash
# Two-session race for api.inspection_sync (061): two devices send an answers op with the same expectedRevision.
# Session A holds the inspection row lock for 3 seconds; session B must wait, then get revision_conflict, and the
# final answers must be A's. Needs a throwaway database with 057-061 applied and the race_setup.sql / race_a.sql / race_b.sql files.
set -euo pipefail
DB=${1:?database name (throwaway)}; DIR=${2:-$(dirname "$0")/test_061_race}
psql -X -q -v ON_ERROR_STOP=1 -d "$DB" -f "$DIR/race_setup.sql" >/dev/null
psql -X -At -d "$DB" -f "$DIR/race_a.sql" > /tmp/race_a.out 2>&1 &
sleep 1
t0=$(date +%s.%N)
psql -X -At -d "$DB" -f "$DIR/race_b.sql" > /tmp/race_b.out 2>&1
t1=$(date +%s.%N); wait
echo "A: $(grep -E 'applied|rejected' /tmp/race_a.out | head -1)"; echo "B: $(grep -E 'revision_conflict|payload|validation|assignment' /tmp/race_b.out | head -1)"
echo "B waited $(awk "BEGIN{printf \"%.1f\", $t1 - $t0}") s"
echo "final: $(psql -X -At -d "$DB" -c "select revision||' q3='||(answers->0->>'value') from hse.inspections where id='e4000000-0000-0000-0000-000000000001'")"

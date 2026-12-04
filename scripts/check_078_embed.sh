#!/bin/sh
# 078: the activation statement inside the test must be the same text as in the migration (between the backfill markers).
cd "$(dirname "$0")/.." || exit 1
M=supabase/migrations/202611250078_hse_review_overdue_sla.sql
T=supabase/tests/database/hse_review_overdue_sla_078.test.sql
a=$(sed -n '/^-- backfill begin$/,/^-- backfill end$/p' "$M" | sed '1d;$d' | tr -s ' \n' ' ' | sed 's/ *$//')
b=$(python3 - "$T" <<'PY'
import sys
t=open(sys.argv[1]).read()
k=t.index('insert into hse.inspection_review_stages(tenant_id, inspection_id, attempt, stage, entered_at, sla_hours')
print(' '.join(t[k:t.index(';',k)+1].split()))
PY
)
a2=$(echo "$a" | tr -s ' ' ' ')
if [ "$a2" = "$b" ]; then echo "ok: activation statement in the test equals the migration"; else echo "FAIL: activation statement differs"; exit 1; fi

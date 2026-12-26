#!/usr/bin/env bash
# Drift guard: the 202612050002 migration and rollback embedded in the pgTAP test must equal the files exactly.
set -euo pipefail
cd "$(dirname "$0")/.."
T=supabase/tests/database/private_internal_table_rls.test.sql
check() { local want n i got
  want=$(sha256sum < "$2" | cut -d' ' -f1)
  n=$(grep -c "^$3\$" "$T" || true)
  [ "$n" -ge 1 ] || { echo "DRIFT: no embedded $1 block in $T" >&2; exit 1; }
  for i in $(seq 1 "$n"); do
    got=$(awk -v k="$i" -v b="$3" -v e="$4" '$0==b{c++; next} $0==e{if(c==k)exit} c==k{print}' "$T" | sha256sum | cut -d' ' -f1)
    [ "$got" = "$want" ] || { echo "DRIFT: embedded $1 copy $i differs from $2" >&2; exit 1; }
  done
  echo "ok: $n embedded $1 copy matches ($want)"; }
check "private RLS migration" supabase/migrations/202612050002_private_internal_table_rls.sql "-- BEGIN EMBEDDED RLS 202612050002" "-- END EMBEDDED RLS 202612050002"
check "private RLS rollback" supabase/rollbacks/202612050002_private_internal_table_rls.rollback.sql "-- BEGIN EMBEDDED RLS 202612050002 ROLLBACK" "-- END EMBEDDED RLS 202612050002 ROLLBACK"

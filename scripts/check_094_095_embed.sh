#!/usr/bin/env bash
# Drift guard: the 094 and 095 migrations and rollbacks embedded in the pgTAP test must equal the files exactly.
set -euo pipefail
cd "$(dirname "$0")/.."
T=supabase/tests/database/hse_list_indexes_cost_094_095.test.sql
check() { local want n i got
  want=$(sha256sum < "$2" | cut -d' ' -f1)
  n=$(grep -c "^$3\$" "$T" || true)
  [ "$n" -ge 1 ] || { echo "DRIFT: no embedded $1 block in $T" >&2; exit 1; }
  for i in $(seq 1 "$n"); do
    got=$(awk -v k="$i" -v b="$3" -v e="$4" '$0==b{c++; next} $0==e{if(c==k)exit} c==k{print}' "$T" | sha256sum | cut -d' ' -f1)
    [ "$got" = "$want" ] || { echo "DRIFT: embedded $1 copy $i differs from $2" >&2; exit 1; }
  done
  echo "ok: $n embedded $1 copy matches ($want)"; }
check "094 migration" supabase/migrations/202611250094_hse_list_indexes.sql "-- BEGIN EMBEDDED 094" "-- END EMBEDDED 094"
check "094 rollback" supabase/rollbacks/202611250094_hse_list_indexes.rollback.sql "-- BEGIN EMBEDDED 094 ROLLBACK" "-- END EMBEDDED 094 ROLLBACK"
check "095 migration" supabase/migrations/202611250095_hse_inspections_list_index_cost.sql "-- BEGIN EMBEDDED 095" "-- END EMBEDDED 095"
check "095 rollback" supabase/rollbacks/202611250095_hse_inspections_list_index_cost.rollback.sql "-- BEGIN EMBEDDED 095 ROLLBACK" "-- END EMBEDDED 095 ROLLBACK"

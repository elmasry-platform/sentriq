#!/usr/bin/env bash
# Drift guard: the 067 migration and rollback embedded in the pgTAP test must equal the files exactly.
set -euo pipefail
cd "$(dirname "$0")/.."
T=supabase/tests/database/hse_sync_findings_067.test.sql
check() { local want n i got
  want=$(sha256sum < "$2" | cut -d' ' -f1)
  n=$(grep -c "^$3\$" "$T" || true)
  [ "$n" -ge 1 ] || { echo "DRIFT: no embedded $1 block in $T" >&2; exit 1; }
  for i in $(seq 1 "$n"); do
    got=$(awk -v k="$i" -v b="$3" -v e="$4" '$0==b{c++; next} $0==e{if(c==k)exit} c==k{print}' "$T" | sha256sum | cut -d' ' -f1)
    [ "$got" = "$want" ] || { echo "DRIFT: embedded $1 copy $i differs from $2" >&2; exit 1; }
  done
  echo "ok: $n embedded $1 copy matches ($want)"; }
check migration supabase/migrations/202611250067_hse_sync_findings.sql "-- BEGIN EMBEDDED 067" "-- END EMBEDDED 067"
check rollback supabase/rollbacks/202611250067_hse_sync_findings.rollback.sql "-- BEGIN EMBEDDED 067 ROLLBACK" "-- END EMBEDDED 067 ROLLBACK"
# The 070 undo block at the top of the test must equal the 070 rollback file (the test undoes 070 first when it is applied).
U=supabase/rollbacks/202611250070_hse_review_views.rollback.sql
want=$(sha256sum < "$U" | cut -d' ' -f1)
got=$(awk '/^-- BEGIN 070 UNDO/{f=1; next} f&&/^do \$u70\$/{g=1; next} g&&/^\$r70\$; end if; end \$u70\$;$/{exit} g{print}' "$T" | sha256sum | cut -d' ' -f1)
[ "$got" = "$want" ] || { echo "DRIFT: the 070 undo block in $T differs from $U" >&2; exit 1; }
echo "ok: 070 undo block matches ($want)"
# The private schema must not be exposed through the API (the sync helpers live there).
if grep -E '^schemas *=' supabase/config.toml | grep -q '"private"'; then echo "FAIL: private is in the API schemas list" >&2; exit 1; fi
echo "ok: private is not in the API schemas list"

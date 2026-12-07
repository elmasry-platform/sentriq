#!/usr/bin/env bash
# Real Supabase Storage HTTP matrix for the evidence bucket (P2-01). A catalog-only RLS test cannot prove what the Storage server actually sends to Postgres
# (INSERT ... RETURNING, upsert, list), how a denied SELECT is reported, or that a signed URL works without a JWT.
# DISPOSABLE LOCAL STACK ONLY. It writes users, rows and objects. CI runs it on the throwaway `supabase start` database. Never point it at a hosted project.
# Usage: MODE=after|baseline  API_URL=... ANON_KEY=... SERVICE_ROLE_KEY=... DB_URL=...  scripts/storage_http_matrix.sh
#   MODE=after     (default) expects the P2-01 behaviour (202612050001 applied).
#   MODE=baseline  runs the SAME cases on a database WITHOUT 202612050001 and expects the old hole to be open. It proves the matrix can see the hole.
set -uo pipefail
cd "$(dirname "$0")/.."
: "${API_URL:?}" "${ANON_KEY:?}" "${SERVICE_ROLE_KEY:?}" "${DB_URL:?}"
MODE=${MODE:-after}
case "$API_URL" in http://127.0.0.1:*|http://localhost:*) ;; *) echo "refusing: API_URL is not a local stack ($API_URL)" >&2; exit 2;; esac
B=sentriq-hse-evidence; Q=sentriq-hse-quarantine
A=9a000000-0000-0000-0000-00000000000a; S=93000000-0000-0000-0000-0000000000a1; P="$A/$S"
PW='Pw-http-matrix-1'
fail=0; rows=()
psqlq() { psql "$DB_URL" -v ON_ERROR_STOP=1 -qAt -c "$1"; }
psql "$DB_URL" -v ON_ERROR_STOP=1 -q -f scripts/storage_http_fixture.sql >/dev/null || { echo "fixture failed" >&2; exit 2; }
login() { curl -s -X POST "$API_URL/auth/v1/token?grant_type=password" -H "apikey: $ANON_KEY" -H 'Content-Type: application/json' -d "{\"email\":\"$1\",\"password\":\"$PW\"}" | jq -r '.access_token // empty'; }
UP=$(login ev-up-a@example.test); RD=$(login ev-read-a@example.test); UB=$(login ev-up-b@example.test); RV=$(login ev-reviewer-a@example.test)
for v in UP RD UB RV; do [ -n "${!v}" ] || { echo "login failed for $v" >&2; exit 2; }; done
PNG=/tmp/sx.png; printf 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==' | base64 -d > "$PNG"
sx() { # sx <token> <bucket> <path> <expiresIn> -> prints "<http_code> <signedURL or ->"
  local out code; out=$(curl -s -w '\n%{http_code}' -X POST "$API_URL/storage/v1/object/sign/$2/$3" -H "apikey: $ANON_KEY" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' -d "{\"expiresIn\":$4}")
  code=${out##*$'\n'}; echo "$code $(printf '%s' "${out%$'\n'*}" | jq -r '.signedURL // "-"' 2>/dev/null)"; }
getsigned() { curl -s -o /tmp/dl.bin -w '%{http_code}' "$API_URL/storage/v1$1"; }
getauth() { curl -s -o /tmp/dl.bin -w '%{http_code}' "$API_URL/storage/v1/object/authenticated/$2/$3" -H "apikey: $ANON_KEY" -H "Authorization: Bearer $1"; }
upload() { # upload <token> <path> [upsert]
  curl -s -o /tmp/up.out -w '%{http_code}' -X POST "$API_URL/storage/v1/object/$B/$2" -H "apikey: $ANON_KEY" -H "Authorization: Bearer $1" -H 'Content-Type: image/png' ${3:+-H "x-upsert: true"} --data-binary @"$PNG"; }
svc_upload() { curl -s -o /dev/null -w '%{http_code}' -X POST "$API_URL/storage/v1/object/$1/$2" -H "apikey: $SERVICE_ROLE_KEY" -H "Authorization: Bearer $SERVICE_ROLE_KEY" -H 'Content-Type: image/png' -H 'x-upsert: true' --data-binary @"$PNG"; }
ok_code() { [ "$1" = 200 ]; }
rec() { # rec <id> <description> <expected: allow|deny|record> <actual allow|deny> <detail>
  local verdict=PASS; if [ "$3" != record ] && [ "$3" != "$4" ]; then verdict=FAIL; fail=1; fi
  rows+=("| $1 | $2 | $3 | $4 ($5) | $verdict |"); }
# expectation helper: leak(<case>) is expected "allow" in baseline mode, "deny" in after mode
leak() { [ "$MODE" = baseline ] && echo allow || echo deny; }
dec() { if [ "$1" = 200 ]; then echo allow; else echo deny; fi; }

# Objects for non-pending states are created by the service role (as the Worker/Backend would); the pending-new object is uploaded by the real uploader below.
for n in pending-seen confirmed infected unscanned rejected-seen orphan-no-row; do c=$(svc_upload $B "$P/$n.png"); [ "$c" = 200 ] || { echo "service upload of $n failed ($c)" >&2; exit 2; }; done
c=$(svc_upload $Q "$P/quarantined.png"); [ "$c" = 200 ] || { echo "quarantine upload failed ($c)" >&2; exit 2; }

# U: upload as the real uploader through the Storage HTTP endpoint (the insert statement Storage really sends)
c=$(upload "$UP" "$P/pending-new.png"); rec U1 "uploader creates own pending object (real client path, no upsert)" allow "$(dec $c)" "http $c $(head -c 120 /tmp/up.out | tr -d '\n')"
c=$(upload "$UP" "$P/pending-new.png" upsert); rec U2 "uploader re-uploads same key with x-upsert (no UPDATE policy exists)" record "$(dec $c)" "http $c $(head -c 120 /tmp/up.out | tr -d '\n')"
c=$(upload "$UB" "$P/pending-new.png"); rec U3 "tenant B user uploads to tenant A key" deny "$(dec $c)" "http $c"
c=$(upload "$RD" "$P/reader-own.png"); rec U4 "reader without upload permission uploads for its own pending row" deny "$(dec $c)" "http $c"
c=$(upload "$UP" "$P/no-row-at-all.png"); rec U5 "upload for a key with no evidence row" deny "$(dec $c)" "http $c"

# P: pending objects, signing and direct read by the uploader (the hole)
for k in pending-seen pending-new; do
  r=$(sx "$UP" $B "$P/$k.png" 600); c=${r%% *}; rec "P1-$k" "uploader signs own pending object" "$(leak)" "$(dec $c)" "http $c"
  c=$(getauth "$UP" $B "$P/$k.png"); rec "P2-$k" "uploader GET object/authenticated on own pending object" "$(leak)" "$(dec $c)" "http $c"
done
r=$(sx "$RD" $B "$P/pending-seen.png" 600); rec P3 "reader signs another user's pending object" deny "$(dec ${r%% *})" "http ${r%% *}"
# L: list
names=$(curl -s -X POST "$API_URL/storage/v1/object/list/$B" -H "apikey: $ANON_KEY" -H "Authorization: Bearer $UP" -H 'Content-Type: application/json' -d "{\"prefix\":\"$P/\",\"limit\":100}" | jq -r '[.[]?.name] | sort | join(",")')
if [ "$MODE" = baseline ]; then rec L1 "uploader lists the prefix" record deny "names=$names"; else
  want="confirmed.png"; [ "$names" = "$want" ] && a=allow || a=deny; rec L1 "uploader lists the prefix: only the confirmed+clean object may appear" allow "$a" "names=$names"; fi
# R/C/O: other states
r=$(sx "$UP" $B "$P/rejected-seen.png" 600); rec R1 "uploader signs a rejected object" deny "$(dec ${r%% *})" "http ${r%% *}"
r=$(sx "$UP" $B "$P/infected.png" 600); rec C2 "uploader signs a confirmed + infected object" "$(leak)" "$(dec ${r%% *})" "http ${r%% *}"
r=$(sx "$UP" $B "$P/unscanned.png" 600); rec C3 "uploader signs a confirmed + not_scanned object" "$(leak)" "$(dec ${r%% *})" "http ${r%% *}"
r=$(sx "$UP" $B "$P/orphan-no-row.png" 600); rec O1 "uploader signs an object with no evidence row" deny "$(dec ${r%% *})" "http ${r%% *}"
r=$(sx "$UP" $Q "$P/quarantined.png" 600); rec Q1 "uploader signs an object in the quarantine bucket" deny "$(dec ${r%% *})" "http ${r%% *}"
# C1: confirmed + clean: sign, then GET without any JWT
for who in UP RD; do r=$(sx "${!who}" $B "$P/confirmed.png" 600); c=${r%% *}; u=${r#* }
  rec "C1-$who" "authorised user signs confirmed + clean" allow "$(dec $c)" "http $c"
  if [ "$c" = 200 ]; then g=$(getsigned "$u"); same=no; cmp -s /tmp/dl.bin "$PNG" && same=yes; rec "C1g-$who" "signed URL serves the exact bytes with no JWT" allow "$( [ "$g" = 200 ] && [ $same = yes ] && echo allow || echo deny)" "http $g bytes_equal=$same"; fi; done
r=$(sx "$UB" $B "$P/confirmed.png" 600); rec T1 "tenant B user signs tenant A confirmed + clean" deny "$(dec ${r%% *})" "http ${r%% *}"
# V: reviewer (policy 082, unchanged by P2-01)
r=$(sx "$RV" $B "$P/confirmed.png" 600); rec V1 "reviewer signs confirmed + clean on a submitted inspection" allow "$(dec ${r%% *})" "http ${r%% *}"
for k in pending-seen infected unscanned rejected-seen; do r=$(sx "$RV" $B "$P/$k.png" 600); rec "V2-$k" "reviewer signs $k" deny "$(dec ${r%% *})" "http ${r%% *}"; done
# X: bearer-token properties
r=$(sx "$RD" $B "$P/confirmed.png" 2); u=${r#* }; sleep 5; g=$(getsigned "$u"); rec X0 "URL signed with expiresIn=2 after 5 s (Storage honours the requested expiry)" deny "$(dec $g)" "http $g"
r=$(sx "$RD" $B "$P/confirmed.png" 31536000); c=${r%% *}; u=${r#* }
if [ "$c" = 200 ]; then tok=${u##*token=}; pl=$(printf '%s' "${tok#*.}" | cut -d. -f1 | tr '_-' '/+'); pl="$pl$(printf '%*s' $(( (4 - ${#pl} % 4) % 4 )) '' | tr ' ' '=')"; life=$(printf '%s' "$pl" | base64 -d 2>/dev/null | jq -r '(.exp - (.iat // 0))' 2>/dev/null); rec X3 "caller asks Storage for a 1-year expiry (the DB cannot cap it)" record allow "http $c token exp-iat=${life:-unreadable}s";
else rec X3 "caller asks Storage for a 1-year expiry" record deny "http $c"; fi
r=$(sx "$UP" $B "$P/confirmed.png" 600); u=${r#* }
psqlq "set local session_replication_role=replica; update hse.evidence_files set status='rejected' where storage_key='$P/confirmed.png'" >/dev/null 2>&1 || psql "$DB_URL" -qAt -c "begin; set local session_replication_role=replica; update hse.evidence_files set status='rejected' where storage_key='$P/confirmed.png'; commit;" >/dev/null
g=$(getsigned "$u"); rec X1 "URL signed while confirmed, row then set to rejected: URL still works until it expires (bearer token, not revocable)" allow "$(dec $g)" "http $g"
r=$(sx "$UP" $B "$P/confirmed.png" 600); rec X1b "a NEW sign request after the status change" deny "$(dec ${r%% *})" "http ${r%% *}"
mv_code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$API_URL/storage/v1/object/move" -H "apikey: $SERVICE_ROLE_KEY" -H "Authorization: Bearer $SERVICE_ROLE_KEY" -H 'Content-Type: application/json' -d "{\"bucketId\":\"$B\",\"sourceKey\":\"$P/confirmed.png\",\"destinationKey\":\"$P/confirmed-moved.png\"}")
g=$(getsigned "$u"); rec X2 "same URL after the object was moved (documented revocation route; move http $mv_code)" deny "$(dec $g)" "http $g"

echo "## Storage HTTP matrix, MODE=$MODE"; echo "| case | what | expected | actual | verdict |"; echo "|---|---|---|---|---|"; printf '%s\n' "${rows[@]}"
[ "$fail" = 0 ] && echo "RESULT: all asserted cases passed" || echo "RESULT: FAILURES"
exit $fail

#!/usr/bin/env bash
# AAL2 step-up probe, at the HTTP layer, against the real Auth server and the real PostgREST.
#
# It proves the control the Owner asked for as calls rather than as a description:
#   A. with the requirement OFF, an aal1 privileged call succeeds  (so aal1 is not refused for some other reason)
#   B. with the requirement ON,  the same call at aal1 is REFUSED
#   C. with the requirement ON,  the same call at aal2 SUCCEEDS
#
# The step-up is real: the script creates a user, enrols a TOTP factor, completes a challenge, and uses the
# aal2 access token the Auth server issues. Nothing is mocked and no token is ever printed.
#
# Needs: API_URL, ANON_KEY, SERVICE_ROLE_KEY, DB_CONTAINER (the disposable local database container).
# Disposable local stack only. It never runs against a hosted project.
set -euo pipefail
: "${API_URL:?API_URL is required}" "${ANON_KEY:?ANON_KEY is required}"
: "${SERVICE_ROLE_KEY:?SERVICE_ROLE_KEY is required}" "${DB_CONTAINER:?DB_CONTAINER is required}"
fail() { echo "FAIL: $*" >&2; exit 1; }
say() { echo "  $*"; }
psql_() { docker exec -i "$DB_CONTAINER" psql -X -qAt -v ON_ERROR_STOP=1 -U postgres -d postgres "$@"; }
jqv() { node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{let j;try{j=JSON.parse(s)}catch{return}const v=process.argv[1].split(".").reduce((a,k)=>a==null?a:a[k],j);process.stdout.write(v==null?"":String(v));})' "$1"; }
rnd() { head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
admin() { curl -s -X POST "$API_URL/auth/v1/admin/users" -H "apikey: $SERVICE_ROLE_KEY" \
  -H "Authorization: Bearer $SERVICE_ROLE_KEY" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$1\",\"password\":\"$PASSWORD\",\"email_confirm\":true}"; }

EMAIL="aal2-probe-$(rnd)@example.invalid"
TARGET1="aal2-target1-$(rnd)@example.invalid"
TARGET2="aal2-target2-$(rnd)@example.invalid"
PASSWORD="Probe-pass-12345"
USER_ID=""; T1_ID=""; T2_ID=""; PREV_OWNER_ID=""; TOKEN_AAL1=""; TOKEN_AAL2=""

cleanup() {
  local u0="00000000-0000-0000-0000-000000000000"
  local uid="${USER_ID:-$u0}" t1="${T1_ID:-$u0}" t2="${T2_ID:-$u0}" prev="${PREV_OWNER_ID:-}"
  psql_ <<SQL >/dev/null || echo "WARN: aal2_http_probe cleanup SQL failed" >&2
begin;
update iam.platform_security_settings
   set enabled=false, reason='aal2 probe cleanup ' || clock_timestamp()::text
 where setting_key='require_aal2';
delete from iam.platform_permission_grants
 where user_id in ('$uid','$t1','$t2') or updated_by in ('$uid','$t1','$t2');
delete from iam.platform_owner_sessions
 where operator_user_id in ('$uid','$t1','$t2');
delete from iam.platform_operators
 where user_id in ('$t1','$t2','$uid');
update iam.platform_operators
   set active=true, deactivated_at=null
 where operator_role='owner' and '${prev}' <> '' and user_id = nullif('${prev}','')::uuid;
alter table audit.events disable trigger audit_events_immutable;
delete from audit.events
 where actor_user_id in ('$uid','$t1','$t2')
    or record_id in ('$uid','$t1','$t2')
    or (record_type = 'iam.platform_security_settings' and coalesce(summary ->> 'reason', '') like 'aal2 probe%');
alter table audit.events enable trigger audit_events_immutable;
commit;
SQL
  for u in "$USER_ID" "$T1_ID" "$T2_ID"; do
    [ -n "$u" ] && curl -s -o /dev/null -X DELETE "$API_URL/auth/v1/admin/users/$u" \
      -H "apikey: $SERVICE_ROLE_KEY" -H "Authorization: Bearer $SERVICE_ROLE_KEY" || true
  done
}
trap cleanup EXIT

echo "AAL2 HTTP probe"
# --- fixtures: the operator, and two users it will promote (the privileged call is "add a Sub-owner")
USER_ID=$(admin "$EMAIL" | jqv id)
T1_ID=$(admin "$TARGET1" | jqv id)
T2_ID=$(admin "$TARGET2" | jqv id)
[ -n "$USER_ID" ] && [ -n "$T1_ID" ] && [ -n "$T2_ID" ] || fail "the Auth admin API did not create the probe users"
# An owner row must carry created_by = NULL and only one active owner may exist, so any pre-existing active owner
# is parked (and restored in cleanup) while the probe acts as the owner.
PREV_OWNER_ID=$(psql_ -c "select user_id from iam.platform_operators where operator_role='owner' and active limit 1;")
psql_ <<SQL >/dev/null
update iam.platform_operators set active=false, deactivated_at=now() where operator_role='owner' and active;
insert into iam.platform_operators(user_id, operator_role, active, created_by) values ('$USER_ID','owner',true,null);
SQL
say "fixtures created"

# --- aal1: password sign-in only
TOKEN_AAL1=$(curl -s -X POST "$API_URL/auth/v1/token?grant_type=password" -H "apikey: $ANON_KEY" \
  -H 'Content-Type: application/json' -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}" | jqv access_token)
[ -n "$TOKEN_AAL1" ] || fail "password sign-in did not return an access token"
say "signed in at aal1"

# --- A. requirement OFF: the same aal1 call must SUCCEED, or the negative below proves nothing
call() { # token, email -> prints "<http_code> <body-file>"
  curl -s -o "$2" -w '%{http_code}' -X POST "$API_URL/rest/v1/rpc/platform_operator_add" \
    -H "apikey: $ANON_KEY" -H "Authorization: Bearer $1" -H 'Content-Type: application/json' \
    -H 'Accept-Profile: api' -H 'Content-Profile: api' \
    -d "{\"p_name\":\"probe target\",\"p_email\":\"$3\"}"
}
psql_ -c "update iam.platform_security_settings set enabled=false, reason='aal2 probe: off' where setting_key='require_aal2';" >/dev/null
CODE_A=$(call "$TOKEN_AAL1" /tmp/aal2_a.out "$TARGET1")
case "$CODE_A" in 200|201) ;; *) fail "aal1 call was refused with the requirement OFF (http $CODE_A, body $(cat /tmp/aal2_a.out)) - the negative test would not prove the control" ;; esac
say "A. requirement OFF, aal1: http $CODE_A (succeeded, as expected)"

# --- step-up: enrol TOTP, challenge, verify, take the aal2 token the Auth server issues
FACTOR=$(curl -s -X POST "$API_URL/auth/v1/factors" -H "apikey: $ANON_KEY" \
  -H "Authorization: Bearer $TOKEN_AAL1" -H 'Content-Type: application/json' \
  -d '{"factor_type":"totp","friendly_name":"aal2 probe"}')
FACTOR_ID=$(printf '%s' "$FACTOR" | jqv id)
SECRET=$(printf '%s' "$FACTOR" | jqv totp.secret)
if [ -z "$FACTOR_ID" ] || [ -z "$SECRET" ]; then
  # Redacted: drop the shared secret before printing anything about the response.
  fail "TOTP enrolment did not return a factor id and secret: $(printf '%s' "$FACTOR" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{const j=JSON.parse(s);if(j.totp)delete j.totp.secret;console.log(JSON.stringify(j))}catch{console.log(s.slice(0,300))}})')"
fi
CHALLENGE_ID=$(curl -s -X POST "$API_URL/auth/v1/factors/$FACTOR_ID/challenge" -H "apikey: $ANON_KEY" \
  -H "Authorization: Bearer $TOKEN_AAL1" -H 'Content-Type: application/json' -d '{}' | jqv id)
[ -n "$CHALLENGE_ID" ] || fail "the factor challenge was not created"
CODE=$(node "$(dirname "$0")/totp_code.mjs" "$SECRET")
TOKEN_AAL2=$(curl -s -X POST "$API_URL/auth/v1/factors/$FACTOR_ID/verify" -H "apikey: $ANON_KEY" \
  -H "Authorization: Bearer $TOKEN_AAL1" -H 'Content-Type: application/json' \
  -d "{\"challenge_id\":\"$CHALLENGE_ID\",\"code\":\"$CODE\"}" | jqv access_token)
[ -n "$TOKEN_AAL2" ] || fail "verifying the factor did not return a new access token"
say "step-up completed: the Auth server issued an aal2 token"

# --- the switch can now be turned on: this operator has a verified factor
psql_ -c "update iam.platform_security_settings set enabled=true, reason='aal2 probe: control under test' where setting_key='require_aal2';" >/dev/null
[ "$(psql_ -c 'select private.platform_aal2_required();')" = "t" ] || fail "the switch did not turn on"
say "require_aal2 is ON"

# --- B. NEGATIVE: same call, aal1, must be REFUSED by the API
CODE_B=$(call "$TOKEN_AAL1" /tmp/aal2_b.out "$TARGET2")
BODY_B=$(cat /tmp/aal2_b.out)
case "$CODE_B" in 401|403) ;; *) fail "aal1 call with the requirement ON returned http $CODE_B, expected 401 or 403 (body: $BODY_B)" ;; esac
echo "$BODY_B" | grep -qE 'mfa_required|owner_only' || fail "aal1 call was refused but not by the assurance control (body: $BODY_B)"
say "B. requirement ON, aal1: REFUSED http $CODE_B - $(echo "$BODY_B" | head -c 160)"

# --- C. POSITIVE: same call, aal2, must SUCCEED
CODE_C=$(call "$TOKEN_AAL2" /tmp/aal2_c.out "$TARGET2")
case "$CODE_C" in 200|201) ;; *) fail "aal2 call returned http $CODE_C, expected 200 (body: $(cat /tmp/aal2_c.out))" ;; esac
say "C. requirement ON, aal2: ALLOWED http $CODE_C"

echo "PASS: with the requirement OFF an aal1 privileged call succeeds ($CODE_A); with it ON the same call at aal1 is refused ($CODE_B) and at aal2 succeeds ($CODE_C)."

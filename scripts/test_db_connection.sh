#!/usr/bin/env bash
# Tests for scripts/db_connection.sh. No network and no secrets: the management API is exercised through a
# stub curl, and every fixture is generated locally.
#
# Runs in CI in the workflow-logic job of .github/workflows/database.yml.

set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
CONN="$HERE/db_connection.sh"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0
ok()  { printf 'PASS  %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf 'FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '      %s\n' "$2"; fail=$((fail + 1)); }

run() {
  "$@" >"$TMP/out" 2>"$TMP/err"
  RC=$?
  OUT=$(cat "$TMP/out")
  ERR=$(cat "$TMP/err")
}

REF=ekwimtbmfouiobjwpuev
HOST=aws-0-eu-central-1.pooler.supabase.com
PASSWORD='p@ss:w/rd%#?&x y'
export SUPABASE_PROJECT_REF="$REF"
export SUPABASE_POOLER_HOST="$HOST"
export SUPABASE_DB_PASSWORD="$PASSWORD"

url_for() {  # url_for <user> <host> <port> <db> <sslmode> <password> <outfile>
  python3 - "$1" "$2" "$3" "$4" "$5" "$6" "$7" <<'PY'
import sys, urllib.parse
user, host, port, db, sslmode, pw, out = sys.argv[1:8]
url = "postgresql://%s:%s@%s:%s/%s?sslmode=%s" % (
    urllib.parse.quote(user, safe=""), urllib.parse.quote(pw, safe=""), host, port, db, sslmode)
open(out, "w").write(url)
PY
}

# ---------------------------------------------------------------- build + correct configuration

run "$CONN" build "$TMP/db.url"
if [ "$RC" -eq 0 ] && [ -s "$TMP/db.url" ] && [ "$(stat -c '%a' "$TMP/db.url")" = "600" ]; then
  ok "build: the connection file is written with mode 600"
else
  bad "build: the connection file is written with mode 600" "rc=$RC"
fi

if ! printf '%s' "$OUT$ERR" | grep -qF "$PASSWORD"; then
  ok "build: the password never appears in the output"
else
  bad "build: the password never appears in the output" "out=$OUT"
fi

run "$CONN" check "$TMP/db.url" "$REF" "$HOST" --skip-api
if [ "$RC" -eq 0 ]; then
  ok "check: a correct IPv4 session-pooler configuration passes"
else
  bad "check: a correct IPv4 session-pooler configuration passes" "rc=$RC err=$ERR"
fi

if ! printf '%s' "$OUT$ERR" | grep -qF "$PASSWORD" && ! printf '%s' "$OUT$ERR" | grep -qF 'postgresql://'; then
  ok "check: neither the password nor the connection URL appears in the output"
else
  bad "check: neither the password nor the connection URL appears in the output" "out=$OUT err=$ERR"
fi

# ---------------------------------------------------------------- password encoding round-trip

roundtrip=$(python3 - "$TMP/db.url" "$PASSWORD" <<'PY'
import sys, urllib.parse
url = open(sys.argv[1]).read().strip()
got = urllib.parse.unquote(urllib.parse.urlsplit(url).password or "")
print("match" if got == sys.argv[2] else "mismatch")
PY
)
if [ "$roundtrip" = "match" ]; then
  ok "build: a password with @ : / % # ? & and a space is URL-encoded and round-trips exactly"
else
  bad "build: a password with @ : / % # ? & and a space is URL-encoded and round-trips exactly" "got=$roundtrip"
fi

# ---------------------------------------------------------------- rejected configurations

url_for "postgres.$REF" "db.$REF.supabase.co" 5432 postgres require "$PASSWORD" "$TMP/wrong-host"
run "$CONN" check "$TMP/wrong-host" "$REF" "$HOST" --skip-api
if [ "$RC" -ne 0 ]; then ok "check: the direct project host is rejected"; else bad "check: the direct project host is rejected" "rc=$RC"; fi

url_for "postgres.$REF" "$HOST" 6543 postgres require "$PASSWORD" "$TMP/wrong-port"
run "$CONN" check "$TMP/wrong-port" "$REF" "$HOST" --skip-api
if [ "$RC" -ne 0 ]; then ok "check: the transaction pooler port is rejected"; else bad "check: the transaction pooler port is rejected" "rc=$RC"; fi

url_for "postgres.$REF" "$HOST" 5432 postgresdb require "$PASSWORD" "$TMP/wrong-db"
run "$CONN" check "$TMP/wrong-db" "$REF" "$HOST" --skip-api
if [ "$RC" -ne 0 ]; then ok "check: a different database is rejected"; else bad "check: a different database is rejected" "rc=$RC"; fi

url_for "postgres.otheroffrefrefrefrf" "$HOST" 5432 postgres require "$PASSWORD" "$TMP/wrong-ref"
run "$CONN" check "$TMP/wrong-ref" "$REF" "$HOST" --skip-api
if [ "$RC" -ne 0 ]; then ok "check: a different project reference in the user is rejected"; else bad "check: a different project reference in the user is rejected" "rc=$RC"; fi

url_for "postgres" "$HOST" 5432 postgres require "$PASSWORD" "$TMP/wrong-user"
run "$CONN" check "$TMP/wrong-user" "$REF" "$HOST" --skip-api
if [ "$RC" -ne 0 ]; then ok "check: a user without the project reference is rejected"; else bad "check: a user without the project reference is rejected" "rc=$RC"; fi

url_for "someone.else@example.com" "$HOST" 5432 postgres require "$PASSWORD" "$TMP/other-user"
run "$CONN" check "$TMP/other-user" "$REF" "$HOST" --skip-api
if [ "$RC" -ne 0 ]; then ok "check: an unrelated user is rejected"; else bad "check: an unrelated user is rejected" "rc=$RC"; fi

url_for "postgres.$REF" "$HOST" 5432 postgres disable "$PASSWORD" "$TMP/no-ssl"
run "$CONN" check "$TMP/no-ssl" "$REF" "$HOST" --skip-api
if [ "$RC" -ne 0 ]; then ok "check: sslmode=disable is rejected"; else bad "check: sslmode=disable is rejected" "rc=$RC"; fi

url_for "postgres.$REF" "$HOST" 5432 postgres prefer "$PASSWORD" "$TMP/prefer-ssl"
run "$CONN" check "$TMP/prefer-ssl" "$REF" "$HOST" --skip-api
if [ "$RC" -ne 0 ]; then ok "check: sslmode=prefer is rejected"; else bad "check: sslmode=prefer is rejected" "rc=$RC"; fi

: > "$TMP/empty.url"
run "$CONN" check "$TMP/empty.url" "$REF" "$HOST" --skip-api
if [ "$RC" -ne 0 ]; then ok "check: an empty connection file is rejected"; else bad "check: an empty connection file is rejected" "rc=$RC"; fi

printf 'not-a-url\n' > "$TMP/garbage.url"
run "$CONN" check "$TMP/garbage.url" "$REF" "$HOST" --skip-api
if [ "$RC" -ne 0 ]; then ok "check: a malformed connection file is rejected"; else bad "check: a malformed connection file is rejected" "rc=$RC"; fi

run "$CONN" check "$TMP/missing.url" "$REF" "$HOST" --skip-api
if [ "$RC" -ne 0 ]; then ok "check: a missing connection file is rejected"; else bad "check: a missing connection file is rejected" "rc=$RC"; fi

printf 'postgresql://postgres.%s:pw@%s:5432/postgres\n' "$REF" "$HOST" > "$TMP/no-sslmode"
run "$CONN" check "$TMP/no-sslmode" "$REF" "$HOST" --skip-api
if [ "$RC" -ne 0 ]; then ok "check: a URL without sslmode is rejected"; else bad "check: a URL without sslmode is rejected" "rc=$RC"; fi

# ---------------------------------------------------------------- management API check (stub curl)

mkdir -p "$TMP/bin"
cat > "$TMP/bin/curl" <<'FAKE'
#!/usr/bin/env bash
out=""; url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    -w|-H) shift 2 ;;
    -s) shift ;;
    *) url=$1; shift ;;
  esac
done
[ -n "$out" ] && printf '%s' "${FAKE_CURL_BODY:-}" > "$out"
printf '%s' "${FAKE_CURL_CODE:-200}"
FAKE
chmod +x "$TMP/bin/curl"

export SUPABASE_ACCESS_TOKEN=stub-token

PATH="$TMP/bin:$PATH" FAKE_CURL_CODE=200 FAKE_CURL_BODY="{\"id\":\"$REF\",\"name\":\"recovera\"}" run "$CONN" check "$TMP/db.url" "$REF" "$HOST"
if [ "$RC" -eq 0 ] && printf '%s' "$ERR" | grep -qF "management API confirms project id exactly: $REF"; then
  ok "check: the management API confirms the project id when it matches exactly"
else
  bad "check: the management API confirms the project id when it matches exactly" "rc=$RC err=$ERR"
fi

PATH="$TMP/bin:$PATH" FAKE_CURL_CODE=200 FAKE_CURL_BODY='{"id":"abcdefghijklmnopqrst"}' run "$CONN" check "$TMP/db.url" "$REF" "$HOST"
if [ "$RC" -ne 0 ]; then
  ok "check: a management API id that differs is rejected"
else
  bad "check: a management API id that differs is rejected" "rc=$RC"
fi

PATH="$TMP/bin:$PATH" FAKE_CURL_CODE=403 FAKE_CURL_BODY='{"message":"forbidden"}' run "$CONN" check "$TMP/db.url" "$REF" "$HOST"
if [ "$RC" -ne 0 ]; then
  ok "check: a management API failure is rejected"
else
  bad "check: a management API failure is rejected" "rc=$RC"
fi

if ! printf '%s' "$OUT$ERR" | grep -qF 'stub-token'; then
  ok "check: the access token never appears in the output"
else
  bad "check: the access token never appears in the output" "out=$OUT err=$ERR"
fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]

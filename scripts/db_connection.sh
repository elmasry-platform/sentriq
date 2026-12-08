#!/usr/bin/env bash
# Builds and verifies the IPv4 connection the migration workflow uses.
#
# The project's own endpoint (db.<ref>.supabase.co) is IPv6-only and GitHub-hosted runners have no IPv6,
# so the CLI must talk to the IPv4 shared pooler in session mode on port 5432. The connection URL is
# built here, kept in a 0600 file, and never printed: this script prints only field-level facts.
#
# Every check is exact. No substring matching, no defaults, no fallback to the direct endpoint.
#
# usage:
#   db_connection.sh build <outfile>                          env: SUPABASE_PROJECT_REF, SUPABASE_POOLER_HOST, SUPABASE_DB_PASSWORD
#   db_connection.sh check <urlfile> <ref> <host> [--skip-api]  env: SUPABASE_ACCESS_TOKEN (unless --skip-api)

set -euo pipefail

PROG=$(basename "$0")
APPROVED_PORT=5432
APPROVED_DB=postgres
APPROVED_SSLMODE=require

die() { local code=$1; shift; printf '%s: %s\n' "$PROG" "$*" >&2; exit "$code"; }
note() { printf '%s: %s\n' "$PROG" "$*" >&2; }

usage() {
  cat >&2 <<'USAGE'
usage:
  db_connection.sh build <outfile>
  db_connection.sh check <urlfile> <expected-ref> <expected-host> [--skip-api]
USAGE
  exit 2
}

cmd_build() {
  [ "$#" -eq 1 ] || usage
  local out=$1
  : "${SUPABASE_PROJECT_REF:?SUPABASE_PROJECT_REF must be set}"
  : "${SUPABASE_POOLER_HOST:?SUPABASE_POOLER_HOST must be set}"
  : "${SUPABASE_DB_PASSWORD:?SUPABASE_DB_PASSWORD must be set}"
  python3 - "$out" <<'PY' || die 5 "building the connection URL failed"
import os, sys, urllib.parse
out = sys.argv[1]
ref = os.environ["SUPABASE_PROJECT_REF"]
host = os.environ["SUPABASE_POOLER_HOST"]
pw = os.environ["SUPABASE_DB_PASSWORD"]
user = "postgres." + ref
url = "postgresql://%s:%s@%s:5432/postgres?sslmode=require" % (
    urllib.parse.quote(user, safe=""),
    urllib.parse.quote(pw, safe=""),
    host,
)
fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as fh:
    fh.write(url)
PY
  chmod 600 "$out" 2>/dev/null || true
  [ -s "$out" ] || die 5 "the connection file was not written"
  note "connection file written; its contents are never printed"
}

cmd_check() {
  [ "$#" -ge 3 ] || usage
  local urlfile=$1 ref=$2 host=$3 skip_api=no
  [ "${4:-}" = "--skip-api" ] && skip_api=yes
  [ -f "$urlfile" ] || die 2 "the connection file $urlfile is missing"
  [ -s "$urlfile" ] || die 2 "the connection file is empty"
  printf '%s' "$ref" | grep -qE '^[a-z0-9]{20}$' || die 2 "the expected project reference is malformed: $ref"
  [ -n "$host" ] || die 2 "the expected pooler host is empty"

  # Field-by-field parse. The password itself is never emitted, only whether it is present.
  local parsed
  parsed=$(python3 - "$urlfile" <<'PY'
import sys, urllib.parse
url = open(sys.argv[1]).read().strip()
parts = urllib.parse.urlsplit(url)
query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
print("scheme=" + (parts.scheme or ""))
print("user=" + (urllib.parse.unquote(parts.username) if parts.username else ""))
print("password_present=" + ("yes" if parts.password else "no"))
print("host=" + (parts.hostname or ""))
print("port=" + (str(parts.port) if parts.port else ""))
print("dbname=" + (parts.path.lstrip("/") if parts.path else ""))
print("sslmode=" + ",".join(query.get("sslmode", [""])))
PY
) || die 2 "the connection URL could not be parsed; refusing to connect"

  local scheme user password_present host_seen port dbname sslmode
  scheme=$(printf '%s\n' "$parsed" | sed -n 's/^scheme=//p')
  user=$(printf '%s\n' "$parsed" | sed -n 's/^user=//p')
  password_present=$(printf '%s\n' "$parsed" | sed -n 's/^password_present=//p')
  host_seen=$(printf '%s\n' "$parsed" | sed -n 's/^host=//p')
  port=$(printf '%s\n' "$parsed" | sed -n 's/^port=//p')
  dbname=$(printf '%s\n' "$parsed" | sed -n 's/^dbname=//p')
  sslmode=$(printf '%s\n' "$parsed" | sed -n 's/^sslmode=//p')

  [ "$scheme" = "postgresql" ] || die 3 "the connection scheme is '$scheme', not postgresql"
  [ "$user" = "postgres.$ref" ] || die 3 "the connection user is not postgres.$ref"
  [ "$password_present" = "yes" ] || die 3 "the connection URL carries no password"
  [ "$host_seen" = "$host" ] || die 3 "the connection host is '$host_seen', not the approved '$host'"
  [ "$port" = "$APPROVED_PORT" ] || die 3 "the connection port is '$port', not the approved $APPROVED_PORT"
  [ "$dbname" = "$APPROVED_DB" ] || die 3 "the connection database is '$dbname', not the approved $APPROVED_DB"
  [ "$sslmode" = "$APPROVED_SSLMODE" ] || die 3 "the connection sslmode is '$sslmode', not the approved $APPROVED_SSLMODE"

  note "connection verified: postgres.$ref @ $host:$APPROVED_PORT/$APPROVED_DB sslmode=$APPROVED_SSLMODE"

  if [ "$skip_api" = "yes" ]; then
    note "management API check skipped"
    return 0
  fi
  : "${SUPABASE_ACCESS_TOKEN:?SUPABASE_ACCESS_TOKEN must be set for the management API check}"
  command -v curl >/dev/null 2>&1 || die 2 "curl is required for the management API check"
  local body code api_id
  body=$(mktemp)
  set +e
  code=$(curl -s -o "$body" -w '%{http_code}' \
    -H "Authorization: Bearer $SUPABASE_ACCESS_TOKEN" \
    "https://api.supabase.com/v1/projects/$ref")
  set -e
  [ "$code" = "200" ] || { rm -f "$body"; die 4 "the management API returned HTTP $code for project $ref"; }
  api_id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("id",""))' "$body" 2>/dev/null || true)
  rm -f "$body"
  [ "$api_id" = "$ref" ] || die 4 "the management API reported project id '$api_id', not the expected '$ref'"
  note "management API confirms project id exactly: $ref"
}

cmd=${1:-}
[ -n "$cmd" ] || usage
shift || true
case "$cmd" in
  build) cmd_build "$@" ;;
  check) cmd_check "$@" ;;
  -h|--help|help) usage ;;
  *) usage ;;
esac

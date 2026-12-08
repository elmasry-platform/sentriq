#!/usr/bin/env bash
# Migration plan handling for the deploy-migrations job.
#
# Why this exists: `supabase db push --dry-run` writes the migration list to stderr and only
# "Finished supabase db push." to stdout. A `| tee log` capture keeps stdout alone, so the list never
# reaches the log, a parser that greps that log finds nothing, and the old step treated "found nothing"
# as "unrecognised wording, push anyway". That is how run 47949203930 (job 147090898423) pushed without
# ever reading a plan.
#
# Every subcommand fails closed. Empty, malformed, unrecognised or inconsistent input is a non-zero
# exit, never an empty set and never an optimistic default.

set -euo pipefail

PROG=$(basename "$0")
BULLET_RE='^[[:space:]]*[^[:alnum:][:space:]]+[[:space:]]+[0-9]{12,14}_[a-z0-9_]+\.sql[[:space:]]*$'
MIGRATION_RE='^supabase/migrations/[0-9]{12,14}_[a-z0-9_]+\.sql$'

die() { local code=$1; shift; printf '%s: %s\n' "$PROG" "$*" >&2; exit "$code"; }
note() { printf '%s: %s\n' "$PROG" "$*" >&2; }
strip_ansi() { sed -E 's/\x1b\[[0-9;]*[A-Za-z]//g'; }

usage() {
  cat >&2 <<'USAGE'
usage:
  migration_plan.sh capture  <logfile> -- <command...>   run a command, capture stdout+stderr together, fail on non-zero
  migration_plan.sh target   <logfile> <project-ref>     require exactly one Target line, naming that project ref
  migration_plan.sh pending  <logfile>                   print the pending migrations the dry run listed (fails closed)
  migration_plan.sh ledger   <outfile>                   write the remote ledger versions, ascending (psql, fails closed)
  migration_plan.sh expected <before> <sha> <ledger>     print the migrations this push introduces that the ledger lacks
  migration_plan.sh compare  <pending> <expected>        require the pending set to equal the expected set exactly
USAGE
  exit 2
}

cmd_capture() {
  [ "$#" -ge 3 ] || usage
  local log=$1; shift
  [ "${1:-}" = "--" ] || die 2 "capture expects '--' before the command"
  shift
  local rc=0
  set +e
  "$@" 2>&1 | tee "$log"
  rc=${PIPESTATUS[0]}
  set -e
  [ "$rc" -eq 0 ] || die 5 "the dry run failed with status $rc; its output is not a plan: $*"
  [ -s "$log" ] || die 5 "the dry run produced no output at all; that is not a plan"
}

cmd_target() {
  [ "$#" -eq 2 ] || usage
  local log=$1 ref=$2 clean n payload parsed
  [ -s "$log" ] || die 2 "the dry-run log is empty; the target cannot be confirmed"
  clean=$(strip_ansi < "$log" | tr -d '\r')
  n=$(printf '%s\n' "$clean" | grep -c '^Target: project ' || true)
  [ "$n" -eq 1 ] || die 2 "expected exactly one 'Target: project' line in the dry-run log, found $n"
  payload=$(printf '%s\n' "$clean" | grep '^Target: project ' | sed -E 's/^Target: project //')
  # The CLI appends a branch label after a middle dot ("recovera (ref) \u00b7 production"); drop it.
  payload=$(printf '%s' "$payload" | sed -E 's/[[:space:]]*\xc2\xb7.*$//')
  payload=$(printf '%s' "$payload" | sed -E 's/[[:space:]]+$//')
  # Two shapes are real: "project <ref>" and "project <name> (<ref>)". Anything else is malformed.
  if printf '%s' "$payload" | grep -qE '^[a-z0-9]{20}$'; then
    parsed=$payload
  elif printf '%s' "$payload" | grep -qE '^[A-Za-z0-9._ -]+ \([a-z0-9]{20}\)$'; then
    parsed=$(printf '%s' "$payload" | sed -E 's/^.*\(([a-z0-9]{20})\)$/\1/')
  else
    die 2 "malformed 'Target: project' line; refusing to guess the project from: '$payload'"
  fi
  [ "$parsed" = "$ref" ] \
    || die 2 "the dry run targeted project $parsed, which is not the expected $ref"
  note "dry-run target confirmed by exact reference: $parsed"
}

cmd_pending() {
  [ "$#" -eq 1 ] || usage
  local log=$1 clean headers none bad
  [ -s "$log" ] || die 2 "the dry-run log is empty; refusing to guess the pending set"
  clean=$(strip_ansi < "$log")
  printf '%s\n' "$clean" | grep -qx 'DRY RUN: migrations will \*not\* be pushed to the database\.' \
    || die 2 "no dry-run banner in the log; refusing to treat this output as a dry run"
  headers=$(printf '%s\n' "$clean" | grep -cx 'Would push these migrations:' || true)
  none=$(printf '%s\n' "$clean" | grep -cx 'Remote database is up to date\.' || true)
  [ "$headers" -le 1 ] || die 2 "the log repeats the migration-list header $headers times"
  [ "$none" -le 1 ] || die 2 "the log repeats the up-to-date marker $none times"
  if [ "$headers" -eq 1 ] && [ "$none" -eq 1 ]; then
    die 2 "the log says both that migrations would be pushed and that the remote database is up to date"
  fi
  if [ "$headers" -eq 0 ] && [ "$none" -eq 0 ]; then
    die 2 "the log holds neither a migration list nor an up-to-date marker; refusing to guess"
  fi
  bad=$(printf '%s\n' "$clean" | grep -E '\.sql' | grep -vE "$BULLET_RE" || true)
  if [ -n "$bad" ]; then
    die 2 "the dry-run output contains lines that are not well-formed migration entries:
$bad"
  fi
  if [ "$none" -eq 1 ]; then
    return 0
  fi
  local versions
  versions=$(printf '%s\n' "$clean" | grep -E "$BULLET_RE" \
    | sed -E 's/^[[:space:]]*[^[:alnum:][:space:]]+[[:space:]]+([0-9]{12,14}_[a-z0-9_]+\.sql)[[:space:]]*$/\1/')
  [ -n "$versions" ] || die 2 "the migration-list header is present but no migration line follows it"
  printf '%s\n' "$versions" | sort -u
}

cmd_ledger() {
  [ "$#" -eq 1 ] || usage
  local out=$1 raw line
  : "${SUPABASE_PROJECT_REF:?SUPABASE_PROJECT_REF must be set}"
  : "${SUPABASE_DB_PASSWORD:?SUPABASE_DB_PASSWORD must be set}"
  : "${SUPABASE_POOLER_HOST:?SUPABASE_POOLER_HOST must be set}"
  command -v psql >/dev/null 2>&1 || die 2 "psql is required to read the remote ledger and it is not installed"
  local rc=0
  set +e
  raw=$(PGPASSWORD="$SUPABASE_DB_PASSWORD" psql \
      "host=$SUPABASE_POOLER_HOST port=5432 dbname=postgres user=postgres.$SUPABASE_PROJECT_REF sslmode=require" \
      -At -v ON_ERROR_STOP=1 -c 'select version from supabase_migrations.schema_migrations order by version' 2>&1)
  rc=$?
  set -e
  [ "$rc" -eq 0 ] || die 5 "reading the remote ledger failed with status $rc:
$raw"
  [ -n "$raw" ] || die 2 "the remote ledger returned no rows; refusing to plan against an empty history"
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    printf '%s' "$line" | grep -qE '^[0-9]{12,14}$' \
      || die 2 "the remote ledger returned a line that is not a migration version: $line"
  done <<< "$raw"
  printf '%s\n' "$raw" | sort > "$out"
  note "remote ledger read: $(grep -c . "$out") rows, head $(tail -n1 "$out")"
}

cmd_expected() {
  [ "$#" -eq 3 ] || usage
  local before=$1 sha=$2 ledger=$3 repo=${REPO:-.}
  case "$before" in
    ""|"null"|0000000000000000000000000000000000000000)
      die 2 "cannot derive the pushed range: the push event reports 'before' as '$before'" ;;
  esac
  [ -f "$ledger" ] || die 2 "the ledger file $ledger is missing; read the remote ledger first"
  local added expected bad
  added=$(git -C "$repo" diff --name-only --diff-filter=A "$before" "$sha" -- supabase/migrations)
  bad=$(printf '%s\n' "$added" | grep -v '^$' | grep -vE "$MIGRATION_RE" || true)
  if [ -n "$bad" ]; then
    die 2 "this push adds files under supabase/migrations that are not migrations:
$bad"
  fi
  expected=$(printf '%s\n' "$added" | grep -E "$MIGRATION_RE" | sed -E 's#^supabase/migrations/##' || true)
  local kept="" name version head_version first
  if [ -n "$expected" ]; then
    while IFS= read -r name; do
      [ -n "$name" ] || continue
      version=${name%%_*}
      if grep -qx "$version" "$ledger"; then
        note "already applied, not expected pending: $name"
        continue
      fi
      kept="$kept$name
"
    done <<< "$expected"
  fi
  kept=$(printf '%s' "$kept" | grep -v '^$' | sort -u || true)
  if [ -n "$kept" ]; then
    head_version=$(tail -n1 "$ledger")
    first=$(printf '%s\n' "$kept" | sed -E 's/^([0-9]{12,14})_.*/\1/' | sort | head -1)
    if [ -n "$head_version" ] && [ "$first" \< "$head_version" ]; then
      die 4 "the pushed migration $first sorts before the remote head $head_version; the remote history is not the expected sequence (that would need --include-all, which this workflow never uses)"
    fi
    printf '%s\n' "$kept"
  fi
}

cmd_compare() {
  [ "$#" -eq 2 ] || usage
  local pending=$1 expected=$2 pt et
  [ -f "$pending" ] || die 2 "the pending file $pending is missing"
  [ -f "$expected" ] || die 2 "the expected file $expected is missing"
  pt=$(mktemp); et=$(mktemp)
  sort -u "$pending" > "$pt"
  sort -u "$expected" > "$et"
  local n
  n=$(grep -c . "$et" || true)
  if ! diff -u --label "expected from this push" --label "pending according to the dry run" "$et" "$pt" >&2; then
    rm -f "$pt" "$et"
    die 3 "the pending set does not match the set this push introduces; refusing to apply anything"
  fi
  rm -f "$pt" "$et"
  note "pending set matches the expected set exactly: $n migration(s)"
}

cmd=${1:-}
[ -n "$cmd" ] || usage
shift || true
case "$cmd" in
  capture)  cmd_capture "$@" ;;
  target)   cmd_target "$@" ;;
  pending)  cmd_pending "$@" ;;
  ledger)   cmd_ledger "$@" ;;
  expected) cmd_expected "$@" ;;
  compare)  cmd_compare "$@" ;;
  -h|--help|help) usage ;;
  *) usage ;;
esac

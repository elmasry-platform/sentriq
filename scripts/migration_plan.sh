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
  migration_plan.sh capture  <logfile> [--redact VAR] [--redact-file PATH] -- <command...>
                                                         run a command, capture stdout+stderr together, print a redacted
                                                         copy, fail on a non-zero exit or no output
  migration_plan.sh endpoint <logfile> <host> <port>      require the CLI's Target line to name exactly that host and port
  migration_plan.sh pending  <logfile>                   print the pending migrations the dry run listed (fails closed)
  migration_plan.sh ledger   <outfile>                   write the remote ledger versions, ascending (psql, fails closed)
  migration_plan.sh expected <before> <sha> <ledger>     print the migrations this push introduces that the ledger lacks
  migration_plan.sh compare  <pending> <expected> [--refresh <ledger-out>] [--ledger <ledger>]
                                                         require the pending set to be the set this push introduces,
                                                         tolerating only versions another run already applied
USAGE
  exit 2
}

cmd_capture() {
  local log="" redact_var="" redact_file="" line secret="" file_secret=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --redact)      redact_var=${2:?--redact needs a variable name}; shift 2 ;;
      --redact-file) redact_file=${2:?--redact-file needs a path}; shift 2 ;;
      --)            shift; break ;;
      *)
        if [ -z "$log" ]; then log=$1; shift; else die 2 "unexpected argument to capture: $1"; fi ;;
    esac
  done
  [ -n "$log" ] || usage
  [ "$#" -ge 1 ] || die 2 "capture needs a command after --"
  local rc=0
  set +e
  # Both streams into one file. The file keeps the raw text; only a redacted copy is printed, so a
  # credential that the CLI echoes can never reach the workflow log.
  "$@" 2>&1 | tee "$log" >/dev/null
  rc=${PIPESTATUS[0]}
  set -e
  if [ -n "$redact_var" ]; then
    secret=${!redact_var:-}
  fi
  if [ -n "$redact_file" ] && [ -f "$redact_file" ]; then
    file_secret=$(cat "$redact_file")
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    # Whole-value redaction first: a URL that contains the password must be masked as a unit.
    if [ -n "$file_secret" ]; then line=${line//$file_secret/***}; fi
    if [ -n "$secret" ]; then line=${line//$secret/***}; fi
    printf '%s\n' "$line"
  done < "$log"
  [ "$rc" -eq 0 ] || die 5 "the dry run failed with status $rc; its output is not a plan: $*"
  [ -s "$log" ] || die 5 "the dry run produced no output at all; that is not a plan"
}

cmd_endpoint() {
  [ "$#" -eq 3 ] || usage
  local log=$1 want_host=$2 want_port=$3 clean n payload hostport host port
  [ -s "$log" ] || die 2 "the dry-run log is empty; the endpoint the CLI used cannot be confirmed"
  clean=$(strip_ansi < "$log" | tr -d '\r')
  n=$(printf '%s\n' "$clean" | grep -c '^Target: ' || true)
  [ "$n" -eq 1 ] || die 2 "expected exactly one 'Target: ' line in the dry-run log, found $n"
  payload=$(printf '%s\n' "$clean" | grep '^Target: ' | sed -E 's/^Target: //')
  payload=$(printf '%s' "$payload" | sed -E 's/[[:space:]]+$//')
  if printf '%s' "$payload" | grep -qE '^custom Postgres \([^()]+\)$'; then
    hostport=$(printf '%s' "$payload" | sed -E 's/^custom Postgres \(([^()]+)\)$/\1/')
  elif printf '%s' "$payload" | grep -qE '^project '; then
    # A project target means the CLI went to the project's own endpoint, which is IPv6-only.
    die 2 "the CLI targeted a project directly ('$payload') instead of the approved IPv4 pooler; refusing"
  else
    die 2 "malformed 'Target: ' line; refusing to guess the endpoint from: '$payload'"
  fi
  host=${hostport%:*}
  port=${hostport##*:}
  [ "$port" != "$hostport" ] || die 2 "the target line carries no port: '$hostport'"
  [ "$host" = "$want_host" ] || die 2 "the CLI connected to host $host, which is not the approved $want_host"
  [ "$port" = "$want_port" ] || die 2 "the CLI connected to port $port, which is not the approved $want_port"
  note "CLI endpoint confirmed by exact match: $host:$port"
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
  # --no-renames: a migration renamed to a new version is a version this push introduces, and git otherwise
  # reports it as R, which the added-only filter drops. That left a renumbered migration pending in the dry run
  # and absent from the expected set, so the push was refused for a difference that was not real.
  added=$(git -C "$repo" diff --no-renames --name-only --diff-filter=A "$before" "$sha" -- supabase/migrations)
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
  local pending="" expected="" ledger="" refresh=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --ledger)   [ "$#" -ge 2 ] || usage; ledger=$2; shift 2 ;;
      --refresh)  [ "$#" -ge 2 ] || usage; refresh=$2; shift 2 ;;
      -*)         usage ;;
      *)
        if [ -z "$pending" ]; then pending=$1
        elif [ -z "$expected" ]; then expected=$1
        else usage
        fi
        shift ;;
    esac
  done
  [ -n "$pending" ] && [ -n "$expected" ] || usage
  [ -f "$pending" ] || die 2 "the pending file $pending is missing"
  [ -f "$expected" ] || die 2 "the expected file $expected is missing"
  local pt et mt
  pt=$(mktemp); et=$(mktemp); mt=$(mktemp)
  sort -u "$pending" > "$pt"
  sort -u "$expected" > "$et"

  # Direction one, never tolerated: a pending migration this push did not introduce.
  comm -23 "$pt" "$et" > "$mt"
  if [ -s "$mt" ]; then
    local extra
    extra=$(cat "$mt")
    rm -f "$pt" "$et" "$mt"
    die 3 "the dry run lists migrations this push does not introduce; refusing to apply anything:
$extra
Remedy: each version above is carried by the branch but is not introduced by this push, which means the remote ledger is behind it. It needs its own explicit run (the deploy of the commit that carries it, or a manual apply with approval) before this push can proceed. Retrying this run unchanged will refuse again."
  fi

  # Direction two, tolerated only when the remote now holds the versions the dry run did not list:
  # another run applied them between the ledger read and the dry run.
  comm -13 "$pt" "$et" > "$mt"
  local n
  n=$(grep -c . "$et" || true)
  if [ -s "$mt" ]; then
    if [ -n "$refresh" ]; then
      cmd_ledger "$refresh"
      ledger=$refresh
    fi
    if [ -z "$ledger" ] || [ ! -f "$ledger" ]; then
      local missing
      missing=$(cat "$mt")
      rm -f "$pt" "$et" "$mt"
      die 3 "the dry run lists fewer migrations than this push introduces and there is no fresh ledger read to explain it; refusing to apply anything:
$missing
Remedy: re-run this job; if it refuses again, read the remote ledger by hand and compare it with the expected set."
    fi
    local unexplained="" name version
    while IFS= read -r name; do
      [ -n "$name" ] || continue
      version=${name%%_*}
      if grep -qx "$version" "$ledger"; then
        note "already applied by another run between the ledger read and the dry run, subtracting: $name"
      else
        unexplained="$unexplained$name
"
      fi
    done < "$mt"
    if [ -n "$unexplained" ]; then
      rm -f "$pt" "$et" "$mt"
      die 3 "these migrations were expected pending but are neither pending nor in the remote ledger; refusing to apply anything:
$unexplained
Remedy: read the remote ledger by hand; if the version is missing, the deploy that carries it never ran and needs an explicit run."
    fi
    note "every migration the dry run no longer lists is already in the remote ledger"
  fi

  rm -f "$pt" "$et" "$mt"
  note "pending set matches the set this push introduces exactly: $n migration(s)"
}

cmd=${1:-}
[ -n "$cmd" ] || usage
shift || true
case "$cmd" in
  capture)  cmd_capture "$@" ;;
  endpoint) cmd_endpoint "$@" ;;
  pending)  cmd_pending "$@" ;;
  ledger)   cmd_ledger "$@" ;;
  expected) cmd_expected "$@" ;;
  compare)  cmd_compare "$@" ;;
  -h|--help|help) usage ;;
  *) usage ;;
esac

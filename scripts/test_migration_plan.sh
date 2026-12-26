#!/usr/bin/env bash
# Tests for scripts/migration_plan.sh. Run from the repository root or anywhere else; it uses only
# bash, git, grep, sed, diff and tee. No network, no database, no secrets.
#
# These run in CI in the workflow-logic job of .github/workflows/database.yml, on every push and
# every pull request, so the deploy parser cannot regress silently.

set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
PLAN="$HERE/migration_plan.sh"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0
ok()  { printf 'PASS  %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf 'FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '      %s\n' "$2"; fail=$((fail + 1)); }

# run <cmd...>; sets RC, OUT, ERR
run() {
  "$@" >"$TMP/out" 2>"$TMP/err"
  RC=$?
  OUT=$(cat "$TMP/out")
  ERR=$(cat "$TMP/err")
}

# ---------------------------------------------------------------- fixtures (real CLI wording)

banner='DRY RUN: migrations will *not* be pushed to the database.'
header='Would push these migrations:'
uptodate='Remote database is up to date.'
deprecation='Warning: --project-ref is deprecated and will be removed in v4. Use --remote=<ref> instead'
target_line='Target: project ekwimtbmfouiobjwpuev'
finished='Finished supabase db push.'

# ---------------------------------------------------------------- pending: recognised shapes

cat > "$TMP/log-one" <<EOF
$deprecation
$target_line
$banner
$header
 • 202612050002_private_internal_table_rls.sql
$finished
EOF
run "$PLAN" pending "$TMP/log-one"
if [ "$RC" -eq 0 ] && [ "$OUT" = "202612050002_private_internal_table_rls.sql" ]; then
  ok "one pending migration is parsed"
else
  bad "one pending migration is parsed" "rc=$RC out=$OUT err=$ERR"
fi

cat > "$TMP/log-many" <<EOF
$banner
$header
 • 202612050004_hse_findings_derivation_and_action_api.sql
 • 202612050002_private_internal_table_rls.sql
 • 202612050007_dashboard_summary_single_pass.sql
$finished
EOF
run "$PLAN" pending "$TMP/log-many"
expected_many=$(printf '%s\n' 202612050002_private_internal_table_rls.sql 202612050004_hse_findings_derivation_and_action_api.sql 202612050007_dashboard_summary_single_pass.sql)
if [ "$RC" -eq 0 ] && [ "$OUT" = "$expected_many" ]; then
  ok "multiple pending migrations are parsed and sorted"
else
  bad "multiple pending migrations are parsed and sorted" "rc=$RC out=$OUT err=$ERR"
fi

cat > "$TMP/log-none" <<EOF
$deprecation
$target_line
$banner
$uptodate
EOF
run "$PLAN" pending "$TMP/log-none"
if [ "$RC" -eq 0 ] && [ -z "$OUT" ]; then
  ok "no pending migrations is parsed as an empty set"
else
  bad "no pending migrations is parsed as an empty set" "rc=$RC out=$OUT err=$ERR"
fi

# ---------------------------------------------------------------- pending: fail closed

: > "$TMP/log-empty"
run "$PLAN" pending "$TMP/log-empty"
if [ "$RC" -ne 0 ]; then
  ok "empty output is rejected"
else
  bad "empty output is rejected" "rc=$RC out=$OUT"
fi

cat > "$TMP/log-unrecognised" <<EOF
$banner
Something changed upstream that this parser does not know about.
EOF
run "$PLAN" pending "$TMP/log-unrecognised"
if [ "$RC" -ne 0 ] && [ -z "$OUT" ]; then
  ok "unrecognised output is rejected instead of becoming a pending set"
else
  bad "unrecognised output is rejected instead of becoming a pending set" "rc=$RC out=$OUT"
fi

cat > "$TMP/log-nobanner" <<EOF
$header
 • 202612050002_private_internal_table_rls.sql
EOF
run "$PLAN" pending "$TMP/log-nobanner"
if [ "$RC" -ne 0 ]; then
  ok "output without the dry-run banner is rejected"
else
  bad "output without the dry-run banner is rejected" "rc=$RC out=$OUT"
fi

cat > "$TMP/log-both" <<EOF
$banner
$header
 • 202612050002_private_internal_table_rls.sql
$uptodate
EOF
run "$PLAN" pending "$TMP/log-both"
if [ "$RC" -ne 0 ]; then
  ok "contradictory markers (list and up-to-date) are rejected"
else
  bad "contradictory markers (list and up-to-date) are rejected" "rc=$RC out=$OUT"
fi

cat > "$TMP/log-header-only" <<EOF
$banner
$header
$finished
EOF
run "$PLAN" pending "$TMP/log-header-only"
if [ "$RC" -ne 0 ]; then
  ok "a list header with no entries is rejected"
else
  bad "a list header with no entries is rejected" "rc=$RC out=$OUT"
fi

cat > "$TMP/log-malformed" <<EOF
$banner
$header
 • 202612050002_private_internal_table_rls.sql
 • not-a-migration.sql
EOF
run "$PLAN" pending "$TMP/log-malformed"
if [ "$RC" -ne 0 ] && [ -z "$OUT" ]; then
  ok "a malformed entry rejects the whole plan"
else
  bad "a malformed entry rejects the whole plan" "rc=$RC out=$OUT"
fi

# ---------------------------------------------------------------- capture: stderr must be kept

cat > "$TMP/fake-supabase-stderr" <<'FAKE'
#!/usr/bin/env bash
printf 'Finished supabase db push.\n'
printf 'Warning: --project-ref is deprecated\n' >&2
printf 'Target: project ekwimtbmfouiobjwpuev\n' >&2
printf 'DRY RUN: migrations will *not* be pushed to the database.\n' >&2
printf 'Would push these migrations:\n' >&2
printf ' \342\200\242 202612050002_private_internal_table_rls.sql\n' >&2
FAKE
chmod +x "$TMP/fake-supabase-stderr"
run "$PLAN" capture "$TMP/log-stderr" -- "$TMP/fake-supabase-stderr"
cap_rc=$RC
run "$PLAN" pending "$TMP/log-stderr"
if [ "$cap_rc" -eq 0 ] && [ "$RC" -eq 0 ] && [ "$OUT" = "202612050002_private_internal_table_rls.sql" ]; then
  ok "a migration list written only to stderr survives the capture"
else
  bad "a migration list written only to stderr survives the capture" "capture_rc=$cap_rc rc=$RC out=$OUT err=$ERR"
fi

cat > "$TMP/fake-supabase-fail" <<'FAKE'
#!/usr/bin/env bash
printf 'DRY RUN: migrations will *not* be pushed to the database.\n' >&2
printf 'error: cannot connect to the database\n' >&2
exit 1
FAKE
chmod +x "$TMP/fake-supabase-fail"
run "$PLAN" capture "$TMP/log-failed" -- "$TMP/fake-supabase-fail"
if [ "$RC" -ne 0 ]; then
  ok "a failed dry run fails the capture step"
else
  bad "a failed dry run fails the capture step" "rc=$RC"
fi

cat > "$TMP/fake-supabase-silent" <<'FAKE'
#!/usr/bin/env bash
exit 0
FAKE
chmod +x "$TMP/fake-supabase-silent"
run "$PLAN" capture "$TMP/log-silent" -- "$TMP/fake-supabase-silent"
if [ "$RC" -ne 0 ]; then
  ok "a silent dry run fails the capture step"
else
  bad "a silent dry run fails the capture step" "rc=$RC"
fi

# ---------------------------------------------------------------- endpoint confirmation (exact host and port)

HOST=aws-0-eu-central-1.pooler.supabase.com
PORT=5432

printf 'Target: custom Postgres (%s:%s)\n' "$HOST" "$PORT" > "$TMP/ep-good"
run "$PLAN" endpoint "$TMP/ep-good" "$HOST" "$PORT"
if [ "$RC" -eq 0 ]; then
  ok "endpoint: the pooler host and port are accepted when they match exactly"
else
  bad "endpoint: the pooler host and port are accepted when they match exactly" "rc=$RC err=$ERR"
fi

printf 'Target: custom Postgres (%s:%s)\n' "db.ekwimtbmfouiobjwpuev.supabase.co" "$PORT" > "$TMP/ep-wrong-host"
run "$PLAN" endpoint "$TMP/ep-wrong-host" "$HOST" "$PORT"
if [ "$RC" -ne 0 ]; then
  ok "endpoint: a different host is rejected"
else
  bad "endpoint: a different host is rejected" "rc=$RC"
fi

printf 'Target: custom Postgres (%s:6543)\n' "$HOST" > "$TMP/ep-wrong-port"
run "$PLAN" endpoint "$TMP/ep-wrong-port" "$HOST" "$PORT"
if [ "$RC" -ne 0 ]; then
  ok "endpoint: a different port (transaction pooler) is rejected"
else
  bad "endpoint: a different port (transaction pooler) is rejected" "rc=$RC"
fi

printf 'Target: custom Postgres (%s.evil.example:%s)\n' "$HOST" "$PORT" > "$TMP/ep-suffix-host"
run "$PLAN" endpoint "$TMP/ep-suffix-host" "$HOST" "$PORT"
if [ "$RC" -ne 0 ]; then
  ok "endpoint: a host that merely starts with the approved host is rejected"
else
  bad "endpoint: a host that merely starts with the approved host is rejected" "rc=$RC"
fi

printf 'Target: project recovera (ekwimtbmfouiobjwpuev) \xc2\xb7 production\n' > "$TMP/ep-project"
run "$PLAN" endpoint "$TMP/ep-project" "$HOST" "$PORT"
if [ "$RC" -ne 0 ]; then
  ok "endpoint: a direct project target is rejected, because it bypasses the IPv4 pooler"
else
  bad "endpoint: a direct project target is rejected, because it bypasses the IPv4 pooler" "rc=$RC"
fi

printf 'DRY RUN: migrations will *not* be pushed to the database.\nRemote database is up to date.\n' > "$TMP/ep-missing"
run "$PLAN" endpoint "$TMP/ep-missing" "$HOST" "$PORT"
if [ "$RC" -ne 0 ]; then
  ok "endpoint: output with no target line is rejected"
else
  bad "endpoint: output with no target line is rejected" "rc=$RC"
fi

printf 'Target: custom Postgres\n' > "$TMP/ep-malformed"
run "$PLAN" endpoint "$TMP/ep-malformed" "$HOST" "$PORT"
if [ "$RC" -ne 0 ]; then
  ok "endpoint: a malformed target line is rejected"
else
  bad "endpoint: a malformed target line is rejected" "rc=$RC"
fi

printf 'Target: custom Postgres (%s:%s)\nTarget: custom Postgres (%s:%s)\n' "$HOST" "$PORT" "db.ekwimtbmfouiobjwpuev.supabase.co" "$PORT" > "$TMP/ep-two"
run "$PLAN" endpoint "$TMP/ep-two" "$HOST" "$PORT"
if [ "$RC" -ne 0 ]; then
  ok "endpoint: two target lines are rejected as ambiguous"
else
  bad "endpoint: two target lines are rejected as ambiguous" "rc=$RC"
fi

# ---------------------------------------------------------------- expected set from the push

mkdir -p "$TMP/repo/supabase/migrations"
(
  cd "$TMP/repo" || exit 1
  git init -q
  git config user.email test@example.invalid
  git config user.name test
  printf 'select 1;\n' > supabase/migrations/202612040001_base.sql
  git add -A >/dev/null 2>&1
  git commit -qm base
) || bad "git fixture repo could be created"
BEFORE=$(git -C "$TMP/repo" rev-parse HEAD)
(
  cd "$TMP/repo" || exit 1
  printf 'select 2;\n' > supabase/migrations/202612050002_private_internal_table_rls.sql
  git add -A >/dev/null 2>&1
  git commit -qm next
) || bad "git fixture commit could be created"
AFTER=$(git -C "$TMP/repo" rev-parse HEAD)

printf '202612040001\n' > "$TMP/ledger"
run env REPO="$TMP/repo" "$PLAN" expected "$BEFORE" "$AFTER" "$TMP/ledger"
if [ "$RC" -eq 0 ] && [ "$OUT" = "202612050002_private_internal_table_rls.sql" ]; then
  ok "the expected set is derived from the pushed commits and the ledger"
else
  bad "the expected set is derived from the pushed commits and the ledger" "rc=$RC out=$OUT err=$ERR"
fi

printf '202612040001\n202612050002\n' > "$TMP/ledger-applied"
run env REPO="$TMP/repo" "$PLAN" expected "$BEFORE" "$AFTER" "$TMP/ledger-applied"
if [ "$RC" -eq 0 ] && [ -z "$OUT" ]; then
  ok "a migration the ledger already holds is not expected pending"
else
  bad "a migration the ledger already holds is not expected pending" "rc=$RC out=$OUT err=$ERR"
fi

printf '202612060000\n' > "$TMP/ledger-ahead"
run env REPO="$TMP/repo" "$PLAN" expected "$BEFORE" "$AFTER" "$TMP/ledger-ahead"
if [ "$RC" -ne 0 ]; then
  ok "a pushed migration that sorts before the remote head is rejected"
else
  bad "a pushed migration that sorts before the remote head is rejected" "rc=$RC out=$OUT"
fi

run env REPO="$TMP/repo" "$PLAN" expected "0000000000000000000000000000000000000000" "$AFTER" "$TMP/ledger"
if [ "$RC" -ne 0 ]; then
  ok "a push event without a usable 'before' is rejected"
else
  bad "a push event without a usable 'before' is rejected" "rc=$RC out=$OUT"
fi

mkdir -p "$TMP/repo2/supabase/migrations"
(
  cd "$TMP/repo2" || exit 1
  git init -q
  git config user.email test@example.invalid
  git config user.name test
  printf 'select 1;\n' > supabase/migrations/202612040001_base.sql
  git add -A >/dev/null 2>&1
  git commit -qm base
) || bad "second git fixture repo could be created"
BEFORE2=$(git -C "$TMP/repo2" rev-parse HEAD)
(
  cd "$TMP/repo2" || exit 1
  printf 'notes\n' > supabase/migrations/README.md
  git add -A >/dev/null 2>&1
  git commit -qm bad
) || bad "second git fixture commit could be created"
AFTER2=$(git -C "$TMP/repo2" rev-parse HEAD)
run env REPO="$TMP/repo2" "$PLAN" expected "$BEFORE2" "$AFTER2" "$TMP/ledger"
if [ "$RC" -ne 0 ]; then
  ok "a non-migration file added under supabase/migrations is rejected"
else
  bad "a non-migration file added under supabase/migrations is rejected" "rc=$RC out=$OUT"
fi

# ---------------------------------------------------------------- capture redaction

cat > "$TMP/fake-echo-secret" <<'FAKE'
#!/usr/bin/env bash
printf 'connecting with secret s3cr3t-P@ss and url postgresql://u:s3cr3t-P@ss@h:5432/postgres\n' >&2
printf 'DRY RUN: migrations will *not* be pushed to the database.\n' >&2
printf 'Remote database is up to date.\n' >&2
FAKE
chmod +x "$TMP/fake-echo-secret"
printf 'postgresql://u:s3cr3t-P@ss@h:5432/postgres\n' > "$TMP/url-file"
SUPABASE_DB_PASSWORD='s3cr3t-P@ss' run "$PLAN" capture "$TMP/log-secret" --redact SUPABASE_DB_PASSWORD --redact-file "$TMP/url-file" -- "$TMP/fake-echo-secret"
if [ "$RC" -eq 0 ] && ! printf '%s' "$OUT$ERR" | grep -qF 's3cr3t-P@ss' && printf '%s' "$OUT" | grep -qF '***'; then
  ok "capture: the password and the connection URL are redacted from the printed output"
else
  bad "capture: the password and the connection URL are redacted from the printed output" "rc=$RC out=$OUT err=$ERR"
fi

if ! printf '%s' "$OUT$ERR" | grep -qF 'postgresql://u:'; then
  ok "capture: the connection URL itself never appears in the printed output"
else
  bad "capture: the connection URL itself never appears in the printed output" "out=$OUT"
fi

# ---------------------------------------------------------------- compare

printf '202612050002_private_internal_table_rls.sql\n' > "$TMP/pending-one"
printf '202612050002_private_internal_table_rls.sql\n' > "$TMP/expected-one"
run "$PLAN" compare "$TMP/pending-one" "$TMP/expected-one"
if [ "$RC" -eq 0 ]; then
  ok "matching pending and expected sets pass"
else
  bad "matching pending and expected sets pass" "rc=$RC err=$ERR"
fi

printf '202612050002_private_internal_table_rls.sql\n202612050004_extra.sql\n' > "$TMP/pending-extra"
run "$PLAN" compare "$TMP/pending-extra" "$TMP/expected-one"
if [ "$RC" -ne 0 ]; then
  ok "an unexpected pending migration is rejected"
else
  bad "an unexpected pending migration is rejected" "rc=$RC"
fi

: > "$TMP/pending-none"
run "$PLAN" compare "$TMP/pending-none" "$TMP/expected-one"
if [ "$RC" -ne 0 ]; then
  ok "a missing pending migration is rejected"
else
  bad "a missing pending migration is rejected" "rc=$RC"
fi

run "$PLAN" compare "$TMP/pending-none" "$TMP/pending-none"
if [ "$RC" -eq 0 ]; then
  ok "two empty sets pass, so a push with no migrations applies nothing"
else
  bad "two empty sets pass, so a push with no migrations applies nothing" "rc=$RC err=$ERR"
fi

# ---------------------------------------------------------------- compare: the race and its refusals

# The benign race: the dry run lists fewer pending versions than the push introduces because another run
# applied one of them between the ledger read and the dry run. The fresh ledger explains it, so it passes.
printf '202612050004_later.sql\n' > "$TMP/expected-race"
printf '' > "$TMP/pending-race"
printf '202612050004\n202612050002\n' > "$TMP/ledger-race"
printf '202612050002\n' > "$TMP/ledger-no-race"
run "$PLAN" compare "$TMP/pending-race" "$TMP/expected-race" --ledger "$TMP/ledger-race"
if [ "$RC" -eq 0 ] && printf '%s' "$ERR" | grep -q "already applied by another run.*202612050004_later.sql"; then
  ok "the benign race passes and names the version another run applied"
else
  bad "the benign race passes and names the version another run applied" "rc=$RC err=$ERR"
fi

# The same shape without evidence that the version landed: refuse, because "not pending" could mean the
# migration was never applied rather than applied elsewhere.
run "$PLAN" compare "$TMP/pending-race" "$TMP/expected-race" --ledger "$TMP/ledger-no-race"
if [ "$RC" -eq 0 ]; then
  bad "a version missing from both the dry run and the ledger is rejected" "rc=$RC"
else
  ok "a version missing from both the dry run and the ledger is rejected"
fi

# The direction that is never tolerated: a pending migration this push did not introduce.
printf '202612050002_carried_by_main.sql\n202612050004_this_push.sql\n' > "$TMP/pending-ahead"
printf '202612050004_this_push.sql\n' > "$TMP/expected-ahead"
run "$PLAN" compare "$TMP/pending-ahead" "$TMP/expected-ahead" --ledger "$TMP/ledger-race"
if [ "$RC" -eq 3 ] && printf '%s' "$ERR" | grep -q "202612050002_carried_by_main.sql" \
   && printf '%s' "$ERR" | grep -q "Remedy:"; then
  ok "a migration the push did not introduce is refused, named, and given a remedy"
else
  bad "a migration the push did not introduce is refused, named, and given a remedy" "rc=$RC err=$ERR"
fi

# ---------------------------------------------------------------- summary

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]

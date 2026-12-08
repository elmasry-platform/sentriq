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

# ---------------------------------------------------------------- target confirmation (exact reference)

REF=ekwimtbmfouiobjwpuev
OTHER=abcdefghijklmnopqrst

# The two shapes the CLI really prints: "project <ref>" and "project <name> (<ref>) . <branch>".
printf 'Target: project %s\n' "$REF" > "$TMP/tgt-ref-only"
run "$PLAN" target "$TMP/tgt-ref-only" "$REF"
if [ "$RC" -eq 0 ]; then
  ok "target: a bare reference line is accepted when it matches exactly"
else
  bad "target: a bare reference line is accepted when it matches exactly" "rc=$RC err=$ERR"
fi

printf 'Target: project recovera (%s) \xc2\xb7 production\n' "$REF" > "$TMP/tgt-name"
run "$PLAN" target "$TMP/tgt-name" "$REF"
if [ "$RC" -eq 0 ]; then
  ok "target: a name-and-reference line with a branch label is accepted when the reference matches exactly"
else
  bad "target: a name-and-reference line with a branch label is accepted when the reference matches exactly" "rc=$RC err=$ERR"
fi

printf 'Target: project %s\n' "$OTHER" > "$TMP/tgt-wrong"
run "$PLAN" target "$TMP/tgt-wrong" "$REF"
if [ "$RC" -ne 0 ]; then
  ok "target: a different, well-formed reference is rejected"
else
  bad "target: a different, well-formed reference is rejected" "rc=$RC"
fi

printf 'Target: project x%s\n' "$REF" > "$TMP/tgt-prefix"
run "$PLAN" target "$TMP/tgt-prefix" "$REF"
if [ "$RC" -ne 0 ]; then
  ok "target: the expected reference as a suffix of another value is rejected"
else
  bad "target: the expected reference as a suffix of another value is rejected" "rc=$RC"
fi

printf 'Target: project %sx\n' "$REF" > "$TMP/tgt-suffix"
run "$PLAN" target "$TMP/tgt-suffix" "$REF"
if [ "$RC" -ne 0 ]; then
  ok "target: the expected reference as a prefix of another value is rejected"
else
  bad "target: the expected reference as a prefix of another value is rejected" "rc=$RC"
fi

printf 'Target: project recovera-%s\n' "$REF" > "$TMP/tgt-embedded"
run "$PLAN" target "$TMP/tgt-embedded" "$REF"
if [ "$RC" -ne 0 ]; then
  ok "target: the expected reference embedded in a longer value is rejected"
else
  bad "target: the expected reference embedded in a longer value is rejected" "rc=$RC"
fi

printf 'DRY RUN: migrations will *not* be pushed to the database.\nRemote database is up to date.\n' > "$TMP/tgt-missing"
run "$PLAN" target "$TMP/tgt-missing" "$REF"
if [ "$RC" -ne 0 ]; then
  ok "target: output with no target line is rejected"
else
  bad "target: output with no target line is rejected" "rc=$RC"
fi

printf 'Target: project\n' > "$TMP/tgt-malformed"
run "$PLAN" target "$TMP/tgt-malformed" "$REF"
if [ "$RC" -ne 0 ]; then
  ok "target: a malformed target line is rejected"
else
  bad "target: a malformed target line is rejected" "rc=$RC"
fi

printf 'Target: project recovera (%sx)\n' "$REF" > "$TMP/tgt-malformed-ref"
run "$PLAN" target "$TMP/tgt-malformed-ref" "$REF"
if [ "$RC" -ne 0 ]; then
  ok "target: a name-and-reference line whose reference is malformed is rejected"
else
  bad "target: a name-and-reference line whose reference is malformed is rejected" "rc=$RC"
fi

printf 'Target: project %s\nTarget: project %s\n' "$REF" "$OTHER" > "$TMP/tgt-ambiguous"
run "$PLAN" target "$TMP/tgt-ambiguous" "$REF"
if [ "$RC" -ne 0 ]; then
  ok "target: two target lines are rejected as ambiguous"
else
  bad "target: two target lines are rejected as ambiguous" "rc=$RC"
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

# ---------------------------------------------------------------- summary

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]

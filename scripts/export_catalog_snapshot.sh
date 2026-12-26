#!/usr/bin/env bash
# Export the capability/module/feature catalogue to the checked-in artifact, or
# check that the artifact still matches the database.
#
#   ./scripts/export_catalog_snapshot.sh            write the artifact and the test's snapshot
#   ./scripts/export_catalog_snapshot.sh --check     fail (exit 1) if either is stale
#
# Run it against a database that has every migration applied:
#   supabase start
#   supabase db reset --local
#   ./scripts/export_catalog_snapshot.sh
#
# Two files carry the same snapshot, both generated from api.catalog_snapshot():
#   supabase/catalog/catalog_snapshot.json          the artifact the backend's acceptance test reads
#   supabase/tests/database/catalog_snapshot.test.sql   the block between the GENERATED markers,
#                                                       compared against the tables by pgTAP
# Neither is written by hand, and the pgTAP test does not read a file, so it runs
# the same under pg_prove as it does by hand.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifact="$repo_root/supabase/catalog/catalog_snapshot.json"
test_file="$repo_root/supabase/tests/database/catalog_snapshot.test.sql"
db_url="${DATABASE_URL:-postgresql://postgres:postgres@127.0.0.1:54322/postgres}"
begin_marker='-- BEGIN GENERATED CATALOG SNAPSHOT'
end_marker='-- END GENERATED CATALOG SNAPSHOT'

snapshot() {
  psql "$db_url" -X -q -A -t -v ON_ERROR_STOP=1 -c 'select jsonb_pretty(api.catalog_snapshot())'
}

# A key with a blank Arabic name would render as Latin text on an Arabic screen,
# so refuse to write or accept an artifact that carries one.
blank_labels() {
  psql "$db_url" -X -q -A -t -v ON_ERROR_STOP=1 -c "
    select string_agg(kind || ':' || key, ', ' order by kind, key) from (
      select 'capability' as kind, permission_key as key from iam.permission_catalog
       where label_ar is null or btrim(label_ar) = ''
      union all
      select 'module', module_key from core.modules
       where label_ar is null or btrim(label_ar) = ''
      union all
      select 'feature', feature_key from core.features
       where label_ar is null or btrim(label_ar) = ''
    ) missing"
}

# The block is the whole statement, so the JSON sits inside the dollar quoting
# with nothing else in the literal.
expected_block() {
  printf '%s\n' "$begin_marker"
  printf '%s\n' 'create temporary table catalog_expected on commit drop as'
  printf '%s\n' 'select $snapshot$'
  printf '%s\n' "$1"
  printf '%s\n' '$snapshot$::jsonb as snap;'
  printf '%s\n' "$end_marker"
}

# Replace the generated block in the pgTAP test, leaving the assertions untouched.
write_test_block() {
  local block
  block="$(expected_block "$1")"
  awk -v block="$block" -v b="$begin_marker" -v e="$end_marker" '
    index($0, b) { print block; skip = 1; next }
    index($0, e) { skip = 0; next }
    !skip { print }
  ' "$test_file" > "$test_file.tmp"
  mv "$test_file.tmp" "$test_file"
}

current_test_block() {
  awk -v b="$begin_marker" -v e="$end_marker" '
    index($0, b) { inside = 1; print; next }
    index($0, e) { inside = 0; print; next }
    inside { print }
  ' "$test_file"
}

missing="$(blank_labels)"
if [ -n "$missing" ]; then
  echo "catalogue rows without an Arabic label: $missing" >&2
  exit 1
fi

live="$(snapshot)"

if [ "${1:-}" = "--check" ]; then
  status=0
  if [ ! -f "$artifact" ]; then
    echo "missing artifact: $artifact (run scripts/export_catalog_snapshot.sh)" >&2
    status=1
  elif ! diff -u "$artifact" <(printf '%s\n' "$live") > /tmp/catalog_snapshot.diff 2>&1; then
    echo "supabase/catalog/catalog_snapshot.json is stale; regenerate it with scripts/export_catalog_snapshot.sh" >&2
    head -60 /tmp/catalog_snapshot.diff >&2
    status=1
  fi
  if ! diff -u <(current_test_block) <(expected_block "$live") > /tmp/catalog_snapshot_test.diff 2>&1; then
    echo "the generated block in supabase/tests/database/catalog_snapshot.test.sql is stale; regenerate it with scripts/export_catalog_snapshot.sh" >&2
    head -60 /tmp/catalog_snapshot_test.diff >&2
    status=1
  fi
  [ "$status" -eq 0 ] && echo "catalog snapshot matches the database (artifact and pgTAP block)"
  exit "$status"
fi

mkdir -p "$(dirname "$artifact")"
printf '%s\n' "$live" > "$artifact"
write_test_block "$live"
echo "wrote $artifact and the generated block in supabase/tests/database/catalog_snapshot.test.sql ($(grep -c '"key"' "$artifact") entries)"

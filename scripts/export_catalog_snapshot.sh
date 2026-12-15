#!/usr/bin/env bash
# Export the capability/module/feature catalogue to the checked-in artifact, or
# check that the artifact still matches the database.
#
#   ./scripts/export_catalog_snapshot.sh            write supabase/catalog/catalog_snapshot.json
#   ./scripts/export_catalog_snapshot.sh --check     fail (exit 1) if the artifact is stale
#
# Run it against a database that has every migration applied:
#   supabase start
#   supabase db reset --local
#   ./scripts/export_catalog_snapshot.sh
#
# The connection string comes from DATABASE_URL and defaults to the local
# Supabase database. The artifact is generated from api.catalog_snapshot(), never
# written by hand: the same function is what the pgTAP test compares against, so
# the file cannot be edited into agreement with a database that disagrees.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
artifact="$repo_root/supabase/catalog/catalog_snapshot.json"
db_url="${DATABASE_URL:-postgresql://postgres:postgres@127.0.0.1:54322/postgres}"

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

missing="$(blank_labels)"
if [ -n "$missing" ]; then
  echo "catalogue rows without an Arabic label: $missing" >&2
  exit 1
fi

live="$(snapshot)"

if [ "${1:-}" = "--check" ]; then
  if [ ! -f "$artifact" ]; then
    echo "missing artifact: $artifact (run scripts/export_catalog_snapshot.sh)" >&2
    exit 1
  fi
  if ! diff -u "$artifact" <(printf '%s\n' "$live") > /tmp/catalog_snapshot.diff 2>&1; then
    echo "supabase/catalog/catalog_snapshot.json is stale; regenerate it with scripts/export_catalog_snapshot.sh" >&2
    head -60 /tmp/catalog_snapshot.diff >&2
    exit 1
  fi
  echo "catalog snapshot matches the database"
  exit 0
fi

mkdir -p "$(dirname "$artifact")"
printf '%s\n' "$live" > "$artifact"
echo "wrote $artifact ($(grep -c '"key"' "$artifact") entries)"

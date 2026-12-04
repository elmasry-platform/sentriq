#!/usr/bin/env bash
# Bash twin of the "latest migration" check in check_database_contract.ps1.
# The latest migration is computed from the folder (highest version prefix compared as text, as the Supabase CLI keeps versions as strings). It must be the last file by name, and no version may repeat.
# Versions have 12 or 14 digits, so a numeric compare would give a wrong order.
set -euo pipefail
cd "$(dirname "$0")/.."
D=supabase/migrations
export LC_ALL=C
mapfile -t names < <(ls "$D" | grep '\.sql$' | sort)
[ "${#names[@]}" -gt 0 ] || { echo "FAIL: no migration files in $D" >&2; exit 1; }
versions=$(printf '%s\n' "${names[@]}" | sed 's/_.*//')
dups=$(printf '%s\n' "$versions" | sort | uniq -d)
[ -z "$dups" ] || { echo "FAIL: two migration files share the same version prefix: $dups" >&2; exit 1; }
last_by_name=${names[-1]}
maxv=$(printf '%s\n' "$versions" | sort | tail -1)
latest_by_version=$(printf '%s\n' "${names[@]}" | grep "^${maxv}_" )
[ "$last_by_name" = "$latest_by_version" ] || { echo "FAIL: the last migration by file name ($last_by_name) is not the latest by version ($latest_by_version)" >&2; exit 1; }
echo "ok: ${#names[@]} migration files, latest by version and by name is $latest_by_version"

#!/usr/bin/env bash
# Prints "signature<TAB>non-owner EXECUTE grantees" for every SECURITY DEFINER function,
# in the order used by the registry in supabase/tests/database/security_definer_inventory.test.sql.
# Usage: DATABASE_URL=postgres://... scripts/gen_security_definer_registry.sh
# Review each new row (body, grantees, identity source) before adding it to the registry.
set -euo pipefail
psql "${DATABASE_URL:?set DATABASE_URL to a local or disposable database}" -X -At -F $'\t' -c "
select p.oid::regprocedure::text,
  coalesce((select string_agg(distinct case when a.grantee=0 then 'PUBLIC' else pg_get_userbyid(a.grantee) end, ',' order by 1)
            from aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
            where a.privilege_type='EXECUTE' and a.grantee<>p.proowner),'')
from pg_proc p join pg_namespace n on n.oid=p.pronamespace
where p.prosecdef and n.nspname in ('api','private','public')
order by 1"

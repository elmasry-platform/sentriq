#!/usr/bin/env bash
# Golden catalog file. Read-only queries only (select on pg_catalog).
#   golden_catalog.sh dump <db>            prints the catalog text (sorted, stable)
#   golden_catalog.sh compare <db> [file]  dumps the DB and diffs it with the golden file, exit 1 on any difference
# Needs psql env (PGHOST PGPORT PGUSER). Covers: policies, RLS flags, table/view ACLs, view reloptions, function properties.
set -u
MODE=${1:?dump|compare}; DB=${2:?database}; GOLD=${3:-supabase/golden/final_catalog.golden.txt}
dump() {
if [ "${REQUIRE_READONLY:-0}" = 1 ]; then [ "$(psql -X -At -d "$DB" -c "show default_transaction_read_only")" = on ] || { echo "ABORT: session is not read-only" >&2; exit 3; }; fi
q() { psql -X -At -F '|' -d "$DB" -c "$1"; }
echo "## policies: schema.table|policy|cmd|roles|md5(qual)|md5(with_check)"
q "select schemaname||'.'||tablename,policyname,cmd,array_to_string(roles,','),md5(coalesce(qual,'')),md5(coalesce(with_check,'')) from pg_policies where schemaname in ('hse','api','core','iam','audit') order by 1,2"
echo "## rls: schema.table|relrowsecurity|relforcerowsecurity"
q "select n.nspname||'.'||c.relname,c.relrowsecurity,c.relforcerowsecurity from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname in ('hse','api','core','iam','audit') and c.relkind in ('r','p') order by 1"
echo "## acl: schema.object|kind|owner|acl"
q "select n.nspname||'.'||c.relname,c.relkind,pg_get_userbyid(c.relowner),coalesce((select string_agg(coalesce(nullif(pg_get_userbyid(a.grantee),''),'PUBLIC')||'='||a.privilege_type||case when a.is_grantable then '*' else '' end,',' order by pg_get_userbyid(a.grantee),a.privilege_type) from aclexplode(c.relacl) a),'(default)') from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname in ('hse','api','core','iam','audit') and c.relkind in ('r','p','v','m') order by 1"
echo "## view options: api view|reloptions"
q "select c.relname,coalesce(array_to_string(c.reloptions,','),'') from pg_class c where c.relnamespace='api'::regnamespace and c.relkind='v' order by 1"
echo "## functions: signature|definer|volatility|proconfig|owner|md5(body)|acl"
q "select n.nspname||'.'||p.proname||'('||pg_get_function_identity_arguments(p.oid)||')',p.prosecdef,p.provolatile,coalesce(array_to_string(p.proconfig,','),''),pg_get_userbyid(p.proowner),md5(p.prosrc),coalesce((select string_agg(case when a.grantee=0 then 'PUBLIC' else pg_get_userbyid(a.grantee) end,',' order by a.grantee) from aclexplode(p.proacl) a where a.privilege_type='EXECUTE'),'(default)') from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname in ('api','private','hse','iam','core','audit') and not exists (select 1 from pg_depend d where d.objid=p.oid and d.deptype='e') order by 1"
echo "## data: iam.roles and iam.role_permissions (count|md5 of stable columns, ids left out)"
q "select 'iam.roles',count(*),md5(coalesce(string_agg(concat_ws('~',tenant_id is null,role_key,label,protected,active,role_family,phase1_legacy_unclassified),'|' order by role_key),'')) from iam.roles"
q "select 'iam.role_permissions',count(*),md5(coalesce(string_agg(concat_ws('~',r.role_key,rp.permission_key,rp.scope_kind,rp.can_read,rp.can_write,rp.active),'|' order by r.role_key,rp.permission_key,rp.scope_kind),'')) from iam.role_permissions rp join iam.roles r on r.id=rp.role_id"
}
case $MODE in
 dump) dump ;;
 compare) dump > /tmp/golden_now.$$ || { echo "ABORT: dump failed or session not read-only; nothing compared"; exit 3; } ; if diff -u "$GOLD" /tmp/golden_now.$$ > /tmp/golden_diff.$$; then echo "golden: 0 differences"; rm -f /tmp/golden_now.$$ /tmp/golden_diff.$$; else echo "golden: DIFFERENCES"; cut -c1-220 /tmp/golden_diff.$$ | head -40; rm -f /tmp/golden_now.$$ /tmp/golden_diff.$$; exit 1; fi ;;
esac

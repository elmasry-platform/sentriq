-- Temporary probe: what role does a SECURITY DEFINER actually run as, does that role bypass RLS, and can it
-- read the tables the member-entitlement RPC needs. Deleted once the answer is recorded.
begin;
select extensions.plan(1);

create function pg_temp.probe_counts() returns text language sql security definer set search_path = '' as $fn$
  select 'as ' || current_user
      || ' memberships=' || (select count(*) from iam.memberships)::text
      || ' tenants=' || (select count(*) from core.tenants)::text
      || ' grants=' || (select count(*) from core.entitlement_grants)::text
$fn$;

do $probe$
declare r record;
begin
  raise notice 'PROBE session: current_user=% session_user=%', current_user, session_user;
  raise notice 'PROBE definer read: %', pg_temp.probe_counts();
  for r in
    select n.nspname || '.' || p.proname as fn, pg_get_userbyid(p.proowner) as owner,
           coalesce((select rolbypassrls from pg_roles g where g.rolname = pg_get_userbyid(p.proowner)), false) as bypass,
           p.prosecdef as secdef
      from pg_proc p join pg_namespace n on n.oid = p.pronamespace
     where n.nspname in ('api','private')
       and p.proname in ('platform_set_member_entitlement','platform_revoke_member_entitlement',
                         'platform_set_member_decision','member_effective_access',
                         'has_module_entitlement','my_capabilities','is_platform_operator','platform_list_companies')
     order by p.proname
  loop
    raise notice 'PROBE fn % owner=% owner_bypassrls=% secdef=%', r.fn, r.owner, r.bypass, r.secdef;
  end loop;
  for r in
    select n.nspname || '.' || c.relname as tbl, pg_get_userbyid(c.relowner) as owner,
           coalesce((select rolbypassrls from pg_roles g where g.rolname = pg_get_userbyid(c.relowner)), false) as bypass,
           c.relrowsecurity as rls, c.relforcerowsecurity as forced
      from pg_class c join pg_namespace n on n.oid = c.relnamespace
     where n.nspname in ('core','iam')
       and c.relname in ('memberships','tenants','entitlement_grants','platform_operators')
     order by c.relname
  loop
    raise notice 'PROBE table % owner=% owner_bypassrls=% rls=% forced=%', r.tbl, r.owner, r.bypass, r.rls, r.forced;
  end loop;
  for r in
    select tablename, roles::text as roles, policyname
      from pg_policies where schemaname in ('core','iam') and tablename in ('memberships','tenants')
     order by tablename, policyname
  loop
    raise notice 'PROBE policy %.% roles=%', r.tablename, r.policyname, r.roles;
  end loop;
end $probe$;

select extensions.ok(true, 'probe ran');
select * from extensions.finish();
rollback;

-- 202612050002: private internal table RLS. The test embeds the migration and its rollback (CI applies every migration
-- first, so the embedded copies let it rebuild the old state and prove the round trip). scripts/check_private_rls_embed.sh
-- and check_database_contract.ps1 keep the copies identical to the files. Rolled back at the end.
-- Not covered here: the end-to-end review, reassignment and scheduling workflows. hse_review_chain_062, hse_scheduling_069
-- and hse_schedule_hardening_088 run them on the fully migrated database.
-- The four conditions of the migration's dependency guard are each driven negatively by a real object: a function that
-- names a table, a view (caught through pg_depend), a user trigger, and a table owner that does not bypass RLS. Every one
-- of them asserts the SQLSTATE (P0001) as well as the guard's own message.
begin;
select extensions.plan(32);
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
create temp table mig(name text primary key, sql text not null);
grant all on mig to authenticated;
insert into mig values ('forward', $mig$
-- BEGIN EMBEDDED RLS 202612050002
-- 202612050002: default-deny row level security on three private internal tables.
--
-- Tables: private.inspection_review_ok, private.inspection_reassign_ok, private.schedule_timezones.
-- They are only ever used from inside postgres-owned SECURITY DEFINER functions and triggers
-- (api.inspection_reassign, api.schedule_create, api.schedule_reassign, private.apply_inspection_review,
-- private.guard_inspection_update). The two marker tables are the trust anchor of two workflow guards:
-- a role that could INSERT into them could move an inspection stage without a review decision, or
-- reassign an inspection while skipping the tenant, active-status and site-access checks.
--
-- What this migration really changes on a database that is at 202612040004:
--   * Table ACLs are already owner-only (set by 062 and 088). The REVOKE below is idempotent and changes nothing there.
--   * The real delta is ENABLE + FORCE ROW LEVEL SECURITY with zero policies (default deny for any role that does not
--     bypass RLS). That is defense in depth: an accidental future GRANT to authenticated would still return no rows
--     and reject writes.
--
-- What it does NOT protect against (accepted platform access, verified on the TEST project):
--   * Roles with BYPASSRLS or SUPERUSER always skip row security, FORCE ROW LEVEL SECURITY included. FORCE only removes
--     the table-owner exemption. FORCE RLS does not protect against BYPASSRLS roles.
--   * postgres (owner, BYPASSRLS), supabase_admin (superuser), supabase_etl_admin and supabase_read_only_user
--     (BYPASSRLS, and members of pg_read_all_data, which grants SELECT and schema USAGE through membership, not through
--     an ACL entry) can read all three tables. REVOKE cannot remove access that comes from role membership.
--   * service_role has BYPASSRLS on Supabase. If it were ever granted a privilege on these tables, RLS would not stop it.
--     The ACL (no grant) is what stops it today.
--   * FORCE is inert while the only owner is postgres, because postgres bypasses RLS. If ownership ever moves to a role
--     without BYPASSRLS, FORCE with zero policies denies every access and the five dependents below stop working. That is
--     fail closed. The guard below refuses to run in that situation and the pgTAP test pins it.
--
-- Column privileges: PostgreSQL revokes the column privileges of a table automatically when the same privileges are
-- revoked at table level (REVOKE reference: "When revoking privileges on a table, the corresponding column privileges (if
-- any) are automatically revoked on each column of the table, as well"). The reverse does not hold: a column-level REVOKE
-- does not remove a table-level grant. So the table-level REVOKE below is sufficient and no column-level REVOKE is needed.
--
-- Guard scope. The DO block aborts the migration if one of these is found in the current database:
--   (a) a table owner that is neither superuser nor BYPASSRLS;
--   (b) any function or procedure outside pg_catalog, information_schema and the session-local pg_temp schemas whose source text (prosrc or a SQL-standard body)
--       names one of the three tables and that is not SECURITY DEFINER owned by a superuser or BYPASSRLS role;
--   (c) any normal pg_depend dependent of the tables (views, rules, policies, foreign keys, SQL-body functions);
--   (d) any user trigger defined on the tables.
-- It cannot see: dynamic SQL that builds a table name at run time, clients outside this database, other databases, or
-- objects created after the migration. It is a point-in-time check, not a permanent barrier.
do $guard$
declare
  bad text;
begin
  select string_agg(c.oid::regclass::text || ' (owner ' || r.rolname || ')', ', ') into bad
  from pg_catalog.pg_class c
  join pg_catalog.pg_roles r on r.oid = c.relowner
  where c.oid in ('private.inspection_review_ok'::regclass, 'private.inspection_reassign_ok'::regclass, 'private.schedule_timezones'::regclass)
    and not (r.rolsuper or r.rolbypassrls);
  if bad is not null then
    raise exception 'private table RLS: owner would be denied by FORCE ROW LEVEL SECURITY: %', bad;
  end if;

  select string_agg(p.oid::regprocedure::text, ', ') into bad
  from pg_catalog.pg_proc p
  join pg_catalog.pg_namespace n on n.oid = p.pronamespace
  join pg_catalog.pg_roles r on r.oid = p.proowner
  where n.nspname not in ('pg_catalog', 'information_schema')
    and n.nspname !~ '^pg_(temp|toast)'
    and (p.prosrc || ' ' || coalesce(pg_catalog.pg_get_function_sqlbody(p.oid), '')) ~* '(inspection_review_ok|inspection_reassign_ok|schedule_timezones)'
    and not (p.prosecdef and (r.rolsuper or r.rolbypassrls));
  if bad is not null then
    raise exception 'private table RLS: dependent functions that are not definer-owned by a role that bypasses RLS: %', bad;
  end if;

  select string_agg(d.classid::regclass::text || ' ' || d.objid::text, ', ') into bad
  from pg_catalog.pg_depend d
  where d.refobjid in ('private.inspection_review_ok'::regclass, 'private.inspection_reassign_ok'::regclass, 'private.schedule_timezones'::regclass)
    and d.deptype = 'n';
  if bad is not null then
    raise exception 'private table RLS: unexpected catalog dependents (views, rules, policies, foreign keys): %', bad;
  end if;

  select string_agg(t.tgrelid::regclass::text || '.' || t.tgname, ', ') into bad
  from pg_catalog.pg_trigger t
  where t.tgrelid in ('private.inspection_review_ok'::regclass, 'private.inspection_reassign_ok'::regclass, 'private.schedule_timezones'::regclass)
    and not t.tgisinternal;
  if bad is not null then
    raise exception 'private table RLS: unexpected triggers on the tables: %', bad;
  end if;
end
$guard$;

alter table private.inspection_review_ok enable row level security;
alter table private.inspection_review_ok force row level security;
alter table private.inspection_reassign_ok enable row level security;
alter table private.inspection_reassign_ok force row level security;
alter table private.schedule_timezones enable row level security;
alter table private.schedule_timezones force row level security;

revoke all privileges on table
  private.inspection_review_ok,
  private.inspection_reassign_ok,
  private.schedule_timezones
from public, anon, authenticated, service_role, sentriq_evidence_worker;
-- END EMBEDDED RLS 202612050002
$mig$);
insert into mig values ('rollback', $mig$
-- BEGIN EMBEDDED RLS 202612050002 ROLLBACK
-- Rollback for 202612050002_private_internal_table_rls.sql.
-- Restores both row security flags to false (the state at 202612040004). It is NOT a full inverse: it cannot restore
-- grants the forward migration removed. On the TEST project the forward REVOKE removed nothing (ACLs were already
-- owner-only), so the pre-migration state is restored exactly. On any other database where a grant existed, the grant
-- stays removed.
-- The three ALTER TABLE statements run in one DO block, so they are one statement and one transaction: a lock timeout on
-- the third table leaves all three unchanged. Run it through the apply script, and with a lock_timeout set.
do $rb$
begin
  alter table private.inspection_review_ok no force row level security;
  alter table private.inspection_review_ok disable row level security;
  alter table private.inspection_reassign_ok no force row level security;
  alter table private.inspection_reassign_ok disable row level security;
  alter table private.schedule_timezones no force row level security;
  alter table private.schedule_timezones disable row level security;
end
$rb$;
-- END EMBEDDED RLS 202612050002 ROLLBACK
$mig$);
create function pg_temp.run(n text) returns void language plpgsql as $f$ declare s text; begin select sql into s from pg_temp.mig where name = n; execute s; end $f$;
create function pg_temp.grantees(rel regclass) returns text[] language sql as $f$
  select coalesce(array_agg(g order by g), '{}') from (
    select distinct case when a.grantee = 0 then 'PUBLIC' else a.grantee::regrole::text end as g
    from pg_catalog.pg_class c cross join lateral pg_catalog.aclexplode(coalesce(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
    where c.oid = rel) s $f$;
create function pg_temp.flags(on_ bool) returns int language sql as $f$
  select count(*)::int from pg_catalog.pg_class c where c.oid in ('private.inspection_review_ok'::regclass, 'private.inspection_reassign_ok'::regclass, 'private.schedule_timezones'::regclass)
    and c.relrowsecurity = on_ and c.relforcerowsecurity = on_ $f$;
-- Runs the migration and reports the SQLSTATE and message of an abort, so a negative test pins both the error class
-- (P0001) and the guard's message instead of accepting any error.
create function pg_temp.guard_err(n text) returns table(st text, msg text) language plpgsql as $f$
begin
  begin
    perform pg_temp.run(n);
  exception when others then
    get stacked diagnostics st = returned_sqlstate, msg = message_text;
    return next;
    return;
  end;
  st := 'no error';
  msg := '';
  return next;
end $f$;

-- State after the migration (CI has applied it).
select extensions.is(pg_temp.flags(true), 3, 'RLS and FORCE RLS are on for all three private internal tables');
select extensions.is((select count(*)::int from pg_catalog.pg_policy where polrelid in ('private.inspection_review_ok'::regclass, 'private.inspection_reassign_ok'::regclass, 'private.schedule_timezones'::regclass)), 0, 'the tables have no policy, so row security is default deny');
select extensions.is(pg_temp.grantees('private.inspection_review_ok'), array['postgres'], 'inspection_review_ok: the exact grantee set is the owner only');
select extensions.is(pg_temp.grantees('private.inspection_reassign_ok'), array['postgres'], 'inspection_reassign_ok: the exact grantee set is the owner only');
select extensions.is(pg_temp.grantees('private.schedule_timezones'), array['postgres'], 'schedule_timezones: the exact grantee set is the owner only');
select extensions.is((select count(*)::int from pg_catalog.pg_attribute where attrelid in ('private.inspection_review_ok'::regclass, 'private.inspection_reassign_ok'::regclass, 'private.schedule_timezones'::regclass) and attnum > 0 and attacl is not null), 0, 'no column-level ACL exists on any column');
select extensions.is((select count(*)::int from pg_catalog.pg_class c join pg_catalog.pg_roles o on o.oid = c.relowner where c.oid in ('private.inspection_review_ok'::regclass, 'private.inspection_reassign_ok'::regclass, 'private.schedule_timezones'::regclass) and o.rolname = 'postgres' and (o.rolbypassrls or o.rolsuper)), 3, 'owner is postgres and it bypasses RLS (the prerequisite that keeps the dependents working under FORCE)');

-- Accepted BYPASSRLS and pg_read_all_data population. FORCE RLS does not stop these roles. A new member fails the test so a human decides.
select extensions.is((select coalesce(array_agg(rolname order by rolname), '{}') from pg_catalog.pg_roles where (rolbypassrls or rolsuper) and rolname <> all (array['postgres','supabase_admin','supabase_etl_admin','supabase_read_only_user','service_role'])), '{}'::name[], 'no BYPASSRLS or superuser role outside the accepted platform set (postgres, supabase_admin, supabase_etl_admin, supabase_read_only_user, service_role)');
select extensions.is((select coalesce(array_agg(m.rolname order by m.rolname), '{}') from pg_catalog.pg_auth_members am join pg_catalog.pg_roles g on g.oid = am.roleid join pg_catalog.pg_roles m on m.oid = am.member where g.rolname = 'pg_read_all_data' and m.rolname <> all (array['postgres','supabase_admin','supabase_etl_admin','supabase_read_only_user'])), '{}'::name[], 'no unexpected member of pg_read_all_data (membership gives read access that REVOKE cannot remove)');

-- Direct access as authenticated: no privilege (42501 permission denied), not merely hidden rows.
set local role authenticated;
select extensions.throws_ok('select count(*) from private.inspection_review_ok', '42501', 'permission denied for table inspection_review_ok', 'authenticated: SELECT on inspection_review_ok is denied by privilege');
select extensions.throws_ok('select count(*) from private.inspection_reassign_ok', '42501', 'permission denied for table inspection_reassign_ok', 'authenticated: SELECT on inspection_reassign_ok is denied by privilege');
select extensions.throws_ok('select count(*) from private.schedule_timezones', '42501', 'permission denied for table schedule_timezones', 'authenticated: SELECT on schedule_timezones is denied by privilege');
select extensions.throws_ok('insert into private.inspection_review_ok values (gen_random_uuid(), 1)', '42501', 'permission denied for table inspection_review_ok', 'authenticated: INSERT on inspection_review_ok is denied by privilege');
select extensions.throws_ok('insert into private.inspection_reassign_ok values (gen_random_uuid(), 1, gen_random_uuid())', '42501', 'permission denied for table inspection_reassign_ok', 'authenticated: INSERT on inspection_reassign_ok is denied by privilege');
reset role;

-- The RLS layer on its own: give authenticated a stray grant (as a mistake would) and show RLS still hides and blocks.
insert into private.inspection_review_ok values ('00000000-0000-0000-0000-0000000000a1', 1);
grant select, insert on private.inspection_review_ok to authenticated;
set local role authenticated;
select extensions.is((select count(*)::int from private.inspection_review_ok), 0, 'with a stray SELECT grant, RLS still hides the existing row (owner sees it, authenticated sees 0)');
select extensions.throws_ok('insert into private.inspection_review_ok values (gen_random_uuid(), 2)', '42501', 'new row violates row-level security policy for table "inspection_review_ok"', 'with a stray INSERT grant, RLS still rejects the write (policy violation, not privilege)');
reset role;
select extensions.is((select count(*)::int from private.inspection_review_ok), 1, 'the owner (BYPASSRLS) still sees the row under FORCE RLS');
revoke all on private.inspection_review_ok from authenticated;
delete from private.inspection_review_ok;

-- Dependents. Enumeration is by source text across every non-system schema, so a new or renamed dependent fails here.
select extensions.is((select coalesce(array_agg(p.oid::regprocedure::text order by p.oid::regprocedure::text), '{}') from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid = p.pronamespace where n.nspname not in ('pg_catalog','information_schema') and n.nspname <> 'pg_temp' and left(n.nspname, 8) <> 'pg_temp_' and (p.prosrc || ' ' || coalesce(pg_catalog.pg_get_function_sqlbody(p.oid), '')) ~* '(inspection_review_ok|inspection_reassign_ok|schedule_timezones)'),
  array['api.inspection_reassign(uuid,integer,uuid)', 'api.schedule_create(uuid,uuid,uuid,text,text,integer,date,date,text,integer,uuid,uuid)', 'api.schedule_reassign(uuid,integer,uuid)', 'private.apply_inspection_review()', 'private.guard_inspection_update_base(hse.inspections,hse.inspections)'],
  'the dependents are exactly the five known functions (all non-system schemas, source text): the base inspection guard body now carries the reference, because the journey guard delegates to it');
select extensions.is((select count(*)::int from pg_catalog.pg_proc p join pg_catalog.pg_roles o on o.oid = p.proowner where p.oid in ('api.inspection_reassign(uuid,integer,uuid)'::regprocedure, 'api.schedule_reassign(uuid,integer,uuid)'::regprocedure, 'private.apply_inspection_review()'::regprocedure, 'private.guard_inspection_update()'::regprocedure, 'api.schedule_create(uuid,uuid,uuid,text,text,integer,date,date,text,integer,uuid,uuid)'::regprocedure) and p.prosecdef and o.rolname = 'postgres' and (o.rolbypassrls or o.rolsuper) and p.proconfig @> array['search_path=""']), 5, 'all five dependents are SECURITY DEFINER, owned by postgres (bypasses RLS), with an empty search_path');
select extensions.is((select count(*)::int from pg_catalog.pg_depend d where d.refobjid in ('private.inspection_review_ok'::regclass, 'private.inspection_reassign_ok'::regclass, 'private.schedule_timezones'::regclass) and d.deptype = 'n'), 0, 'no view, rule, policy, foreign key or SQL-body function depends on the tables');
select extensions.is((select coalesce(array_agg(t.tgname::text order by t.tgname::text), '{}') from pg_catalog.pg_trigger t where t.tgenabled = 'O' and not t.tgisinternal and ((t.tgrelid = 'hse.inspections'::regclass and t.tgfoid = 'private.guard_inspection_update()'::regprocedure) or (t.tgrelid = 'hse.inspection_reviews'::regclass and t.tgfoid = 'private.apply_inspection_review()'::regprocedure))), array['inspection_review_apply', 'inspection_update_guard'], 'the two workflow triggers exist, are enabled, and call the definer functions');
create function extensions.t_wf() returns bigint language plpgsql security definer set search_path = '' as $f$
declare n bigint; d bigint;
begin
  insert into private.inspection_review_ok values ('00000000-0000-0000-0000-0000000000a2', 1);
  delete from private.inspection_review_ok where inspection_id = '00000000-0000-0000-0000-0000000000a2';
  get diagnostics d = row_count;
  select count(*) into n from private.schedule_timezones;
  return n + d;
end $f$;
grant execute on function extensions.t_wf() to authenticated;
create temp table tzn as select count(*)::bigint as n from private.schedule_timezones;
grant select on tzn to authenticated;
set local role authenticated;
select extensions.ok((select extensions.t_wf()) = (select n from tzn) + 1 and (select n from tzn) > 0, 'a postgres-owned definer function still reads schedule_timezones and writes the marker table when called as authenticated');
reset role;
drop function extensions.t_wf();

-- Rollback round trip and guard behaviour.
select extensions.lives_ok($$select pg_temp.run('rollback')$$, 'rollback runs');
select extensions.is(pg_temp.flags(false), 3, 'after the rollback both flags are false on all three tables (the pre-migration state)');
grant select on private.schedule_timezones to authenticated;
select extensions.lives_ok($$select pg_temp.run('forward')$$, 're-applying the migration after a rollback works');
select extensions.is(pg_temp.grantees('private.schedule_timezones'), array['postgres'], 're-applying the migration removes a stray grant, so the REVOKE is effective and not dead code');
select extensions.lives_ok($$select pg_temp.run('forward')$$, 'the migration is idempotent');
create function public.zz_bad_dependent() returns bigint language sql as $f$ select count(*) from private.schedule_timezones $f$;
select extensions.throws_like($$select pg_temp.run('forward')$$, 'private table RLS: dependent functions that are not definer-owned%', 'the guard aborts when a non-definer function names one of the tables');
select extensions.ok(
  (select st = 'P0001' and msg like 'private table RLS: dependent functions that are not definer-owned%' from pg_temp.guard_err('forward')),
  'the guard abort is SQLSTATE P0001 with the dependent-function message, not some other error');
drop function public.zz_bad_dependent();

-- (c) a dependent discovered through pg_depend: a view over one of the tables.
create view public.zz_dep_view as select name from private.schedule_timezones;
select extensions.ok(
  (select st = 'P0001' and msg like 'private table RLS: unexpected catalog dependents%' from pg_temp.guard_err('forward')),
  'the guard aborts with P0001 and its catalog-dependent message when a view depends on a private table');
drop view public.zz_dep_view;

-- (d) a user trigger on one of the tables.
create function public.zz_trig_fn() returns trigger language plpgsql as $f$ begin return null; end $f$;
create trigger zz_guard_probe before insert on private.schedule_timezones for each row execute function public.zz_trig_fn();
select extensions.ok(
  (select st = 'P0001' and msg like 'private table RLS: unexpected triggers on the tables%' from pg_temp.guard_err('forward')),
  'the guard aborts with P0001 and its trigger message when a user trigger is defined on a private table');
drop trigger zz_guard_probe on private.schedule_timezones;
drop function public.zz_trig_fn();

-- (a) an owner that does not bypass RLS: under FORCE with no policies every access would be denied, so the guard refuses.
create role p3_owner_no_bypass nologin;
grant create, usage on schema private to p3_owner_no_bypass;
grant p3_owner_no_bypass to current_user;
alter table private.schedule_timezones owner to p3_owner_no_bypass;
select extensions.ok(
  (select st = 'P0001' and msg like 'private table RLS: owner would be denied by FORCE ROW LEVEL SECURITY%' from pg_temp.guard_err('forward')),
  'the guard aborts with P0001 and its owner message when a private table is owned by a role that does not bypass RLS');
alter table private.schedule_timezones owner to postgres;
select * from extensions.finish();
rollback;

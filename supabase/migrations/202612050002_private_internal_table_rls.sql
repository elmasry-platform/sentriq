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

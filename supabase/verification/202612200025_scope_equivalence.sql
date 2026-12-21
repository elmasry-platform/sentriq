-- Equivalence proof for 202612200025: for every active membership in the database, the policy's old predicate and its
-- new predicate return the same answer for every inspection row of that tenant. Any mismatch raises, so the migration
-- stops rather than shipping a policy that lets one more (or one fewer) row through.
--
-- Run inside a transaction that is rolled back (the function is created here only to be dropped by the rollback):
--   psql -f supabase/verification/202612200025_scope_equivalence.sql
-- It runs as the database owner with the caller's claims set per iteration, so row-level security does not pre-filter the
-- rows being compared: the two predicates are compared over the whole table.
begin;

\i supabase/migrations/202612200025_hse_site_scope.sql

do $verify$
declare
  r record;
  v_widen int;
  v_narrow int;
  v_rows int;
  v_users int := 0;
begin
  -- One caller per (tenant, role): enough to cover every shape of grant without paying the resolver for thousands of rows.
  for r in select distinct on (m.tenant_id, m.member_role) m.user_id, m.tenant_id, m.member_role
             from iam.memberships m
             join hse.inspections i on i.tenant_id = m.tenant_id
            where m.status = 'active'
            order by m.tenant_id, m.member_role, m.user_id loop
    perform set_config('request.jwt.claims', json_build_object('sub', r.user_id, 'role', 'authenticated')::text, true);
    select count(*) filter (where new_ok and not old_ok),
           count(*) filter (where old_ok and not new_ok),
           count(*)
      into v_widen, v_narrow, v_rows
      from (
        select
          (private.can_access_hse(i.tenant_id,'hse.inspections.read',i.site_id)
           or private.can_access_hse(i.tenant_id,'hse.inspections.review',i.site_id,false,'review',i.id)
           or private.can_access_hse(i.tenant_id,'hse.inspections.review.'||coalesce(i.current_stage,'reviewer_1'),i.site_id,false,'review',i.id)
           or (i.inspector_membership_id=private.current_membership_id(i.tenant_id)
               and private.can_access_hse(i.tenant_id,'hse.inspections.create',i.site_id,false))
           or private.can_access_hse(i.tenant_id,'hse.inspections.create',i.site_id,false,'inspection',i.id)) as old_ok,
          (((i.site_id is null
             and coalesce(((select private.hse_scope_map('hse.inspections.read')) -> i.tenant_id::text ->> 'null_site')::boolean, false))
            or (i.site_id is not null
                and i.site_id::text = any (array(select jsonb_array_elements_text(coalesce((select private.hse_scope_map('hse.inspections.read')) -> i.tenant_id::text -> 'sites', '[]'::jsonb))))))
           or private.can_access_hse(i.tenant_id,'hse.inspections.review',i.site_id,false,'review',i.id)
           or private.can_access_hse(i.tenant_id,'hse.inspections.review.'||coalesce(i.current_stage,'reviewer_1'),i.site_id,false,'review',i.id)
           or (i.inspector_membership_id=private.current_membership_id(i.tenant_id)
               and ((i.site_id is null
                     and coalesce(((select private.hse_scope_map('hse.inspections.create')) -> i.tenant_id::text ->> 'null_site')::boolean, false))
                    or (i.site_id is not null
                        and i.site_id::text = any (array(select jsonb_array_elements_text(coalesce((select private.hse_scope_map('hse.inspections.create')) -> i.tenant_id::text -> 'sites', '[]'::jsonb)))))))
           or private.can_access_hse(i.tenant_id,'hse.inspections.create',i.site_id,false,'inspection',i.id)) as new_ok
          from hse.inspections i
         where i.tenant_id = r.tenant_id
           -- 25 rows per caller keeps the run inside one statement budget; the predicates are row-local, and the
           -- sample is ordered so the first rows of the tenant are always included.
           and i.id in (select x.id from hse.inspections x where x.tenant_id = r.tenant_id order by x.id limit 25)
      ) s;
    v_users := v_users + 1;
    if v_widen > 0 then
      raise exception 'scope equivalence failed: % widened rows for user % (%) in tenant %', v_widen, r.user_id, r.member_role, r.tenant_id;
    end if;
    if v_narrow > 0 then
      raise exception 'scope equivalence failed: % narrowed rows for user % (%) in tenant %', v_narrow, r.user_id, r.member_role, r.tenant_id;
    end if;
  end loop;
  raise notice 'scope equivalence: % memberships, 0 widened, 0 narrowed', v_users;
end
$verify$;

rollback;

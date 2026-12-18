-- 096: the inspections read policy asks the permission resolver once per statement, not once per row.
--
-- Why: the read policy on hse.inspections called private.can_access_hse() up to five times for every row it looked at.
-- One call is 600 ms cold and ~45 ms warm, so a 22-row page cost 2.1 s inside row-level security (measured 2026-12-18 as
-- the authenticated role; the same query as postgres, RLS bypassed, is 75 ms). That is what pushed every list route into
-- the backend's 3 s per-call ceiling and answered 504 database_timeout under any concurrency.
--
-- What changes: the two site-scoped branches of the policy (hse.inspections.read and the non-task hse.inspections.create)
-- are answered from a per-statement scope - the caller's allowed site set per tenant, plus a tenant-wide marker -
-- computed once by private.hse_site_scope() and tested per row as array containment. The task-scoped branches (review,
-- review stage, inspection task) are unchanged and still call can_access_hse() per row, because their answer depends on
-- the row's own id.
--
-- can_access_hse() stays the single authority: hse_site_scope() is nothing but can_access_hse() asked once per
-- (tenant, site) instead of once per row, and the migration ships with a statement proving the old and new predicates
-- return the same rows for every caller (supabase/verification/202612180096_scope_equivalence.sql).
--
-- Role: the migration runner (owner of private.hse_site_scope and of hse.inspections).
-- Rollback: supabase/rollbacks/202612180096_hse_site_scope.rollback.sql (restores the exact 240001 predicate, drops the function).
begin;

-- One row per tenant the caller is an active member of: whether the tenant-scope grant covers every site, and which sites
-- are covered when it does not. No row argument, so the planner evaluates it once per statement and the policy tests
-- membership against it. Arguments are the permission key only; the caller comes from auth.uid().
create or replace function private.hse_site_scope(p_permission text)
returns table (tenant_id uuid, all_sites boolean, site_ids uuid[])
language sql stable security definer set search_path = '' as $f$
  select t.id,
         private.can_access_hse(t.id, p_permission, null::uuid, false, null::text, null::uuid) as all_sites,
         coalesce((
           select array_agg(s.id order by s.id)
             from core.sites s
            where s.tenant_id = t.id
              and private.can_access_hse(t.id, p_permission, s.id, false, null::text, null::uuid)
         ), '{}'::uuid[]) as site_ids
    from core.tenants t
   where exists (
     select 1 from iam.memberships m
      where m.tenant_id = t.id and m.user_id = auth.uid() and m.status = 'active'
   )
$f$;
revoke all on function private.hse_site_scope(text) from public, anon, service_role;
grant execute on function private.hse_site_scope(text) to authenticated;

-- The predicate, unchanged in meaning: branch 1 is can_access_hse(tenant, 'hse.inspections.read', site) and branch 4's
-- site test is can_access_hse(tenant, 'hse.inspections.create', site). Both are now the scope's containment test.
-- A row with site_id null passes branch 1 only when the tenant-scope grant covers every site, which is exactly what
-- can_access_hse(tenant, permission, null) answers.
drop policy if exists inspections_read on hse.inspections;
create policy inspections_read on hse.inspections for select to authenticated using (
  exists (
    select 1 from private.hse_site_scope('hse.inspections.read') sc
     where sc.tenant_id = inspections.tenant_id
       and (sc.all_sites or inspections.site_id = any (sc.site_ids))
  )
  or private.can_access_hse(tenant_id, 'hse.inspections.review', site_id, false, 'review', id)
  or private.can_access_hse(tenant_id, 'hse.inspections.review.' || coalesce(current_stage, 'reviewer_1'), site_id, false, 'review', id)
  or (inspector_membership_id = private.current_membership_id(tenant_id)
      and exists (
        select 1 from private.hse_site_scope('hse.inspections.create') sc
         where sc.tenant_id = inspections.tenant_id
           and (sc.all_sites or inspections.site_id = any (sc.site_ids))
      ))
  or private.can_access_hse(tenant_id, 'hse.inspections.create', site_id, false, 'inspection', id)
);

commit;

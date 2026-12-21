-- 096: the inspections read policy asks the permission resolver once per statement, not once per row.
--
-- Why: the read policy on hse.inspections called private.can_access_hse() up to five times for every row it looked at.
-- One call is 600 ms cold and ~45 ms warm, so a 22-row page cost 2.1 s inside row-level security (measured 2026-12-18 as
-- the authenticated role; the same query as postgres, RLS bypassed, is 75 ms). That is what pushed the list routes into
-- the backend's 3 s per-call ceiling and answered 504 database_timeout under any concurrency.
--
-- How, and why this shape: a function of the row's own tenant_id is correlated, and PostgreSQL plans it as a SubPlan per
-- row (verified with EXPLAIN on staging: the first version of this migration did exactly that and was no faster). A
-- scalar subquery whose only argument is a constant literal is planned as an InitPlan, evaluated once. So the scope is
-- one jsonb map per permission - {"<tenant uuid>": {"null_site": bool, "sites": ["<uuid>", ...]}} - read through
-- (select private.hse_scope_map('...')), and the row test is a jsonb lookup instead of a resolver call.
-- 'null_site' is private.can_access_hse with p_site_id = null and applies ONLY when inspections.site_id is null
-- (because private.people_scope_allowed skips iam.site_access when p_site_id is null).
--
-- can_access_hse() stays the single authority: the map is can_access_hse asked once per (tenant, site) instead of once
-- per row. Only the two site-scoped branches of the policy move; the task-scoped branches (review, review stage,
-- inspection task) keep calling can_access_hse per row, because their answer depends on the row's own id.
--
-- Equivalence: supabase/verification/202612200025_scope_equivalence.sql compares the old and the new predicate over the
-- same rows for every caller and raises on any widened or narrowed row.
--
-- Role: the migration runner. Rollback: supabase/rollbacks/202612200025_hse_site_scope.rollback.sql.
begin;

create or replace function private.hse_scope_map(p_permission text)
returns jsonb language sql stable security definer set search_path = '' as $f$
  select coalesce(
    jsonb_object_agg(
      t.id::text,
      jsonb_build_object(
        'null_site', private.can_access_hse(t.id, p_permission, null::uuid, false, null::text, null::uuid),
        'sites', coalesce((
          select jsonb_agg(s.id::text order by s.id)
            from core.sites s
           where s.tenant_id = t.id
             and private.can_access_hse(t.id, p_permission, s.id, false, null::text, null::uuid)
        ), '[]'::jsonb)
      )
    ),
    '{}'::jsonb)
    from core.tenants t
   where t.status = 'active'
     and exists (
       select 1 from iam.memberships m
        where m.tenant_id = t.id and m.user_id = auth.uid() and m.status = 'active'
     )
$f$;
revoke all on function private.hse_scope_map(text) from public, anon, service_role;
grant execute on function private.hse_scope_map(text) to authenticated;

drop policy if exists inspections_read on hse.inspections;
create policy inspections_read on hse.inspections for select to authenticated using (
  (
    (inspections.site_id is null
     and coalesce(((select private.hse_scope_map('hse.inspections.read')) -> inspections.tenant_id::text ->> 'null_site')::boolean, false))
    or (inspections.site_id is not null
        and inspections.site_id::text = any (array(
          select jsonb_array_elements_text(
            coalesce((select private.hse_scope_map('hse.inspections.read')) -> inspections.tenant_id::text -> 'sites', '[]'::jsonb))
        )))
  )
  or private.can_access_hse(tenant_id, 'hse.inspections.review', site_id, false, 'review', id)
  or private.can_access_hse(tenant_id, 'hse.inspections.review.' || coalesce(current_stage, 'reviewer_1'), site_id, false, 'review', id)
  or (inspector_membership_id = private.current_membership_id(tenant_id)
      and (
        (inspections.site_id is null
         and coalesce(((select private.hse_scope_map('hse.inspections.create')) -> inspections.tenant_id::text ->> 'null_site')::boolean, false))
        or (inspections.site_id is not null
            and inspections.site_id::text = any (array(
              select jsonb_array_elements_text(
                coalesce((select private.hse_scope_map('hse.inspections.create')) -> inspections.tenant_id::text -> 'sites', '[]'::jsonb))
            )))
      ))
  or private.can_access_hse(tenant_id, 'hse.inspections.create', site_id, false, 'inspection', id)
);

commit;

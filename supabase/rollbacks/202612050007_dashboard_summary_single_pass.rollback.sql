-- Rollback for 202612050007_dashboard_summary_single_pass.sql.
-- Restores the 202612050006 body and comment of api.dashboard_summary (one subquery per figure).
-- The body is inlined rather than pulled in with psql's \\i so this rollback runs under any client, not only
-- psql started from the repository root.

create or replace function api.dashboard_summary(p_tenant_id uuid)
returns jsonb
language sql
stable
set search_path to ''
as $$
  select jsonb_build_object(
    'inspectionsByStatus', (
      select coalesce(jsonb_object_agg(s.status, s.n), '{}'::jsonb)
        from (select i.status, count(*) as n
                from hse.inspections i
               where i.tenant_id = p_tenant_id
               group by i.status) s),
    'inspectionsTotal', (
      select count(*) from hse.inspections i where i.tenant_id = p_tenant_id),
    'findingsBySite', (
      select coalesce(jsonb_agg(jsonb_build_object('siteId', s.site_id, 'site', s.site, 'count', s.n) order by s.n desc, s.site), '[]'::jsonb)
        from (select f.site_id, coalesce(max(st.name), '') as site, count(*) as n
                from hse.findings f
                left join core.sites st on st.id = f.site_id
               where f.tenant_id = p_tenant_id
               group by f.site_id) s),
    'findingsByPriority', (
      select coalesce(jsonb_object_agg(s.priority, s.n), '{}'::jsonb)
        from (select f.priority, count(*) as n
                from hse.findings f
               where f.tenant_id = p_tenant_id
               group by f.priority) s),
    'findingsTotal', (
      select count(*) from hse.findings f where f.tenant_id = p_tenant_id),
    'actionsByStatus', (
      select coalesce(jsonb_object_agg(s.status, s.n), '{}'::jsonb)
        from (select a.status, count(*) as n
                from hse.corrective_actions a
               where a.tenant_id = p_tenant_id
               group by a.status) s),
    'actionsTotal', (
      select count(*) from hse.corrective_actions a where a.tenant_id = p_tenant_id),
    -- Overdue means past its due date and not yet closed. The most specific due date wins, so an action with a
    -- closure date is judged by that one.
    'actionsOverdue', (
      select count(*)
        from hse.corrective_actions a
       where a.tenant_id = p_tenant_id
         and a.status <> 'closed'
         and coalesce(a.closure_due_at, a.plan_due_at, a.response_due_at) < now()),
    'recentInspections', (
      select coalesce(jsonb_agg(jsonb_build_object(
               'id', r.id, 'title', r.title, 'status', r.status, 'site', r.site,
               'submittedAt', r.submitted_at, 'inspectorName', r.inspector_name) order by r.submitted_at desc), '[]'::jsonb)
        from (select i.id, i.title, i.status, coalesce(st.name, '') as site, i.submitted_at,
                     private.actor_display_name(i.tenant_id, null, i.inspector_membership_id) as inspector_name
                from hse.inspections i
                left join core.sites st on st.id = i.site_id
               where i.tenant_id = p_tenant_id
                 and i.submitted_at is not null
               order by i.submitted_at desc
               limit 5) r)
  );
$$;

comment on function api.dashboard_summary(uuid) is
  'Counts for the HSE dashboard, computed by the database under the caller''s own row-level policies.';

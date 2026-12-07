-- The dashboard counts, computed once per table.
--
-- 202612050006 built the summary from one subquery per figure: eight scans of three small tables. Each scan runs
-- the caller's row-level policies, and those policies call private.can_access_hse up to five times per row, so a
-- caller with no HSE capability paid that cost eight times over and the read could outlast the Backend's database
-- timeout. This version scans each table once and derives every figure from that one pass. The numbers are the
-- same; only the work is smaller.
--
-- Still SECURITY INVOKER: the caller's own policies run inside it, so a count can never include a row the caller
-- could not have listed, and the draft-confidentiality policies keep their effect on every total.

create or replace function api.dashboard_summary(p_tenant_id uuid)
returns jsonb
language sql
stable
set search_path to ''
as $$
  with insp as (
    select status, count(*)::int as n
      from hse.inspections
     where tenant_id = p_tenant_id
     group by status
  ),
  find as (
    select site_id, priority, count(*)::int as n
      from hse.findings
     where tenant_id = p_tenant_id
     group by site_id, priority
  ),
  act as (
    select status,
           count(*)::int as n,
           count(*) filter (
             where status <> 'closed'
               and coalesce(closure_due_at, plan_due_at, response_due_at) < now()
           )::int as overdue
      from hse.corrective_actions
     where tenant_id = p_tenant_id
     group by status
  ),
  by_site as (
    select site_id, sum(n)::int as n from find group by site_id
  ),
  by_priority as (
    select priority, sum(n)::int as n from find group by priority
  ),
  recent as (
    select i.id, i.title, i.status, coalesce(st.name, '') as site, i.submitted_at,
           private.actor_display_name(i.tenant_id, null, i.inspector_membership_id) as inspector_name
      from hse.inspections i
      left join core.sites st on st.id = i.site_id
     where i.tenant_id = p_tenant_id
       and i.submitted_at is not null
     order by i.submitted_at desc
     limit 5
  )
  select jsonb_build_object(
    'inspectionsTotal', coalesce((select sum(n) from insp), 0),
    'inspectionsByStatus', coalesce((select jsonb_object_agg(status, n) from insp), '{}'::jsonb),
    'findingsTotal', coalesce((select sum(n) from by_site), 0),
    'findingsBySite', coalesce((
      select jsonb_agg(jsonb_build_object('siteId', s.site_id, 'site', coalesce(st.name, ''), 'count', s.n)
                       order by s.n desc, coalesce(st.name, ''))
        from by_site s
        left join core.sites st on st.id = s.site_id), '[]'::jsonb),
    'findingsByPriority', coalesce((select jsonb_object_agg(priority, n) from by_priority), '{}'::jsonb),
    'actionsTotal', coalesce((select sum(n) from act), 0),
    'actionsByStatus', coalesce((select jsonb_object_agg(status, n) from act), '{}'::jsonb),
    'actionsOverdue', coalesce((select sum(overdue) from act), 0),
    'recentInspections', coalesce((
      select jsonb_agg(jsonb_build_object(
               'id', r.id, 'title', r.title, 'status', r.status, 'site', r.site,
               'submittedAt', r.submitted_at, 'inspectorName', r.inspector_name)
             order by r.submitted_at desc)
        from recent r), '[]'::jsonb)
  );
$$;

comment on function api.dashboard_summary(uuid) is
  'Counts for the HSE dashboard, one scan per table, computed by the database under the caller''s own row-level policies.';

grant execute on function api.dashboard_summary(uuid) to authenticated;

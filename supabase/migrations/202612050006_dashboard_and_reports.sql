-- Dashboard and report aggregates for the HSE module.
--
-- Every function here is SECURITY INVOKER on purpose: the caller's own row-level policies run inside it, so a
-- number can never include a row the caller could not have listed. That matters most for the draft-confidentiality
-- policies on hse.findings and hse.corrective_actions, which are RESTRICTIVE: a total that counted a draft's
-- findings would disclose the existence of a draft the caller may not read.
--
-- Nothing here invents a permission: the read policies on the tables decide, exactly as they do for the list routes.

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

create or replace function api.report_findings(
  p_tenant_id uuid,
  p_site_id uuid default null,
  p_from timestamptz default null,
  p_to timestamptz default null
)
returns table (
  id uuid,
  site text,
  title text,
  answer text,
  priority text,
  status text,
  raised_at timestamptz,
  inspection_title text
)
language sql
stable
set search_path to ''
as $$
  select f.id,
         coalesce(st.name, '') as site,
         f.title,
         coalesce(f.description, '') as answer,
         f.priority,
         f.status,
         f.created_at as raised_at,
         coalesce(i.title, '') as inspection_title
    from hse.findings f
    left join core.sites st on st.id = f.site_id
    left join hse.inspections i on i.id = f.inspection_id
   where f.tenant_id = p_tenant_id
     and (p_site_id is null or f.site_id = p_site_id)
     and (p_from is null or f.created_at >= p_from)
     and (p_to is null or f.created_at <= p_to)
   order by f.created_at desc, f.id;
$$;

comment on function api.report_findings(uuid, uuid, timestamptz, timestamptz) is
  'The findings report: the rows the caller may read, filtered by site and date, in one order.';

create or replace function api.report_actions(
  p_tenant_id uuid,
  p_site_id uuid default null,
  p_from timestamptz default null,
  p_to timestamptz default null
)
returns table (
  id uuid,
  site text,
  title text,
  owner_name text,
  priority text,
  status text,
  due_at timestamptz,
  overdue boolean,
  opened_at timestamptz,
  last_moved_at timestamptz
)
language sql
stable
set search_path to ''
as $$
  select a.id,
         coalesce(st.name, '') as site,
         a.title,
         coalesce(private.actor_display_name(a.tenant_id, null, a.owner_membership_id), '') as owner_name,
         a.priority,
         a.status,
         coalesce(a.closure_due_at, a.plan_due_at, a.response_due_at) as due_at,
         (a.status <> 'closed' and coalesce(a.closure_due_at, a.plan_due_at, a.response_due_at) < now()) as overdue,
         a.created_at as opened_at,
         a.updated_at as last_moved_at
    from hse.corrective_actions a
    left join core.sites st on st.id = a.site_id
   where a.tenant_id = p_tenant_id
     and (p_site_id is null or a.site_id = p_site_id)
     and (p_from is null or a.created_at >= p_from)
     and (p_to is null or a.created_at <= p_to)
   order by a.created_at desc, a.id;
$$;

comment on function api.report_actions(uuid, uuid, timestamptz, timestamptz) is
  'The corrective actions report: the rows the caller may read, filtered by site and date, in one order.';

grant execute on function api.dashboard_summary(uuid) to authenticated;
grant execute on function api.report_findings(uuid, uuid, timestamptz, timestamptz) to authenticated;
grant execute on function api.report_actions(uuid, uuid, timestamptz, timestamptz) to authenticated;

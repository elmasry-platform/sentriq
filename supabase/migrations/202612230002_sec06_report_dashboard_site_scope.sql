-- SEC-06: reports and dashboards answer only for the sites and records the caller may read.
--
-- Why: api.report_rows, api.hse_dashboard_overview and api.hse_dashboard_company_home are SECURITY DEFINER, so row-level
-- security does not run inside them, and the only check they made was api.assert_tenant_id: "is this caller in the
-- company". Any member could therefore export, or count, every site of the company, names included. The backend guard in
-- front of the export asked for the key `export`, which the catalogue defines as "Export People records".
--
-- What changes:
--   * private.hse_visible_inspections / _findings / _actions return the rows the read policies on those tables would
--     return to the same caller. The three definer functions read these instead of the tables. No KPI formula, status set
--     or column changes; only the row set underneath does.
--   * the three report functions require hse.reports.read ("Generate and view analytics reports"), the catalogue's own
--     reporting permission, and return only sites where the caller holds it. No permission is created or granted here.
--   * the HSE overview requires hse.dashboard.read inside the function, as its route already did.
--
-- Why not SECURITY INVOKER: the read policies call private.can_access_hse for every row (measured on staging at ~45 ms a
-- call, see 202612200025), and a report reads the whole register. They also exclude platform operators by design
-- (platform_company_read_audit_boundary), whose access to these functions must not change. So the scope is resolved once
-- per site here, and per row only for records the caller holds a personal task assignment or task decision on.
-- supabase/tests/database/sec06_report_dashboard_site_scope.test.sql compares every helper with the live policies.
--
-- A platform operator (owner or subowner) keeps exactly the access it had in these functions.
--
-- Role: the migration runner. Rollback: supabase/rollbacks/202612230002_sec06_report_dashboard_site_scope.rollback.sql.
begin;

-- True when the caller's scope in this company is the whole company: a platform operator, or an active superadmin.
create function private.hse_company_wide(p_tenant uuid)
returns boolean language sql stable security definer set search_path = '' as $f$
  select private.is_platform_operator() or exists (
    select 1 from iam.memberships m join core.tenants t on t.id = m.tenant_id
     where m.tenant_id = p_tenant and m.user_id = auth.uid() and m.status = 'active' and t.status = 'active'
       and m.member_role = 'company_superadmin')
$f$;

-- The sites the caller can reach at all, by the rule private.people_scope_allowed applies: the whole company for a
-- company-wide caller, the active iam.site_access rows for everybody else.
create function private.hse_accessible_sites(p_tenant uuid)
returns uuid[] language sql stable security definer set search_path = '' as $f$
  select coalesce(array_agg(s.id order by s.id), '{}'::uuid[])
    from core.sites s
   where s.tenant_id = p_tenant
     and (private.hse_company_wide(p_tenant)
          or exists (select 1 from iam.site_access sa
                       join iam.memberships m on m.tenant_id = sa.tenant_id and m.id = sa.membership_id
                       join core.tenants t on t.id = m.tenant_id
                      where sa.tenant_id = p_tenant and sa.site_id = s.id and sa.active
                        and m.user_id = auth.uid() and m.status = 'active' and t.status = 'active'))
$f$;

-- The sites, outside p_except, where a member holds at least one of the keys. private.can_access_hse stays the only
-- authority. A key held company-wide holds at every site inside the caller's scope (private.people_scope_allowed) unless a
-- narrower rule on that key refuses one, so then one question answers for all of them; every other site is asked on its own.
create function private.hse_sites_allowed(p_tenant uuid, p_keys text[], p_except uuid[] default '{}'::uuid[])
returns uuid[] language plpgsql stable security definer set search_path = '' as $f$
declare
  v_me uuid := private.current_membership_id(p_tenant);
  v_left uuid[]; v_wide uuid[]; v_out uuid[] := '{}'::uuid[]; v_key text;
begin
  if v_me is null then return v_out; end if;
  v_left := array(select x from unnest(private.hse_accessible_sites(p_tenant)) x where x <> all (p_except));
  foreach v_key in array p_keys loop
    exit when cardinality(v_left) = 0;
    v_wide := '{}'::uuid[];
    if not exists (select 1 from iam.member_permission_decisions d
                    where d.tenant_id = p_tenant and d.membership_id = v_me and d.permission_key = v_key
                      and d.decision = 'deny' and d.scope_kind <> 'tenant')
       and not exists (select 1 from iam.company_access_rules r
                        where r.tenant_id = p_tenant and r.person_id = v_me and r.capability_key = v_key and r.scope_type <> 'company')
       and private.can_access_hse(p_tenant, v_key, null::uuid, false, null::text, null::uuid) then
      v_wide := array(select s.id from core.sites s
                       where s.tenant_id = p_tenant and s.id = any (v_left)
                         and private.people_scope_allowed(p_tenant, v_me, s.id, s.org_unit_id));
    end if;
    v_wide := v_wide || array(select x from unnest(v_left) x
                               where x <> all (v_wide)
                                 and private.can_access_hse(p_tenant, v_key, x, false, null::text, null::uuid));
    v_out := v_out || v_wide;
    v_left := array(select x from unnest(v_left) x where x <> all (v_wide));
  end loop;
  return v_out;
end $f$;

-- The sites a dashboard may name or aggregate for this caller: the reachable ones whose org unit the caller also holds,
-- plus any other reachable site where one of the HSE read keys answers yes (the global roles do not look at the org unit).
create function private.hse_dashboard_sites(p_tenant uuid)
returns uuid[] language plpgsql stable security definer set search_path = '' as $f$
declare v_sites uuid[] := private.hse_accessible_sites(p_tenant); v_out uuid[];
begin
  if private.hse_company_wide(p_tenant) then return v_sites; end if;
  v_out := array(select s.id from core.sites s
                  where s.tenant_id = p_tenant and s.id = any (v_sites)
                    and private.people_scope_allowed(p_tenant, private.current_membership_id(p_tenant), s.id, s.org_unit_id));
  return v_out || private.hse_sites_allowed(p_tenant, array['hse.dashboard.read', 'hse.findings.read', 'hse.inspections.read', 'hse.actions.read'], v_out);
end $f$;

-- Records named by the caller's own task assignments or task-scoped decisions. Only for these can the answer differ from
-- the site's answer, so only these are asked about row by row.
create function private.hse_own_task_ids(p_tenant uuid)
returns uuid[] language sql stable security definer set search_path = '' as $f$
  select coalesce(array_agg(x.task_id), '{}'::uuid[]) from (
    select ta.task_id from iam.task_assignments ta
     where ta.tenant_id = p_tenant and ta.membership_id = private.current_membership_id(p_tenant) and ta.active and ta.task_id is not null
    union
    select d.task_id from iam.member_permission_decisions d
     where d.tenant_id = p_tenant and d.membership_id = private.current_membership_id(p_tenant) and d.status = 'active' and d.task_id is not null
  ) x
$f$;

-- {"<stage>": ["<site>", ...]} for the per-stage review keys, over the sites not already decided by another key.
create function private.hse_review_stage_sites(p_tenant uuid, p_decided uuid[])
returns jsonb language sql stable security definer set search_path = '' as $f$
  select coalesce(jsonb_object_agg(s.stage, to_jsonb(private.hse_sites_allowed(p_tenant, array['hse.inspections.review.' || s.stage], p_decided))), '{}'::jsonb)
    from (select distinct coalesce(i.current_stage, 'reviewer_1') as stage
            from hse.inspections i
           where i.tenant_id = p_tenant
             and i.site_id = any (private.hse_accessible_sites(p_tenant)) and i.site_id <> all (p_decided)) s
$f$;

-- The rows policy hse.inspections/inspections_read plus inspections_draft_confidentiality return to this caller.
create function private.hse_visible_inspections(p_tenant uuid)
returns setof hse.inspections language plpgsql stable security definer set search_path = '' as $f$
declare v_me uuid; v_sites uuid[]; v_stage jsonb; v_tasks uuid[];
begin
  if private.is_platform_operator() then
    return query select i.* from hse.inspections i where i.tenant_id = p_tenant;
    return;
  end if;
  v_me := private.current_membership_id(p_tenant);
  if v_me is null then return; end if;
  v_sites := private.hse_sites_allowed(p_tenant, array['hse.inspections.read', 'hse.inspections.review', 'hse.inspections.create']);
  v_stage := private.hse_review_stage_sites(p_tenant, v_sites);
  v_tasks := private.hse_own_task_ids(p_tenant);
  return query
  select i.* from hse.inspections i
   where i.tenant_id = p_tenant
     and case when i.id = any (v_tasks) then
           private.can_access_hse(i.tenant_id, 'hse.inspections.read', i.site_id)
           or private.can_access_hse(i.tenant_id, 'hse.inspections.review', i.site_id, false, 'review', i.id)
           or private.can_access_hse(i.tenant_id, 'hse.inspections.review.' || coalesce(i.current_stage, 'reviewer_1'), i.site_id, false, 'review', i.id)
           or (i.inspector_membership_id = v_me and private.can_access_hse(i.tenant_id, 'hse.inspections.create', i.site_id, false))
           or private.can_access_hse(i.tenant_id, 'hse.inspections.create', i.site_id, false, 'inspection', i.id)
         else
           i.site_id = any (v_sites)
           or coalesce((v_stage -> coalesce(i.current_stage, 'reviewer_1')) ? i.site_id::text, false)
         end
     and (coalesce(i.status, 'draft') <> 'draft' or private.can_view_draft_inspection(i.tenant_id, i.id, i.inspector_membership_id));
end $f$;

-- The rows policy hse.findings/findings_read plus findings_draft_confidentiality return to this caller.
create function private.hse_visible_findings(p_tenant uuid)
returns setof hse.findings language plpgsql stable security definer set search_path = '' as $f$
declare v_sites uuid[]; v_review uuid[]; v_stage jsonb; v_tasks uuid[];
begin
  if private.is_platform_operator() then
    return query select f.* from hse.findings f where f.tenant_id = p_tenant;
    return;
  end if;
  if private.current_membership_id(p_tenant) is null then return; end if;
  v_sites := private.hse_sites_allowed(p_tenant, array['hse.findings.read', 'hse.findings.manage']);
  v_review := private.hse_sites_allowed(p_tenant, array['hse.inspections.review'], v_sites);
  v_stage := private.hse_review_stage_sites(p_tenant, v_sites || v_review);
  v_tasks := private.hse_own_task_ids(p_tenant);
  return query
  select f.* from hse.findings f
    join hse.inspections i on i.tenant_id = f.tenant_id and i.id = f.inspection_id
   where f.tenant_id = p_tenant
     and (f.site_id = any (v_sites)
          or case when i.id = any (v_tasks) then
               private.can_access_hse(i.tenant_id, 'hse.inspections.review', i.site_id, false, 'review', i.id)
               or coalesce(private.can_access_hse(i.tenant_id, 'hse.inspections.review.' || i.current_stage, i.site_id, false, 'review', i.id), false)
             else
               i.site_id = any (v_review) or coalesce((v_stage -> i.current_stage) ? i.site_id::text, false)
             end)
     and (coalesce(i.status, 'draft') <> 'draft' or private.can_view_draft_inspection(i.tenant_id, i.id, i.inspector_membership_id));
end $f$;

-- The rows policy hse.corrective_actions/actions_read plus corrective_actions_draft_confidentiality return to this caller.
create function private.hse_visible_actions(p_tenant uuid)
returns setof hse.corrective_actions language plpgsql stable security definer set search_path = '' as $f$
declare v_sites uuid[]; v_assigned uuid[]; v_tasks uuid[];
begin
  if private.is_platform_operator() then
    return query select a.* from hse.corrective_actions a where a.tenant_id = p_tenant;
    return;
  end if;
  if private.current_membership_id(p_tenant) is null then return; end if;
  v_sites := private.hse_sites_allowed(p_tenant, array['hse.actions.read', 'hse.actions.manage', 'hse.actions.close_review']);
  v_assigned := private.hse_sites_allowed(p_tenant, array['hse.actions.update_assigned'], v_sites);
  v_tasks := private.hse_own_task_ids(p_tenant);
  return query
  select a.* from hse.corrective_actions a
    join hse.inspections i on i.tenant_id = a.tenant_id and i.id = a.inspection_id
   where a.tenant_id = p_tenant
     and (a.site_id = any (v_sites)
          or case when a.id = any (v_tasks) then private.can_access_hse(a.tenant_id, 'hse.actions.update_assigned', a.site_id, false, 'action', a.id)
                  else a.site_id = any (v_assigned) end)
     and (coalesce(i.status, 'draft') <> 'draft' or private.can_view_draft_inspection(i.tenant_id, i.id, i.inspector_membership_id));
end $f$;

-- The gate of every HSE report: refuses a caller without hse.reports.read, and answers the sites where it is held.
-- Granted to authenticated because api.report_findings and api.report_actions are SECURITY INVOKER; it takes no caller
-- identity and answers only about the session's own user.
create function private.hse_report_sites(p_tenant uuid)
returns uuid[] language plpgsql stable security definer set search_path = '' as $f$
declare v_sites uuid[];
begin
  perform api.assert_tenant_id(p_tenant);
  if private.is_platform_operator() then return private.hse_accessible_sites(p_tenant); end if;
  v_sites := private.hse_sites_allowed(p_tenant, array['hse.reports.read']);
  if cardinality(v_sites) = 0
     and not private.can_access_hse(p_tenant, 'hse.reports.read', null::uuid, false, null::text, null::uuid) then
    raise exception 'capability_denied' using errcode = '42501', detail = 'hse.reports.read';
  end if;
  return v_sites;
end $f$;

-- The gate of the HSE overview: the answer its route guard gets, or the same key held at one of the caller's sites.
create function private.assert_hse_dashboard(p_tenant uuid)
returns void language plpgsql stable security definer set search_path = '' as $f$
begin
  if private.is_platform_operator()
     or private.can_access_hse(p_tenant, 'hse.dashboard.read', null::uuid, false, null::text, null::uuid)
     or coalesce((select r.allowed from api.route_authorize(p_tenant, private.current_membership_id(p_tenant), 'hse.dashboard.read', 'read') r limit 1), false)
     or cardinality(private.hse_sites_allowed(p_tenant, array['hse.dashboard.read'])) > 0 then
    return;
  end if;
  raise exception 'capability_denied' using errcode = '42501', detail = 'hse.dashboard.read';
end $f$;

revoke all on function private.hse_company_wide(uuid) from public, anon, authenticated, service_role;
revoke all on function private.hse_accessible_sites(uuid) from public, anon, authenticated, service_role;
revoke all on function private.hse_sites_allowed(uuid, text[], uuid[]) from public, anon, authenticated, service_role;
revoke all on function private.hse_dashboard_sites(uuid) from public, anon, authenticated, service_role;
revoke all on function private.hse_own_task_ids(uuid) from public, anon, authenticated, service_role;
revoke all on function private.hse_review_stage_sites(uuid, uuid[]) from public, anon, authenticated, service_role;
revoke all on function private.hse_visible_inspections(uuid) from public, anon, authenticated, service_role;
revoke all on function private.hse_visible_findings(uuid) from public, anon, authenticated, service_role;
revoke all on function private.hse_visible_actions(uuid) from public, anon, authenticated, service_role;
revoke all on function private.hse_report_sites(uuid) from public, anon, authenticated, service_role;
revoke all on function private.assert_hse_dashboard(uuid) from public, anon, authenticated, service_role;
grant execute on function private.hse_report_sites(uuid) to authenticated;

-- create or replace keeps the owner and the ACL of each function below.
CREATE OR REPLACE FUNCTION api.report_rows(p_tenant uuid, p_dataset text, p_site uuid DEFAULT NULL::uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v jsonb; v_sites uuid[];
begin
  perform api.assert_tenant_id(p_tenant);
  v_sites := private.hse_report_sites(p_tenant);

  if p_dataset = 'inspections' then
    select coalesce(jsonb_agg(jsonb_build_object(
      'TenantCode', t.code, 'InspectionCode', i.code, 'Title', i.title, 'FormCode', i.form_code,
      'FormRevision', i.form_revision, 'Site', s.name, 'Inspector', i.inspector_name,
      'Status', i.status, 'InDueStartedCohort', i.in_current_cohort, 'Date', i.scheduled_date) order by i.code), '[]'::jsonb)
      into v
      from private.hse_visible_inspections(p_tenant) i
      join core.tenants t on t.id = i.tenant_id
      left join core.sites s on s.id = i.site_id
     where i.tenant_id = p_tenant and i.site_id = any (v_sites) and (p_site is null or i.site_id = p_site);
  elsif p_dataset = 'findings' then
    select coalesce(jsonb_agg(jsonb_build_object(
      'TenantCode', t.code, 'FindingCode', f.code, 'Title', f.title, 'Severity', f.severity,
      'Status', f.status, 'Site', s.name, 'Owner', f.owner_name, 'SourceInspection', f.source_inspection_code,
      'SourceQuestion', f.source_question_en, 'RaisedDate', f.raised_date, 'DueDate', f.due_date) order by f.code), '[]'::jsonb)
      into v
      from private.hse_visible_findings(p_tenant) f
      join core.tenants t on t.id = f.tenant_id
      left join core.sites s on s.id = f.site_id
     where f.tenant_id = p_tenant and f.site_id = any (v_sites) and (p_site is null or f.site_id = p_site);
  elsif p_dataset = 'actions' then
    select coalesce(jsonb_agg(jsonb_build_object(
      'TenantCode', t.code, 'ActionCode', a.code, 'Title', a.title, 'Priority', a.priority,
      'Status', a.status, 'Site', s.name, 'Assignee', a.assignee_name, 'IndependentReviewer', a.reviewer_name,
      'SourceFinding', a.source_finding_code, 'SourceInspection', a.source_inspection_code, 'DueDate', a.due_date) order by a.code), '[]'::jsonb)
      into v
      from private.hse_visible_actions(p_tenant) a
      join core.tenants t on t.id = a.tenant_id
      left join core.sites s on s.id = a.site_id
     where a.tenant_id = p_tenant and a.site_id = any (v_sites) and (p_site is null or a.site_id = p_site);
  else
    raise exception 'validation_failed' using errcode = '22023',
      detail = 'p_dataset must be inspections, findings or actions';
  end if;
  return v;
end $function$;

CREATE OR REPLACE FUNCTION api.hse_dashboard_overview(p_tenant uuid, p_site uuid DEFAULT NULL::uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v jsonb; v_cohort_total int; v_cohort_done int; v_as_of date; v_sites uuid[];
begin
  perform api.assert_tenant_id(p_tenant);
  perform private.assert_hse_dashboard(p_tenant);
  v_sites := private.hse_dashboard_sites(p_tenant);
  v_as_of := (now() at time zone (select timezone from core.tenants where id = p_tenant))::date;

  select count(*), count(*) filter (where status in ('completed','submitted','approved'))
    into v_cohort_total, v_cohort_done
    from private.hse_visible_inspections(p_tenant)
   where tenant_id = p_tenant and in_current_cohort
     and (p_site is null or site_id = p_site);

  with vis_inspections as materialized (select * from private.hse_visible_inspections(p_tenant)),
       vis_findings as materialized (select * from private.hse_visible_findings(p_tenant)),
       vis_actions as materialized (select * from private.hse_visible_actions(p_tenant))
  select jsonb_build_object(
    'asOfDate', v_as_of,
    'inspections', jsonb_build_object(
      'total', (select count(*) from vis_inspections where tenant_id = p_tenant and (p_site is null or site_id = p_site)),
      'completed', (select count(*) from vis_inspections where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status in ('completed','submitted','approved')),
      'inProgress', (select count(*) from vis_inspections where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status in ('in_progress','draft')),
      'queued', (select count(*) from vis_inspections where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'queued'),
      'cohortCompleted', v_cohort_done,
      'cohortTotal', v_cohort_total,
      'cohortCompletionPct', case when v_cohort_total = 0 then 0 else round(100.0 * v_cohort_done / v_cohort_total) end,
      'overallCompletionPct', (
        select case when count(*) = 0 then 0
                    else round(100.0 * count(*) filter (where status in ('completed','submitted','approved')) / count(*)) end
          from vis_inspections where tenant_id = p_tenant and (p_site is null or site_id = p_site)),
      'targetPct', 90,
      'deltaFromTarget', (case when v_cohort_total = 0 then 0 else round(100.0 * v_cohort_done / v_cohort_total) end) - 90),
    'findings', jsonb_build_object(
      'total', (select count(*) from vis_findings where tenant_id = p_tenant and (p_site is null or site_id = p_site)),
      'open', (select count(*) from vis_findings where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'open'),
      'underReview', (select count(*) from vis_findings where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status in ('under_review','action_created')),
      'closed', (select count(*) from vis_findings where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status in ('closed','resolved')),
      'criticalOpen', (select count(*) from vis_findings where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'open' and severity = 'critical')),
    'actions', jsonb_build_object(
      'total', (select count(*) from vis_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site)),
      'open', (select count(*) from vis_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'open'),
      'inProgress', (select count(*) from vis_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'in_progress'),
      'closureRequested', (select count(*) from vis_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'closure_requested'),
      'closed', (select count(*) from vis_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'closed'),
      'active', (select count(*) from vis_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status <> 'closed'),
      'overdue', (select count(*) from vis_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status <> 'closed' and due_date < current_date),
      'oldestOverdueDays', coalesce((select max(current_date - due_date) from vis_actions
                                      where tenant_id = p_tenant and (p_site is null or site_id = p_site)
                                        and status <> 'closed' and due_date < current_date), 0),
      'closedPct', (select case when count(*) = 0 then 0 else round(100.0 * count(*) filter (where status = 'closed') / count(*)) end
                      from vis_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site))),
    'pipeline', jsonb_build_object('stages', jsonb_build_array(
      jsonb_build_object('key', 'inspection', 'count', (select count(*) from vis_inspections where tenant_id = p_tenant and (p_site is null or site_id = p_site))),
      jsonb_build_object('key', 'finding', 'count', (select count(*) from vis_findings where tenant_id = p_tenant and (p_site is null or site_id = p_site))),
      jsonb_build_object('key', 'action', 'count', (select count(*) from vis_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site))),
      jsonb_build_object('key', 'closure_request', 'count', (select count(*) from vis_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'closure_requested')),
      jsonb_build_object('key', 'verified_closed', 'count', (select count(*) from vis_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'closed')))),
    'interventionQueue', coalesce((
      select jsonb_agg(q) from (
        select jsonb_build_object('type', 'action', 'code', a.code, 'title', a.title,
                                  'siteId', a.site_id, 'priority', a.priority,
                                  'dueDate', a.due_date,
                                  'daysUntilDue', a.due_date - v_as_of,
                                  'route', '/hse/actions/' || a.id) as q
          from vis_actions a
         where a.tenant_id = p_tenant and (p_site is null or a.site_id = p_site) and a.status <> 'closed'
         order by a.due_date asc limit 5) t), '[]'::jsonb),
    'charts', jsonb_build_object(
      'raisedVsClosed', coalesce((
        select jsonb_agg(jsonb_build_object('weekStart', w.week_start, 'raised', w.raised, 'closed', w.closed) order by w.week_start)
          from (select date_trunc('week', f.created_at)::date as week_start,
                       count(*) as raised,
                       count(*) filter (where f.status in ('closed','resolved')) as closed
                  from vis_findings f
                 where f.tenant_id = p_tenant and (p_site is null or f.site_id = p_site)
                   and f.created_at >= now() - interval '8 weeks'
                 group by 1) w), '[]'::jsonb),
      'completionBySite', coalesce((
        select jsonb_agg(jsonb_build_object('siteId', s.id, 'name', s.name, 'pct', s.pct, 'belowTarget', s.pct < 90) order by s.name)
          from (select s.id, s.name,
                       case when count(i.id) = 0 then 0
                            else round(100.0 * count(i.id) filter (where i.status in ('completed','submitted','approved')) / count(i.id)) end as pct
                  from core.sites s
                  left join vis_inspections i on i.site_id = s.id and i.in_current_cohort
                 where s.tenant_id = p_tenant and s.id = any (v_sites) and (p_site is null or s.id = p_site)
                 group by s.id, s.name) s), '[]'::jsonb))
  ) into v;
  return v;
end $function$;

CREATE OR REPLACE FUNCTION api.hse_dashboard_company_home(p_tenant uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  v_sites int; v_units int; v_links int; v_forms_draft int; v_forms_published int;
  v_invites int; v_complete boolean;
  v_contractor_gaps int; v_supervisor_gaps int;
  v_steps jsonb; v_completed int;
  v_out jsonb;
  v_scope uuid[]; v_company_wide boolean; v_audit_read boolean; v_me uuid;
begin
  perform api.assert_tenant_id(p_tenant);
  v_scope := private.hse_dashboard_sites(p_tenant);
  v_company_wide := private.hse_company_wide(p_tenant);
  v_me := private.current_membership_id(p_tenant);
  v_audit_read := v_company_wide or private.phase1_permission_allowed(p_tenant, 'hse.audit.read', null, null, false);

  select count(*) into v_sites from core.sites where tenant_id = p_tenant and id = any (v_scope);
  select count(*) into v_units from core.org_units u where u.tenant_id = p_tenant
     and (v_company_wide
          or exists (select 1 from core.site_org_units l where l.tenant_id = p_tenant and l.org_unit_id = u.id and l.site_id = any (v_scope))
          or exists (select 1 from core.sites s where s.tenant_id = p_tenant and s.org_unit_id = u.id and s.id = any (v_scope)));
  select count(*) into v_links from core.site_org_units where tenant_id = p_tenant and site_id = any (v_scope);
  select count(*) filter (where status = 'draft'), count(*) filter (where status in ('published','approved'))
    into v_forms_draft, v_forms_published
    from hse.form_templates where tenant_id = p_tenant;
  select count(*) into v_invites from iam.invitations
   where tenant_id = p_tenant and accepted_at is null and revoked_at is null;
  select coalesce(profile_complete, false) into v_complete from core.tenants where id = p_tenant;

  select count(*) into v_contractor_gaps from hse.person_engagements
   where tenant_id = p_tenant and status = 'active' and (v_company_wide or site_id = any (v_scope))
     and engagement_type = 'contractor_worker'
     and (contractor_company is null or length(btrim(contractor_company)) = 0
          or needs_contractor_remediation);
  select count(*) into v_supervisor_gaps from hse.person_engagements
   where tenant_id = p_tenant and status = 'active' and (v_company_wide or site_id = any (v_scope))
     and requires_internal_supervisor and internal_supervisor_id is null;

  v_steps := jsonb_build_array(
    jsonb_build_object('number', 1, 'key', 'company_profile', 'titleEn', 'Company profile', 'titleAr', 'ملف الشركة',
      'detailEn', case when v_complete then 'Profile complete' else 'Profile incomplete' end,
      'detailAr', case when v_complete then 'الملف مكتمل' else 'الملف غير مكتمل' end,
      'status', case when v_complete then 'complete' else 'action_needed' end,
      'ctaEn', 'Review company profile', 'ctaAr', 'مراجعة ملف الشركة', 'route', '/company/home'),
    jsonb_build_object('number', 2, 'key', 'sites', 'titleEn', 'Sites', 'titleAr', 'المواقع',
      'detailEn', v_sites || ' operational sites', 'detailAr', v_sites || ' موقع تشغيلي',
      'status', case when v_sites > 0 then 'complete' else 'action_needed' end,
      'ctaEn', 'Add site', 'ctaAr', 'إضافة موقع', 'route', '/company/sites'),
    jsonb_build_object('number', 3, 'key', 'org_units', 'titleEn', 'Organizational units', 'titleAr', 'الوحدات التنظيمية',
      'detailEn', v_units || ' units, ' || v_links || ' links', 'detailAr', v_units || ' وحدة، ' || v_links || ' ربط',
      'status', case when v_units > 0 and v_links > 0 then 'complete' else 'action_needed' end,
      'ctaEn', 'Manage units', 'ctaAr', 'إدارة الوحدات', 'route', '/company/org-units'),
    jsonb_build_object('number', 4, 'key', 'people_contractor', 'titleEn', 'People and contractor companies', 'titleAr', 'الأفراد وشركات المقاولين',
      'detailEn', case when v_contractor_gaps = 0 then 'All contractor engagements complete' else v_contractor_gaps || ' contractor engagements need attention' end,
      'detailAr', case when v_contractor_gaps = 0 then 'جميع ارتباطات المقاولين مكتملة' else v_contractor_gaps || ' ارتباط مقاول يحتاج معالجة' end,
      'status', case when v_contractor_gaps = 0 then 'complete' else 'action_needed' end,
      'ctaEn', 'Review engagements', 'ctaAr', 'مراجعة الارتباطات', 'route', '/company/engagements?filter=missing_contractor'),
    jsonb_build_object('number', 5, 'key', 'internal_supervisors', 'titleEn', 'Internal supervisors', 'titleAr', 'المشرفون الداخليون',
      'detailEn', case when v_supervisor_gaps = 0 then 'Every supervised engagement has a supervisor' else v_supervisor_gaps || ' engagements have no supervisor' end,
      'detailAr', case when v_supervisor_gaps = 0 then 'كل ارتباط مشرف عليه له مشرف' else v_supervisor_gaps || ' ارتباط بدون مشرف' end,
      'status', case when v_supervisor_gaps = 0 then 'complete' else 'action_needed' end,
      'ctaEn', 'Assign supervisors', 'ctaAr', 'تعيين المشرفين', 'route', '/company/engagements?filter=missing_supervisor'),
    jsonb_build_object('number', 6, 'key', 'forms_library', 'titleEn', 'Forms library', 'titleAr', 'مكتبة النماذج',
      'detailEn', case when v_forms_published > 0 and v_forms_draft = 0 then 'Published forms ready'
                       when v_forms_published = 0 then 'No published form yet'
                       else v_forms_draft || ' drafts in progress' end,
      'detailAr', case when v_forms_published > 0 and v_forms_draft = 0 then 'النماذج المنشورة جاهزة'
                       when v_forms_published = 0 then 'لا يوجد نموذج منشور بعد'
                       else v_forms_draft || ' مسودة قيد العمل' end,
      'status', case when v_forms_published > 0 and v_forms_draft = 0 then 'complete' else 'in_progress' end,
      'ctaEn', 'Open forms', 'ctaAr', 'فتح النماذج', 'route', '/hse/forms'),
    jsonb_build_object('number', 7, 'key', 'invitations_access', 'titleEn', 'Invitations and access', 'titleAr', 'الدعوات والوصول',
      'detailEn', case when v_invites = 0 then 'No pending invitations' else v_invites || ' pending invitations' end,
      'detailAr', case when v_invites = 0 then 'لا توجد دعوات معلقة' else v_invites || ' دعوة معلقة' end,
      'status', case when v_invites = 0 then 'complete' else 'in_progress' end,
      'ctaEn', 'Manage invitations', 'ctaAr', 'إدارة الدعوات', 'route', '/company/access?tab=invitations')
  );

  select count(*) into v_completed from jsonb_array_elements(v_steps) s where s->>'status' = 'complete';

  with vis_inspections as materialized (select * from private.hse_visible_inspections(p_tenant)),
       vis_findings as materialized (select * from private.hse_visible_findings(p_tenant)),
       vis_actions as materialized (select a.id from private.hse_visible_actions(p_tenant) a)
  select jsonb_build_object(
    'asOfDate', (now() at time zone (select timezone from core.tenants where id = p_tenant))::date,
    'readiness', jsonb_build_object(
      'steps', v_steps,
      'completedCount', v_completed,
      'totalCount', 7,
      'percentage', round(100.0 * v_completed / 7)),
    'siteRollups', coalesce((
      select jsonb_agg(jsonb_build_object(
        'siteId', s.id, 'code', s.code, 'name', s.name,
        'orgUnitLinkCount', (select count(*) from core.site_org_units l where l.site_id = s.id),
        'peopleCount', (select count(*) from hse.people p where p.primary_site_id = s.id),
        'supervisorCoveragePct', (
          select case when count(*) = 0 then 100
                      else round(100.0 * count(*) filter (where e.internal_supervisor_id is not null) / count(*)) end
            from hse.person_engagements e where e.site_id = s.id and e.status = 'active'),
        'openFindingsCount', (select count(*) from vis_findings f where f.site_id = s.id and f.status = 'open'),
        'cohortInspectionsTotal', (select count(*) from vis_inspections i where i.site_id = s.id and i.in_current_cohort),
        'cohortInspectionsCompleted', (select count(*) from vis_inspections i where i.site_id = s.id and i.in_current_cohort and i.status in ('completed','submitted','approved')),
        'inspectionCompletionPct', (
          select case when count(*) = 0 then 0
                      else round(100.0 * count(*) filter (where i.status in ('completed','submitted','approved')) / count(*)) end
            from vis_inspections i where i.site_id = s.id and i.in_current_cohort))
        order by s.code)
      from core.sites s where s.tenant_id = p_tenant and s.id = any (v_scope)), '[]'::jsonb),
    'entitlements', coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', e.id, 'moduleKey', e.module_key, 'state', e.state,
        'durationDays', e.duration_days, 'grantedDate', e.granted_date, 'expiresDate', e.expires_date)
        order by e.module_key)
      from core.tenant_entitlements e where e.tenant_id = p_tenant), '[]'::jsonb),
    'activity', coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', a.id, 'timestamp', a.created_at,
        'actorName', p.display_name,
        'actorInitials', case when p.display_name is null then null
                              else upper(left(split_part(btrim(p.display_name), ' ', 1), 1)
                                    || coalesce(left(nullif(split_part(btrim(p.display_name), ' ', 2), ''), 1), '')) end,
        'actorRole', p.member_role,
        'category', a.record_type,
        'summaryEn', coalesce(a.action_en, a.action_key),
        'summaryAr', coalesce(a.action_ar, a.action_en, a.action_key),
        'targetRoute', case a.record_type when 'inspection' then '/hse/inspections/' || a.record_id
                                          when 'finding' then '/hse/findings/' || a.record_id
                                          when 'action' then '/hse/actions/' || a.record_id
                                          else '/company/home' end,
        'recordCode', null)
        order by a.created_at desc)
      from (select * from audit.events ev
             where ev.tenant_id = p_tenant
               and (v_audit_read
                    or ev.actor_user_id = auth.uid()
                    or coalesce(ev.actor_person_id, ev.actor_membership_id) = v_me
                    or ev.record_id in (select id from vis_inspections union all select id from vis_findings union all select id from vis_actions))
             order by ev.created_at desc limit 10) a
      left join lateral (
        select m.display_name, m.member_role
          from iam.memberships m
         where m.tenant_id = a.tenant_id
           and (m.id = coalesce(a.actor_person_id, a.actor_membership_id) or m.user_id = a.actor_user_id)
         order by (m.id = coalesce(a.actor_person_id, a.actor_membership_id)) desc nulls last
         limit 1) p on true), '[]'::jsonb)
  ) into v_out;
  return v_out;
end $function$;

CREATE OR REPLACE FUNCTION api.report_findings(p_tenant_id uuid, p_site_id uuid DEFAULT NULL::uuid, p_from timestamp with time zone DEFAULT NULL::timestamp with time zone, p_to timestamp with time zone DEFAULT NULL::timestamp with time zone)
 RETURNS TABLE(id uuid, site text, title text, answer text, priority text, status text, raised_at timestamp with time zone, inspection_title text)
 LANGUAGE plpgsql
 STABLE
 SET search_path TO ''
AS $function$
#variable_conflict use_column
declare v_sites uuid[];
begin
  -- Refuses before the first row is read, and returns the sites the caller's report permission reaches.
  v_sites := private.hse_report_sites(p_tenant_id);
  return query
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
     and f.site_id = any (v_sites)
     and (p_site_id is null or f.site_id = p_site_id)
     and (p_from is null or f.created_at >= p_from)
     and (p_to is null or f.created_at <= p_to)
   order by f.created_at desc, f.id;
end $function$;

CREATE OR REPLACE FUNCTION api.report_actions(p_tenant_id uuid, p_site_id uuid DEFAULT NULL::uuid, p_from timestamp with time zone DEFAULT NULL::timestamp with time zone, p_to timestamp with time zone DEFAULT NULL::timestamp with time zone)
 RETURNS TABLE(id uuid, site text, title text, owner_name text, priority text, status text, due_at timestamp with time zone, overdue boolean, opened_at timestamp with time zone, last_moved_at timestamp with time zone)
 LANGUAGE plpgsql
 STABLE
 SET search_path TO ''
AS $function$
#variable_conflict use_column
declare v_sites uuid[];
begin
  -- Refuses before the first row is read, and returns the sites the caller's report permission reaches.
  v_sites := private.hse_report_sites(p_tenant_id);
  return query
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
     and a.site_id = any (v_sites)
     and (p_site_id is null or a.site_id = p_site_id)
     and (p_from is null or a.created_at >= p_from)
     and (p_to is null or a.created_at <= p_to)
   order by a.created_at desc, a.id;
end $function$;

-- SEC-06 scope-aware route authorization: accepts optional p_site_id and allows unfiltered
-- reads on multi-site HSE read surfaces (hse.reports.read, hse.dashboard.read) when the caller
-- holds at least one authorized site, while preserving all company-level and platform rules.
drop function api.route_authorize(uuid, uuid, text, text);

create or replace function api.route_authorize(
  p_tenant uuid,
  p_membership uuid,
  p_capability text,
  p_action text default 'read',
  p_site_id uuid default null
) returns table (allowed boolean, reason_key text)
language plpgsql stable security definer set search_path = '' as $function$
declare
  v_org_unit_id uuid;
  v_site_exists boolean;
  v_ep_allowed boolean;
  v_ep_reason text;
  v_rule_denial boolean;
  v_role_allowed boolean;
begin
  if p_site_id is not null then
    select s.org_unit_id, true into v_org_unit_id, v_site_exists
      from core.sites s
     where s.tenant_id = p_tenant and s.id = p_site_id;
    if v_site_exists is not true then
      return query select false, 'site_not_in_tenant'::text;
      return;
    end if;

    select e.allowed, e.reason_key into v_ep_allowed, v_ep_reason
      from api.effective_permission(p_membership, p_tenant, p_capability, 'site', p_site_id) e
     limit 1;
    v_rule_denial := v_ep_reason = any (array['expired', 'task_deny_overrides_broader_allow', 'explicit_deny']);
    if v_rule_denial then
      return query select false, v_ep_reason;
      return;
    end if;

    v_role_allowed := api.authorize(p_tenant, p_capability, p_action, p_site_id, v_org_unit_id, null, null);
    if not v_role_allowed
       and p_membership is not null
       and p_membership = private.current_membership_id(p_tenant)
       and p_capability like 'hse.%'
       and p_action in ('read', 'write') then
      v_role_allowed := private.can_access_hse(p_tenant, p_capability, p_site_id, p_action = 'write', null, null);
    end if;
    return query select v_role_allowed,
      case when v_role_allowed then
        case when v_ep_allowed then coalesce(v_ep_reason, 'allowed') else 'allowed' end
      else 'inherited_deny' end;
    return;
  end if;

  select e.allowed, e.reason_key into v_ep_allowed, v_ep_reason
    from api.effective_permission(p_membership, p_tenant, p_capability, 'company', null) e
   limit 1;

  v_rule_denial := v_ep_reason = any (array['expired', 'task_deny_overrides_broader_allow', 'explicit_deny']);

  if v_ep_allowed then
    return query select true, coalesce(v_ep_reason, 'allowed');
    return;
  end if;
  if v_rule_denial then
    return query select false, v_ep_reason;
    return;
  end if;

  v_role_allowed := api.authorize(p_tenant, p_capability, p_action, null, null, null, null);
  if v_role_allowed then
    return query select true, 'allowed'::text;
    return;
  end if;

  if p_action = 'read'
     and p_capability in ('hse.reports.read', 'hse.dashboard.read')
     and p_membership is not null
     and p_membership = private.current_membership_id(p_tenant)
     and cardinality(private.hse_sites_allowed(p_tenant, array[p_capability])) > 0 then
    return query select true, 'site_scoped_allow'::text;
    return;
  end if;

  return query select false, 'inherited_deny'::text;
end $function$;

revoke all on function api.route_authorize(uuid, uuid, text, text, uuid) from public, anon, service_role;
grant execute on function api.route_authorize(uuid, uuid, text, text, uuid) to authenticated;

-- SEC-06 scope-aware capability envelope: surfaces site-scoped hse.reports.read and hse.dashboard.read
-- grants on the tenant-wide envelope with scope_type='site' and comma-separated authorized site UUIDs,
-- and respects site org_unit / global HSE roles when p_site_id is supplied.
create or replace function api.my_capabilities(
  p_tenant uuid,
  p_site_id uuid default null,
  p_org_unit_id uuid default null,
  p_task_kind text default null,
  p_task_id uuid default null
)
returns table (
  capability_key text,
  effective text,
  reason_key text,
  scope_type text,
  scope_detail text,
  explicit_deny_reason text,
  can_read boolean,
  can_write boolean
)
language plpgsql
stable
security definer
set search_path = ''
as $fn$
declare
  v_membership uuid;
  v_role text;
  v_site_exists boolean := true;
  v_eff_org_unit_id uuid := p_org_unit_id;
begin
  if p_tenant is null then
    raise exception 'validation_failed' using errcode = '22023', detail = 'p_tenant is required';
  end if;

  select m.id, m.member_role into v_membership, v_role
    from iam.memberships m
    join core.tenants t on t.id = m.tenant_id
   where m.tenant_id = p_tenant
     and m.user_id = auth.uid()
     and m.status = 'active'
     and t.status = 'active'
   limit 1;

  if v_membership is null then
    if private.is_platform_operator()
       and private.platform_owner_session_active(auth.uid(), p_tenant)
       and exists (select 1 from core.tenants t where t.id = p_tenant and t.status = 'active') then
      return query
      select k.permission_key,
             case when private.platform_owner_holds_module(p_tenant, k.module_key) then 'allowed' else 'denied' end,
             case when private.platform_owner_holds_module(p_tenant, k.module_key) then 'platform_owner_read' else 'module_not_entitled' end,
             'tenant'::text,
             null::text,
             null::text,
             private.platform_owner_holds_module(p_tenant, k.module_key),
             false
        from iam.permission_catalog k
       where k.enabled
         and k.permission_key not like 'platform.%'
       order by k.module_key, k.permission_key;
      return;
    end if;
    raise exception 'capability_denied' using errcode = '42501';
  end if;

  if p_site_id is not null then
    select s.org_unit_id, true into v_eff_org_unit_id, v_site_exists
      from core.sites s
     where s.tenant_id = p_tenant and s.id = p_site_id;
    v_site_exists := coalesce(v_site_exists, false);
    v_eff_org_unit_id := coalesce(p_org_unit_id, v_eff_org_unit_id);
  end if;

  return query
  select k.permission_key,
         case when d.can_read or d.can_write or cardinality(s_sites.sites) > 0 then 'allowed'
              when e.expired then 'expired'
              else 'denied' end as effective,
         case
           when d.can_read or d.can_write then
             case
               when v_role = 'company_superadmin' then 'superadmin'
               when a.allowed then 'explicit_allow'
               when k.permission_key = 'core.workspace.access' and v_role in ('company_admin','company_superadmin') then 'admin_inherent'
               when p.profiled then 'permission_profile'
               else 'inherited_role'
             end
           when cardinality(s_sites.sites) > 0 then 'site_scoped_allow'
           when n.denied then 'explicit_deny'
           when e.expired then 'expired'
           when not private.has_member_module_entitlement(p_tenant, v_membership, k.module_key) then 'module_not_entitled'
           else 'no_grant'
         end as reason_key,
         case
           when cardinality(s_sites.sites) > 0 then 'site'
           when p_site_id is not null then 'site'
           when p_org_unit_id is not null then 'org_unit'
           when p_task_id is not null then 'assigned_task'
           else 'tenant'
         end as scope_type,
         case
           when cardinality(s_sites.sites) > 0 then array_to_string(s_sites.sites, ',')
           when p_site_id is not null then p_site_id::text
           when p_org_unit_id is not null then p_org_unit_id::text
           when p_task_id is not null then coalesce(p_task_kind,'task')||':'||p_task_id::text
           else null
         end as scope_detail,
         n.reason as explicit_deny_reason,
         (d.can_read or cardinality(s_sites.sites) > 0) as can_read,
         d.can_write
    from iam.permission_catalog k
    cross join lateral (
      select
        case
          when not v_site_exists then false
          else private.phase1_permission_allowed(p_tenant, k.permission_key, p_site_id, v_eff_org_unit_id, false, p_task_kind, p_task_id)
               or (p_site_id is not null and p_org_unit_id is null and k.permission_key like 'hse.%'
                   and private.can_access_hse(p_tenant, k.permission_key, p_site_id, false, p_task_kind, p_task_id))
        end as can_read,
        case
          when not v_site_exists then false
          else private.phase1_permission_allowed(p_tenant, k.permission_key, p_site_id, v_eff_org_unit_id, true, p_task_kind, p_task_id)
               or (p_site_id is not null and p_org_unit_id is null and k.permission_key like 'hse.%'
                   and private.can_access_hse(p_tenant, k.permission_key, p_site_id, true, p_task_kind, p_task_id))
        end as can_write
    ) d
    cross join lateral (
      select case
               when p_site_id is null and p_org_unit_id is null and p_task_id is null
                    and not (d.can_read or d.can_write)
                    and k.permission_key in ('hse.reports.read', 'hse.dashboard.read')
               then private.hse_sites_allowed(p_tenant, array[k.permission_key])
               else '{}'::uuid[]
             end as sites
    ) s_sites
    left join lateral (
      select true as allowed from iam.member_permission_decisions x
       where x.tenant_id = p_tenant and x.membership_id = v_membership and x.permission_key = k.permission_key
         and x.decision = 'allow' and x.status = 'active'
         and x.starts_at <= now() and (x.ends_at is null or now() < x.ends_at)
         and (case when true then x.can_write else x.can_read or x.can_write end)
       limit 1
    ) a on true
    left join lateral (
      select true as denied, x.reason from iam.member_permission_decisions x
       where x.tenant_id = p_tenant and x.membership_id = v_membership and x.permission_key = k.permission_key
         and x.decision = 'deny' and x.status = 'active'
         and x.starts_at <= now() and (x.ends_at is null or now() < x.ends_at)
       order by x.created_at desc limit 1
    ) n on true
    left join lateral (
      select true as profiled from iam.membership_permission_profiles mp
        join iam.permission_profile_versions pv on pv.tenant_id = mp.tenant_id and pv.id = mp.profile_version_id
        join iam.permission_profile_permissions pp on pp.tenant_id = mp.tenant_id and pp.profile_version_id = pv.id
       where mp.tenant_id = p_tenant and mp.membership_id = v_membership and mp.is_current
         and pp.permission_key = k.permission_key
       limit 1
    ) p on true
    left join lateral (
      select true as expired from iam.member_permission_decisions x
       where x.tenant_id = p_tenant and x.membership_id = v_membership and x.permission_key = k.permission_key
         and x.decision = 'allow'
         and (x.status <> 'active' or (x.ends_at is not null and x.ends_at <= now()))
       limit 1
    ) e on true
   where k.enabled
   order by k.module_key, k.permission_key;
end
$fn$;

commit;

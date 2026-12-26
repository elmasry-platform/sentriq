-- Two display-copy gaps the audit found.
--
-- 1. The intervention queue sent a formatted sentence ("Overdue 3d", "Due in
--    2d") that the backend had to parse back into a date and a bucket. It now
--    sends dueDate and daysUntilDue, both resolved against the same asOfDate the
--    rest of the dashboard uses, and the sentence is gone.
-- 2. The Company Home activity feed used the English action text as the person's
--    name and took the first two letters of it as initials. audit.events already
--    carries the actor, so the feed now returns the actor's display name, its
--    initials and the actor's role. A row with no resolvable person keeps a null
--    name rather than borrowing the action text; the feed still has summaryEn and
--    summaryAr for what happened.
begin;

create or replace function api.hse_dashboard_overview(p_tenant uuid, p_site uuid default null)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
declare v jsonb; v_cohort_total int; v_cohort_done int; v_as_of date;
begin
  perform api.assert_tenant_id(p_tenant);
  v_as_of := (now() at time zone coalesce((select timezone from core.tenants where id = p_tenant), 'UTC'))::date;

  select count(*), count(*) filter (where status in ('completed','submitted','approved'))
    into v_cohort_total, v_cohort_done
    from hse.inspections
   where tenant_id = p_tenant and in_current_cohort
     and (p_site is null or site_id = p_site);

  v := jsonb_build_object(
    'asOfDate', v_as_of,
    'inspections', jsonb_build_object(
      'total', (select count(*) from hse.inspections where tenant_id = p_tenant and (p_site is null or site_id = p_site)),
      'completed', (select count(*) from hse.inspections where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status in ('completed','submitted','approved')),
      'inProgress', (select count(*) from hse.inspections where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status in ('in_progress','draft')),
      'queued', (select count(*) from hse.inspections where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'queued'),
      'cohortCompleted', v_cohort_done,
      'cohortTotal', v_cohort_total,
      'cohortCompletionPct', case when v_cohort_total = 0 then 0 else round(100.0 * v_cohort_done / v_cohort_total) end,
      'overallCompletionPct', (
        select case when count(*) = 0 then 0
                    else round(100.0 * count(*) filter (where status in ('completed','submitted','approved')) / count(*)) end
          from hse.inspections where tenant_id = p_tenant and (p_site is null or site_id = p_site)),
      'targetPct', 90,
      'deltaFromTarget', (case when v_cohort_total = 0 then 0 else round(100.0 * v_cohort_done / v_cohort_total) end) - 90),
    'findings', jsonb_build_object(
      'total', (select count(*) from hse.findings where tenant_id = p_tenant and (p_site is null or site_id = p_site)),
      'open', (select count(*) from hse.findings where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'open'),
      'underReview', (select count(*) from hse.findings where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status in ('under_review','action_created')),
      'closed', (select count(*) from hse.findings where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status in ('closed','resolved')),
      'criticalOpen', (select count(*) from hse.findings where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'open' and severity = 'critical')),
    'actions', jsonb_build_object(
      'total', (select count(*) from hse.corrective_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site)),
      'open', (select count(*) from hse.corrective_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'open'),
      'inProgress', (select count(*) from hse.corrective_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'in_progress'),
      'closureRequested', (select count(*) from hse.corrective_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'closure_requested'),
      'closed', (select count(*) from hse.corrective_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'closed'),
      'active', (select count(*) from hse.corrective_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status <> 'closed'),
      'overdue', (select count(*) from hse.corrective_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status <> 'closed' and due_date < current_date),
      'oldestOverdueDays', coalesce((select max(current_date - due_date) from hse.corrective_actions
                                      where tenant_id = p_tenant and (p_site is null or site_id = p_site)
                                        and status <> 'closed' and due_date < current_date), 0),
      'closedPct', (select case when count(*) = 0 then 0 else round(100.0 * count(*) filter (where status = 'closed') / count(*)) end
                      from hse.corrective_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site))),
    'pipeline', jsonb_build_object('stages', jsonb_build_array(
      jsonb_build_object('key', 'inspection', 'count', (select count(*) from hse.inspections where tenant_id = p_tenant and (p_site is null or site_id = p_site))),
      jsonb_build_object('key', 'finding', 'count', (select count(*) from hse.findings where tenant_id = p_tenant and (p_site is null or site_id = p_site))),
      jsonb_build_object('key', 'action', 'count', (select count(*) from hse.corrective_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site))),
      jsonb_build_object('key', 'closure_request', 'count', (select count(*) from hse.corrective_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'closure_requested')),
      jsonb_build_object('key', 'verified_closed', 'count', (select count(*) from hse.corrective_actions where tenant_id = p_tenant and (p_site is null or site_id = p_site) and status = 'closed')))),
    'interventionQueue', coalesce((
      select jsonb_agg(q) from (
        select jsonb_build_object('type', 'action', 'code', a.code, 'title', a.title,
                                  'siteId', a.site_id, 'priority', a.priority,
                                  'dueDate', a.due_date,
                                  'daysUntilDue', a.due_date - v_as_of,
                                  'route', '/hse/actions/' || a.id) as q
          from hse.corrective_actions a
         where a.tenant_id = p_tenant and (p_site is null or a.site_id = p_site) and a.status <> 'closed'
         order by a.due_date asc limit 5) t), '[]'::jsonb),
    'charts', jsonb_build_object(
      'raisedVsClosed', coalesce((
        select jsonb_agg(jsonb_build_object('weekStart', w.week_start, 'raised', w.raised, 'closed', w.closed) order by w.week_start)
          from (select date_trunc('week', f.created_at)::date as week_start,
                       count(*) as raised,
                       count(*) filter (where f.status in ('closed','resolved')) as closed
                  from hse.findings f
                 where f.tenant_id = p_tenant and (p_site is null or f.site_id = p_site)
                   and f.created_at >= now() - interval '8 weeks'
                 group by 1) w), '[]'::jsonb),
      'completionBySite', coalesce((
        select jsonb_agg(jsonb_build_object('siteId', s.id, 'name', s.name, 'pct', s.pct, 'belowTarget', s.pct < 90) order by s.name)
          from (select s.id, s.name,
                       case when count(i.id) = 0 then 0
                            else round(100.0 * count(i.id) filter (where i.status in ('completed','submitted','approved')) / count(i.id)) end as pct
                  from core.sites s
                  left join hse.inspections i on i.site_id = s.id and i.in_current_cohort
                 where s.tenant_id = p_tenant and (p_site is null or s.id = p_site)
                 group by s.id, s.name) s), '[]'::jsonb))
  );
  return v;
end $$;

create or replace function api.hse_dashboard_company_home(p_tenant uuid)
returns jsonb language plpgsql stable security definer set search_path = public, pg_temp as $$
declare
  v_sites int; v_units int; v_links int; v_forms_draft int; v_forms_published int;
  v_invites int; v_complete boolean;
  v_contractor_gaps int; v_supervisor_gaps int;
  v_steps jsonb; v_completed int;
  v_out jsonb;
begin
  perform api.assert_tenant_id(p_tenant);

  select count(*) into v_sites from core.sites where tenant_id = p_tenant;
  select count(*) into v_units from core.org_units where tenant_id = p_tenant;
  select count(*) into v_links from core.site_org_units where tenant_id = p_tenant;
  select count(*) filter (where status = 'draft'), count(*) filter (where status in ('published','approved'))
    into v_forms_draft, v_forms_published
    from hse.form_templates where tenant_id = p_tenant;
  select count(*) into v_invites from iam.invitations
   where tenant_id = p_tenant and accepted_at is null and revoked_at is null;
  select coalesce(profile_complete, false) into v_complete from core.tenants where id = p_tenant;

  select count(*) into v_contractor_gaps from hse.person_engagements
   where tenant_id = p_tenant and status = 'active'
     and engagement_type = 'contractor_worker'
     and (contractor_company is null or length(btrim(contractor_company)) = 0
          or needs_contractor_remediation);
  select count(*) into v_supervisor_gaps from hse.person_engagements
   where tenant_id = p_tenant and status = 'active'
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

  v_out := jsonb_build_object(
    'asOfDate', (now() at time zone coalesce((select timezone from core.tenants where id = p_tenant), 'UTC'))::date,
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
        'openFindingsCount', (select count(*) from hse.findings f where f.site_id = s.id and f.status = 'open'),
        'cohortInspectionsTotal', (select count(*) from hse.inspections i where i.site_id = s.id and i.in_current_cohort),
        'cohortInspectionsCompleted', (select count(*) from hse.inspections i where i.site_id = s.id and i.in_current_cohort and i.status in ('completed','submitted','approved')),
        'inspectionCompletionPct', (
          select case when count(*) = 0 then 0
                      else round(100.0 * count(*) filter (where i.status in ('completed','submitted','approved')) / count(*)) end
            from hse.inspections i where i.site_id = s.id and i.in_current_cohort))
        order by s.code)
      from core.sites s where s.tenant_id = p_tenant), '[]'::jsonb),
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
      from (select * from audit.events where tenant_id = p_tenant order by created_at desc limit 10) a
      left join lateral (
        select m.display_name, m.member_role
          from iam.memberships m
         where m.tenant_id = a.tenant_id
           and (m.id = coalesce(a.actor_person_id, a.actor_membership_id) or m.user_id = a.actor_user_id)
         order by (m.id = coalesce(a.actor_person_id, a.actor_membership_id)) desc nulls last
         limit 1) p on true), '[]'::jsonb)
  );
  return v_out;
end $$;

revoke all on function api.hse_dashboard_overview(uuid, uuid) from public;
revoke all on function api.hse_dashboard_company_home(uuid) from public;
grant execute on function api.hse_dashboard_overview(uuid, uuid) to authenticated;
grant execute on function api.hse_dashboard_company_home(uuid) to authenticated;

commit;

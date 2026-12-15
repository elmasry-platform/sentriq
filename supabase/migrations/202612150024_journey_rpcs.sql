-- The journey RPCs: form copy and publish, inspection start, save and submit,
-- finding status, and corrective action creation.
--
-- Submit is the one that matters. It runs in one transaction, stores the
-- responses, completes the inspection, derives one finding per flagged
-- response with the full traceability chain and the site lead as owner, writes
-- the derived ids back and appends the audit rows. A failure anywhere leaves
-- nothing behind.
begin;

create or replace function api.hse_form_from_template(
  p_tenant uuid, p_template uuid, p_title_en text, p_title_ar text
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare t hse.public_form_templates%rowtype; v_id uuid; v_code text; v_seq int;
begin
  if not private.journey_can(p_tenant, 'hse.forms.manage') then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  select * into t from hse.public_form_templates where id = p_template and is_active;
  if not found then raise exception 'template_not_found' using errcode='P0002'; end if;

  select coalesce(count(*),0) + 1 into v_seq from hse.form_templates where tenant_id = p_tenant;
  v_code := 'FRM-' || lpad(v_seq::text, 3, '0');
  while exists (select 1 from hse.form_templates where tenant_id = p_tenant and code = v_code) loop
    v_seq := v_seq + 1;
    v_code := 'FRM-' || lpad(v_seq::text, 3, '0');
  end loop;

  insert into hse.form_templates(tenant_id, title, category, status, revision, definition,
                                 owner_membership_id, created_by, code, source_template_id,
                                 summary_en, summary_ar, owner_name, languages)
  values (p_tenant,
          jsonb_build_object('en', coalesce(p_title_en, t.title_en || ' (Company Copy)'),
                             'ar', coalesce(p_title_ar, t.title_ar || ' (نسخة الشركة)')),
          t.category, 'draft', 1,
          jsonb_build_object('sections', t.sections),
          (select id from iam.memberships where tenant_id = p_tenant and user_id = auth.uid() and status='active' limit 1),
          auth.uid(), v_code, t.id, t.summary_en, t.summary_ar,
          (select display_name from iam.memberships where tenant_id = p_tenant and user_id = auth.uid() limit 1),
          array['en','ar'])
  returning id into v_id;

  return jsonb_build_object('id', v_id, 'code', v_code, 'revision', 1, 'status', 'draft');
end $$;

create or replace function api.hse_form_publish(p_form uuid, p_revision integer)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare f hse.form_templates%rowtype; v_version int; v_at timestamptz := now();
begin
  select * into f from hse.form_templates where id = p_form for update;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  if not private.journey_can(f.tenant_id, 'hse.forms.approve') then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if p_revision is not null and p_revision <> f.revision then
    raise exception 'stale_revision' using errcode='40001';
  end if;
  if f.status in ('published','approved') then
    raise exception 'already_published' using errcode='22023';
  end if;

  perform private.validate_form_definition(f.title, f.languages, f.definition);

  select coalesce(max(version),0) + 1 into v_version from hse.form_versions where template_id = f.id;

  insert into hse.form_versions(tenant_id, template_id, version, snapshot, published_by, published_at, change_note)
  values (f.tenant_id, f.id, v_version, f.definition, auth.uid(), v_at, f.change_note);

  update hse.form_templates set status = 'published', updated_at = v_at where id = f.id;

  insert into audit.events(tenant_id, actor_user_id, action_key, action_en, action_ar, record_type, record_id, scope_kind)
  values (f.tenant_id, auth.uid(), 'hse.form.publish',
          'Form ' || f.code || ' published revision ' || v_version,
          'تم نشر النموذج ' || f.code || ' الإصدار ' || v_version,
          'form', f.id, 'tenant');

  return jsonb_build_object('version', v_version, 'publishedAt', v_at);
end $$;

create or replace function api.hse_inspection_start(
  p_tenant uuid, p_form uuid, p_site uuid, p_facility_area text, p_inspector uuid, p_title_en text default null
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare f hse.form_templates%rowtype; s core.sites%rowtype; v_id uuid; v_code text; v_seq int; v_resp jsonb;
begin
  if not private.journey_can(p_tenant, 'hse.inspections.create', p_site) then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  select * into f from hse.form_templates where id = p_form and tenant_id = p_tenant;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  if f.status not in ('published','approved') then
    raise exception 'form_not_published' using errcode='22023';
  end if;
  select * into s from core.sites where id = p_site and tenant_id = p_tenant;
  if not found then raise exception 'site_not_in_tenant' using errcode='22023'; end if;

  perform pg_advisory_xact_lock(hashtext('hse.inspection.' || p_tenant::text));
  select coalesce(count(*),0) + 101 into v_seq from hse.inspections where tenant_id = p_tenant;
  v_code := 'INS-' || to_char(current_date,'YYYY') || '-' || lpad(v_seq::text, 3, '0');

  v_resp := coalesce((
    select jsonb_agg(jsonb_build_object(
      'questionId', q->>'id', 'questionCode', q->>'code',
      'sectionTitleEn', sec->>'titleEn', 'sectionTitleAr', sec->>'titleAr',
      'promptEn', q->>'promptEn', 'promptAr', q->>'promptAr',
      'value', '', 'flagged', false, 'flagNote', null,
      'suggestedSeverity', coalesce(q->>'defaultFindingSeverity','medium'),
      'evidence', '[]'::jsonb) order by si.ord, qi.ord)
      from jsonb_array_elements(coalesce(f.definition->'sections', '[]'::jsonb)) with ordinality si(sec, ord)
      cross join lateral jsonb_array_elements(coalesce(sec->'questions','[]'::jsonb)) with ordinality qi(q, ord)), '[]'::jsonb);

  insert into hse.inspections(tenant_id, site_id, template_id, form_version_id, title, inspector_membership_id,
                              status, code, form_code, form_title_en, form_title_ar, form_revision,
                              facility_area, inspector_name, title_ar, in_current_cohort,
                              scheduled_date, responses)
  values (p_tenant, p_site, p_form,
          coalesce((select id from hse.form_versions where template_id = p_form order by version desc limit 1), p_form),
          coalesce(p_title_en, f.title->>'en', 'Inspection'), p_inspector, 'draft', v_code,
          f.code, f.title->>'en', f.title->>'ar', f.revision,
          coalesce(p_facility_area, s.location), 
          (select display_name from iam.memberships where id = p_inspector),
          coalesce(p_title_en, f.title->>'ar', 'تفتيش'), true, current_date, v_resp)
  returning id into v_id;

  -- The existing insert guard only allows a new inspection to start as draft
  -- or submitted, so the row is created as draft and moved to the journey's
  -- in_progress in the same transaction.
  update hse.inspections set status = 'in_progress', revision = revision + 1 where id = v_id;

  return jsonb_build_object('id', v_id, 'code', v_code, 'status', 'in_progress', 'responses', v_resp);
end $$;

create or replace function api.hse_inspection_save_responses(p_inspection uuid, p_responses jsonb, p_revision integer)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare i hse.inspections%rowtype;
begin
  select * into i from hse.inspections where id = p_inspection for update;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  if not private.journey_can(i.tenant_id, 'hse.inspections.create', i.site_id) then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if i.status not in ('in_progress','draft') then
    raise exception 'inspection_not_in_progress' using errcode='22023';
  end if;
  if p_revision is not null and p_revision <> i.revision then
    raise exception 'stale_revision' using errcode='40001';
  end if;
  if exists (select 1 from jsonb_array_elements(p_responses) r
              where not exists (select 1 from jsonb_array_elements(i.responses) q
                                 where q->>'questionId' = r->>'questionId')) then
    raise exception 'unknown_question' using errcode='22023';
  end if;
  update hse.inspections
     set responses = p_responses, answers = p_responses, revision = i.revision + 1, updated_at = now()
   where id = i.id;
  return jsonb_build_object('savedAt', now(),
                            'answeredCount', (select count(*) from jsonb_array_elements(p_responses) r where coalesce(r->>'value','') <> ''),
                            'totalCount', jsonb_array_length(p_responses));
end $$;

create or replace function api.hse_inspection_submit(p_inspection uuid, p_responses jsonb, p_revision integer)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare
  i hse.inspections%rowtype;
  v_r jsonb; v_findings uuid[] := '{}'; v_codes text[] := '{}';
  v_seq int; v_code text; v_owner uuid; v_owner_name text; v_fid uuid;
begin
  select * into i from hse.inspections where id = p_inspection for update;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  if not private.journey_can(i.tenant_id, 'hse.inspections.create', i.site_id) then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if i.status in ('completed','submitted','approved') then
    raise exception 'already_submitted' using errcode='22023';
  end if;
  if p_revision is not null and p_revision <> i.revision then
    raise exception 'stale_revision' using errcode='40001';
  end if;

  update hse.inspections
     set responses = coalesce(p_responses, responses), answers = coalesce(p_responses, responses),
         status = 'completed', completed_date = current_date, submitted_at = now(),
         revision = i.revision + 1, updated_at = now()
   where id = i.id;

  -- Owner is the site lead, falling back to the acting inspector (DECISION-4).
  select site_lead_name into v_owner_name from core.sites where id = i.site_id;
  v_owner := coalesce((select id from iam.memberships
                        where tenant_id = i.tenant_id
                          and display_name = v_owner_name and status = 'active' limit 1),
                      i.inspector_membership_id);
  if v_owner_name is null then
    select display_name into v_owner_name from iam.memberships where id = v_owner;
  end if;

  for v_r in
    select value from jsonb_array_elements(coalesce(p_responses, i.responses)) e
     where coalesce((e->>'flagged')::boolean, false)
  loop
    perform pg_advisory_xact_lock(hashtext('hse.finding.' || i.tenant_id::text));
    select coalesce(count(*),0) + 201 into v_seq from hse.findings where tenant_id = i.tenant_id;
    v_code := 'FND-' || lpad(v_seq::text, 3, '0');

    insert into hse.findings(tenant_id, site_id, inspection_id, question_id, title, title_ar, description,
                             description_ar, priority, severity, status, created_by, code, owner_id, owner_name,
                             raised_date, due_date, facility_area, source_inspection_code, source_form_revision,
                             source_section_en, source_section_ar, source_question_en, source_question_ar, source_answer)
    values (i.tenant_id, i.site_id, i.id, v_r->>'questionCode',
            coalesce(nullif(v_r->>'flagNote',''), 'Non-compliant response on ' || (v_r->>'questionCode') || ': ' || coalesce(v_r->>'promptEn','')),
            coalesce(nullif(v_r->>'flagNote',''), 'استجابة غير مطابقة على ' || (v_r->>'questionCode')),
            coalesce(nullif(v_r->>'flagNote',''), 'Derived automatically from flagged inspection answer (' || coalesce(v_r->>'value','') || ') during ' || i.code || '.'),
            coalesce(nullif(v_r->>'flagNote',''), 'مشتق تلقائياً من إجابة مفتشة موسومة أثناء ' || i.code || '.'),
            coalesce(v_r->>'suggestedSeverity','medium'), coalesce(v_r->>'suggestedSeverity','medium'),
            'open', auth.uid(), v_code, v_owner, v_owner_name,
            current_date, current_date + 7, i.facility_area, i.code, i.form_revision,
            v_r->>'sectionTitleEn', v_r->>'sectionTitleAr', v_r->>'promptEn', v_r->>'promptAr', v_r->>'value')
    returning id into v_fid;

    v_findings := v_findings || v_fid;
    v_codes := v_codes || v_code;

    insert into audit.events(tenant_id, actor_user_id, action_key, action_en, action_ar, record_type, record_id, scope_kind)
    values (i.tenant_id, auth.uid(), 'hse.finding.derived',
            'Finding ' || v_code || ' derived from ' || i.code,
            'تم اشتقاق الملاحظة ' || v_code || ' من ' || i.code, 'finding', v_fid, 'tenant');
  end loop;

  update hse.inspections set derived_finding_ids = v_findings where id = i.id;

  insert into audit.events(tenant_id, actor_user_id, action_key, action_en, action_ar, record_type, record_id, scope_kind)
  values (i.tenant_id, auth.uid(), 'hse.inspection.submit',
          'Inspection ' || i.code || ' submitted', 'تم إرسال التفتيش ' || i.code, 'inspection', i.id, 'tenant');

  return jsonb_build_object('status', 'completed', 'findingIds', to_jsonb(v_findings), 'codes', to_jsonb(v_codes));
end $$;

create or replace function api.hse_finding_set_status(p_finding uuid, p_status text, p_note text, p_revision integer default null)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare f hse.findings%rowtype;
begin
  select * into f from hse.findings where id = p_finding for update;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  if not private.journey_can(f.tenant_id, 'hse.findings.manage', f.site_id) then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if p_status not in ('under_review','closed') then
    raise exception 'invalid_transition' using errcode='22023';
  end if;
  if not ((f.status = 'open' and p_status = 'under_review')
       or (f.status in ('under_review','action_created') and p_status = 'closed')
       or (f.status = 'open' and p_status = 'closed')) then
    raise exception 'invalid_transition' using errcode='22023';
  end if;
  update hse.findings
     set status = p_status,
         closed_date = case when p_status = 'closed' then current_date else closed_date end,
         updated_at = now()
   where id = f.id;
  insert into audit.events(tenant_id, actor_user_id, action_key, action_en, action_ar, record_type, record_id, note, scope_kind)
  values (f.tenant_id, auth.uid(), 'hse.finding.status.' || p_status,
          'Finding ' || f.code || ' moved to ' || replace(p_status,'_',' '),
          'الملاحظة ' || f.code || ' انتقلت إلى ' || p_status, 'finding', f.id, p_note, 'tenant');
  return jsonb_build_object('id', f.id, 'code', f.code, 'status', p_status);
end $$;

create or replace function api.hse_action_create(
  p_finding uuid, p_title_en text, p_title_ar text, p_scope_en text, p_priority text,
  p_assignee uuid, p_reviewer uuid, p_due_date date
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare f hse.findings%rowtype; v_id uuid; v_code text; v_seq int; a_name text; r_name text;
begin
  select * into f from hse.findings where id = p_finding for update;
  if not found then raise exception 'finding_not_found' using errcode='P0002'; end if;
  if not private.journey_can(f.tenant_id, 'hse.actions.manage', f.site_id) then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if p_assignee = p_reviewer then
    raise exception 'assignee_equals_reviewer' using errcode='22023';
  end if;
  if p_due_date is null or p_due_date < current_date then
    raise exception 'due_date_in_past' using errcode='22023';
  end if;
  if exists (select 1 from hse.corrective_actions
              where finding_id = p_finding and assignee_id = p_assignee and status <> 'closed') then
    raise exception 'duplicate_action' using errcode='23505';
  end if;

  perform pg_advisory_xact_lock(hashtext('hse.action.' || f.tenant_id::text));
  select coalesce(count(*),0) + 101 into v_seq from hse.corrective_actions where tenant_id = f.tenant_id;
  v_code := 'ACT-' || lpad(v_seq::text, 3, '0');

  select display_name into a_name from iam.memberships where id = p_assignee;
  select display_name into r_name from iam.memberships where id = p_reviewer;

  insert into hse.corrective_actions(tenant_id, site_id, finding_id, inspection_id, title, title_ar,
                                     description, scope_description_ar, priority, status, owner_membership_id,
                                     assignee_id, assignee_name, reviewer_id, reviewer_name, created_date,
                                     response_due_date, due_date, code, source_finding_code, source_inspection_code,
                                     facility_area, created_by)
  values (f.tenant_id, f.site_id, f.id, f.inspection_id, btrim(p_title_en), p_title_ar,
          p_scope_en, null, p_priority, 'open', p_assignee,
          p_assignee, a_name, p_reviewer, r_name, current_date,
          current_date, p_due_date, v_code, f.code, f.source_inspection_code,
          f.facility_area, auth.uid())
  returning id into v_id;

  update hse.findings set linked_action_ids = linked_action_ids || v_id, status = 'action_created'
   where id = f.id and status = 'open';

  insert into audit.events(tenant_id, actor_user_id, action_key, action_en, action_ar, record_type, record_id, scope_kind)
  values (f.tenant_id, auth.uid(), 'hse.action.create',
          'Corrective action ' || v_code || ' created from ' || f.code,
          'تم إنشاء الإجراء التصحيحي ' || v_code || ' من ' || f.code, 'action', v_id, 'tenant');

  return jsonb_build_object('id', v_id, 'code', v_code);
end $$;

revoke all on function api.hse_form_from_template(uuid,uuid,text,text) from public;
revoke all on function api.hse_form_publish(uuid,integer) from public;
revoke all on function api.hse_inspection_start(uuid,uuid,uuid,text,uuid,text) from public;
revoke all on function api.hse_inspection_save_responses(uuid,jsonb,integer) from public;
revoke all on function api.hse_inspection_submit(uuid,jsonb,integer) from public;
revoke all on function api.hse_finding_set_status(uuid,text,text,integer) from public;
revoke all on function api.hse_action_create(uuid,text,text,text,text,uuid,uuid,date) from public;
grant execute on function api.hse_form_from_template(uuid,uuid,text,text) to authenticated;
grant execute on function api.hse_form_publish(uuid,integer) to authenticated;
grant execute on function api.hse_inspection_start(uuid,uuid,uuid,text,uuid,text) to authenticated;
grant execute on function api.hse_inspection_save_responses(uuid,jsonb,integer) to authenticated;
grant execute on function api.hse_inspection_submit(uuid,jsonb,integer) to authenticated;
grant execute on function api.hse_finding_set_status(uuid,text,text,integer) to authenticated;
grant execute on function api.hse_action_create(uuid,text,text,text,text,uuid,uuid,date) to authenticated;

commit;

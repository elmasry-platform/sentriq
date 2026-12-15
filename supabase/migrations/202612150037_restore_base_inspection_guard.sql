-- The journey's inspection transitions, on top of the review chain the base owns.
--
-- Migration 011 had replaced private.guard_inspection_update with a simplified
-- body of my own, and 027 preserved that simplified body as its fallback, so the
-- base guard never ran: form evaluation, the review plan that decides which stage
-- a resubmission returns to, findings sync, inspection history and the review
-- stage rows were all lost, and the journey forced every submission back to
-- reviewer_1. This restores the base body verbatim as
-- private.guard_inspection_update_base (trigger variables turned into parameters,
-- nothing else changed) and keeps only the journey's two transitions in front of
-- it. Everything that is not one of those two transitions is the base's decision.
begin;

create or replace function private.guard_inspection_update_base(p_old hse.inspections, p_new hse.inspections)
returns hse.inspections
language plpgsql security definer set search_path = '' as $f$
declare v_is_inspector boolean; v_is_reviewer boolean; v_is_manager boolean; v_snap jsonb; v_chain text[]; v_pos int; v_plan jsonb; v_next text;
  v_ev jsonb; v_fq text[]; v_conf text[]; v_block jsonb := '[]'::jsonb; d jsonb;
begin
  if p_old.status = 'approved' then raise exception 'approved inspection is immutable' using errcode = '23514'; end if;
  v_is_manager := exists (select 1 from iam.memberships m where m.tenant_id = p_old.tenant_id
      and m.user_id = auth.uid() and m.member_role = 'company_superadmin' and m.status = 'active')
    and private.can_access_hse(p_old.tenant_id, 'hse.inspections.create', p_old.site_id, true);
  v_is_inspector := p_old.inspector_membership_id = private.current_membership_id(p_old.tenant_id)
    and private.can_access_hse(p_old.tenant_id, 'hse.inspections.create', p_old.site_id, true);
  -- a manager has no direct update right on workflow, answers or assignment. Reassign goes through api.inspection_reassign.
  if v_is_inspector and p_new.inspector_membership_id is distinct from p_old.inspector_membership_id then
    raise exception 'inspection fields or transition are restricted' using errcode = '42501'; end if;
  if not v_is_inspector and p_new.inspector_membership_id is distinct from p_old.inspector_membership_id
     and not exists (select 1 from private.inspection_reassign_ok r where r.inspection_id = p_old.id and r.txid = txid_current() and r.new_membership = p_new.inspector_membership_id) then
    raise exception 'inspection fields or transition are restricted' using errcode = '42501'; end if;
  if not v_is_inspector and p_new.inspector_membership_id is distinct from p_old.inspector_membership_id then
    delete from private.inspection_reassign_ok where inspection_id = p_old.id; return p_new; end if;
  if not v_is_inspector and p_old.status in ('draft', 'returned') and p_new.status = 'submitted' then
    raise exception 'inspection fields or transition are restricted' using errcode = '42501'; end if;
  if v_is_inspector then
    if ((to_jsonb(p_new) - array['answers', 'title', 'status', 'revision', 'updated_at', 'current_stage', 'submitted_at'])
        is distinct from (to_jsonb(p_old) - array['answers', 'title', 'status', 'revision', 'updated_at', 'current_stage', 'submitted_at'])
      or not ((p_old.status in ('draft', 'returned') and p_new.status = 'submitted') or p_new.status = p_old.status)
      or (p_old.status not in ('draft', 'returned') and (p_new.answers is distinct from p_old.answers or p_new.title is distinct from p_old.title))
      or p_new.revision <> p_old.revision + 1) then
      raise exception 'inspection fields or transition are restricted' using errcode = '42501';
    end if;
    if p_old.status in ('draft', 'returned') and p_new.status = 'submitted' then
      -- only the assigned inspector submits: refused above for anyone else
      -- the same checks as the RPC, for a direct table update: validation, hidden answers dropped, findings on hidden questions
      select snapshot into v_snap from hse.form_versions where tenant_id = p_old.tenant_id and id = p_old.form_version_id;
      v_ev := private.inspection_evaluate(v_snap->'definition', p_new.answers, true);
      if jsonb_array_length(v_ev->'errors') > 0 then raise exception 'validation_failed' using errcode = '22023', detail = (v_ev->'errors')::text; end if;
      v_fq := private.sync_finding_questions(p_old.tenant_id, p_old.id);
      v_conf := coalesce((select e.confirmed_hidden_findings from hse.inspection_evaluations e where e.tenant_id = p_old.tenant_id and e.inspection_id = p_old.id), '{}');
      for d in select * from jsonb_array_elements(v_ev->'dropped') loop
        if d->>'questionId' = any (v_fq) and not (d->>'questionId' = any (v_conf)) then
          v_block := v_block || private.form_err('finding_on_hidden_question', d->>'questionId'); end if;
      end loop;
      if jsonb_array_length(v_block) > 0 then raise exception 'validation_failed' using errcode = '22023', detail = v_block::text; end if;
      p_new.answers := v_ev->'kept';
      v_plan := private.inspection_plan(p_old, p_new.answers);
      if p_old.status = 'returned' and (v_plan->>'noChange')::boolean and private.form_reason_len(current_setting('sentriq.inspection_reply', true)) < 10 then
        raise exception 'reply_required_when_unchanged' using errcode = '23514'; end if;
      p_new.current_stage := v_plan->>'stage'; p_new.submitted_at := now();
      p_new.status := case when v_plan->>'stage' is null then 'approved' else 'submitted' end;
      perform set_config('sentriq.inspection_plan', v_plan::text, true);
    elsif p_new.current_stage is distinct from p_old.current_stage then
      raise exception 'inspection fields or transition are restricted' using errcode = '42501';
    end if;
    return p_new;
  end if;
  v_is_reviewer := p_old.current_stage is not null
    and (private.can_access_hse(p_old.tenant_id, 'hse.inspections.review', p_old.site_id, true, 'review', p_old.id)
      or private.can_access_hse(p_old.tenant_id, 'hse.inspections.review.' || p_old.current_stage, p_old.site_id, true, 'review', p_old.id));
  if not v_is_reviewer then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  -- a stage move needs a review decision made in this transaction (api.inspection_review_decide inserts the review row, whose trigger registers it)
  if not exists (select 1 from private.inspection_review_ok r where r.inspection_id = p_old.id and r.txid = txid_current()) then
    raise exception 'review decision required' using errcode = '42501'; end if;
  delete from private.inspection_review_ok where inspection_id = p_old.id;
  if (to_jsonb(p_new) - array['status', 'current_stage', 'revision', 'updated_at']) is distinct from (to_jsonb(p_old) - array['status', 'current_stage', 'revision', 'updated_at']) then
    raise exception 'reviewers can only change workflow state' using errcode = '42501'; end if;
  select snapshot into v_snap from hse.form_versions where tenant_id = p_old.tenant_id and id = p_old.form_version_id;
  v_chain := private.inspection_chain(v_snap);
  v_pos := array_position(v_chain, p_old.current_stage);
  -- a forced review on an empty chain is a one-stage chain
  if v_pos is null and p_old.current_stage = 'final_reviewer' then v_chain := array['final_reviewer']; v_pos := 1; end if;
  if v_pos is null or p_new.revision <> p_old.revision + 1 or p_old.status not in ('submitted', 'in_review') then
    raise exception 'invalid inspection workflow transition' using errcode = '23514'; end if;
  if p_new.status = 'returned' and p_new.current_stage = p_old.current_stage then return p_new; end if;
  v_next := v_chain[v_pos + 1];
  if v_next is not null and p_new.status = 'in_review' and p_new.current_stage = v_next then return p_new; end if;
  if v_next is null and p_new.status = 'approved' and p_new.current_stage = p_old.current_stage then return p_new; end if;
  raise exception 'invalid inspection workflow transition' using errcode = '23514';
end $f$;

create or replace function private.guard_inspection_update() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if new.revision = old.revision + 1
     and private.can_access_hse(old.tenant_id, 'hse.inspections.create', old.site_id, true)
     and (
       (new.status is distinct from old.status
        and ((old.status in ('draft','queued') and new.status = 'in_progress')
          or (old.status = 'in_progress' and new.status = 'completed')))
     ) then
    return new;
  end if;
  -- the journey's fill stage: the inspector writes answers while the inspection is
  -- in progress, and nothing else on the row moves
  if old.status = 'in_progress' and new.status = 'in_progress'
     and new.revision = old.revision + 1
     and (to_jsonb(new) - array['responses','answers','revision','updated_at'])
         is not distinct from (to_jsonb(old) - array['responses','answers','revision','updated_at'])
     and private.can_access_hse(old.tenant_id, 'hse.inspections.create', old.site_id, true) then
    return new;
  end if;
  return private.guard_inspection_update_base(old, new);
end $$;

drop function if exists private.guard_inspection_update_legacy(hse.inspections, hse.inspections);

-- The submit RPC used to complete the inspection and then record the derived
-- findings in a second statement, which the restored base guard correctly refused
-- as a change to a completed inspection. One statement now carries both.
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

  -- one statement: the completion and the findings it derived land together, so the
  -- guard sees a single journey transition and no follow-up write
  update hse.inspections
     set responses = coalesce(p_responses, responses), answers = coalesce(p_responses, responses),
         status = 'completed', completed_date = current_date, submitted_at = now(),
         derived_finding_ids = v_findings,
         revision = i.revision + 1, updated_at = now()
   where id = i.id;

  insert into audit.events(tenant_id, actor_user_id, action_key, action_en, action_ar, record_type, record_id, scope_kind)
  values (i.tenant_id, auth.uid(), 'hse.inspection.submit',
          'Inspection ' || i.code || ' submitted', 'تم إرسال التفتيش ' || i.code, 'inspection', i.id, 'tenant');

  return jsonb_build_object('status', 'completed', 'findingIds', to_jsonb(v_findings), 'codes', to_jsonb(v_codes));
end $$;

revoke all on function api.hse_inspection_submit(uuid,jsonb,integer) from public;
grant execute on function api.hse_inspection_submit(uuid,jsonb,integer) to authenticated;

commit;

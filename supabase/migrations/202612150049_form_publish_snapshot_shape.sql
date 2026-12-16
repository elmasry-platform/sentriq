-- api.hse_form_publish wrote the bare definition into hse.form_versions.snapshot, while every read
-- path expects snapshot->'definition'. Of the form versions in the deployed database, the ones
-- published through this RPC are the only bare ones, and a form published that way can never be
-- answered through the sync route: the evaluator reads a null definition, so every answer comes
-- back question_unknown.
--
-- Two changes, so the two agree and nothing already stored breaks:
--   * the publish RPC now writes the wrapped shape,
--   * every read of a snapshot on the answer and submit path goes through
--     private.form_snapshot_definition, which accepts either shape, so the bare rows already in the
--     database keep working without a republish. The stored rows are left exactly as they are:
--     snapshot_hash is the hash of the snapshot, so rewriting a row would have to rewrite its hash.
begin;

create or replace function private.form_snapshot_definition(p_snapshot jsonb) returns jsonb
language sql immutable set search_path = '' as $f$
  select case when jsonb_typeof(p_snapshot->'definition') = 'object' then p_snapshot->'definition'
              else p_snapshot end
$f$;

revoke all on function private.form_snapshot_definition(jsonb) from public, anon;
grant execute on function private.form_snapshot_definition(jsonb) to authenticated, service_role;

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
  -- The snapshot is stored wrapped, the shape every read path expects (snapshot->'definition').
  -- Writing the bare definition here is what left the forms published through this RPC
  -- unanswerable through the sync route.
  values (f.tenant_id, f.id, v_version, jsonb_build_object('definition', f.definition), auth.uid(), v_at, f.change_note);

  update hse.form_templates set status = 'published', updated_at = v_at where id = f.id;

  insert into audit.events(tenant_id, actor_user_id, action_key, action_en, action_ar, record_type, record_id, scope_kind)
  values (f.tenant_id, auth.uid(), 'hse.form.publish',
          'Form ' || f.code || ' published revision ' || v_version,
          'تم نشر النموذج ' || f.code || ' الإصدار ' || v_version,
          'form', f.id, 'tenant');

  return jsonb_build_object('version', v_version, 'publishedAt', v_at);
end $$;

create or replace function private.sync_apply_op(p_op jsonb) returns jsonb
language plpgsql security invoker set search_path = '' as $f$
declare
  v_tenant uuid := (p_op->>'tenantId')::uuid; v_type text := p_op->>'op'; v_ins uuid := (p_op->>'inspectionId')::uuid;
  i hse.inspections; t hse.form_templates; v hse.form_versions; v_def jsonb; v_ev jsonb; v_merged jsonb; v_a jsonb;
  v_conf text[]; v_fq text[]; v_block jsonb := '[]'::jsonb; d jsonb; v_rev int; v_me uuid;
begin
  v_me := private.current_membership_id(v_tenant);
  if v_me is null then raise exception 'assignment_revoked' using errcode = 'SY001'; end if;
  if v_type = 'start' then
    if exists (select 1 from hse.inspections where tenant_id = v_tenant and id = v_ins) then
      raise exception 'inspection_already_exists' using errcode = 'SY001'; end if;
    if not private.can_access_hse(v_tenant, 'hse.inspections.create', (p_op->>'siteId')::uuid, true) then
      raise exception 'site_access_lost' using errcode = 'SY001'; end if;
    select * into t from hse.form_templates where tenant_id = v_tenant and id = (p_op->>'templateId')::uuid;
    if t.id is null or t.status <> 'published' then raise exception 'template_version_retired_or_missing' using errcode = 'SY001'; end if;
    select * into v from hse.form_versions where tenant_id = v_tenant and template_id = t.id order by version desc limit 1;
    if v.id is null then raise exception 'template_version_retired_or_missing' using errcode = 'SY001'; end if;
    insert into hse.inspections(id, tenant_id, site_id, template_id, form_version_id, title, inspector_membership_id)
    values (v_ins, v_tenant, (p_op->>'siteId')::uuid, t.id, v.id, coalesce(nullif(btrim(p_op->>'title'), ''), t.title->>'en', 'Inspection'), v_me);
    return jsonb_build_object('inspectionId', v_ins, 'revision', 1, 'formVersionId', v.id, 'version', v.version);
  end if;
  -- the row is locked until the op ends, so two devices cannot overwrite each other (expectedRevision is then checked on the locked row)
  select * into i from hse.inspections where tenant_id = v_tenant and id = v_ins for update;
  if i.id is null then raise exception 'assignment_revoked' using errcode = 'SY001'; end if;
  -- only the assigned inspector uses sync; a tenant manager does not (decision pending Mohamed)
  if i.inspector_membership_id <> v_me then raise exception 'assignment_revoked' using errcode = 'SY001'; end if;
  if not private.can_access_hse(v_tenant, 'hse.inspections.create', i.site_id, true) then raise exception 'site_access_lost' using errcode = 'SY001'; end if;
  if i.status not in ('draft', 'returned', 'in_progress') then raise exception 'inspection_already_submitted' using errcode = 'SY001'; end if;
  if jsonb_typeof(p_op->'expectedRevision') is distinct from 'number' or (p_op->>'expectedRevision') !~ '^[0-9]{1,9}$' then
    raise exception 'validation_failed' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('expected_revision_required'))::text; end if;
  if (p_op->>'expectedRevision')::int <> i.revision then raise exception 'revision_conflict' using errcode = 'SY001'; end if;
  select * into v from hse.form_versions where tenant_id = v_tenant and template_id = i.template_id and id = i.form_version_id;
  v_def := private.form_snapshot_definition(v.snapshot);
  if v_type = 'answers' then
    if jsonb_typeof(p_op->'answers') is distinct from 'array' then raise exception 'validation_failed' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('answers_not_an_array'))::text; end if;
    if jsonb_array_length(p_op->'answers') > 500 then raise exception 'validation_failed' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('too_many_answers'))::text; end if;
    select coalesce(jsonb_agg(m), '[]'::jsonb) into v_merged from (
      select o as m from jsonb_array_elements(i.answers) o where not exists (select 1 from jsonb_array_elements(p_op->'answers') n where n->>'questionId' = o->>'questionId')
      union all select n from jsonb_array_elements(p_op->'answers') n where jsonb_typeof(n) = 'object' and n->'value' is not null and n->'value' <> 'null'::jsonb) s;
    v_ev := private.inspection_evaluate(v_def, v_merged, false);
    if jsonb_array_length(v_ev->'errors') > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = (v_ev->'errors')::text; end if;
    update hse.inspections set answers = v_merged, revision = revision + 1 where tenant_id = v_tenant and id = v_ins returning revision into v_rev;
    return jsonb_build_object('inspectionId', v_ins, 'revision', v_rev, 'hidden', v_ev->'dropped');
  elsif v_type = 'findings' then
    -- findings: upsert by client id (a uuid the device made), remove open findings, one revision step. Validated and written by the definer helper.
    select coalesce(array_agg(x), '{}') into v_conf from jsonb_array_elements_text(case when jsonb_typeof(p_op->'confirmHiddenQuestionIds') = 'array' then p_op->'confirmHiddenQuestionIds' else '[]'::jsonb end) x;
    v_block := private.sync_apply_findings(v_tenant, v_ins, coalesce(p_op->'findings', '[]'::jsonb), coalesce(p_op->'removeFindingIds', '[]'::jsonb), v_conf, v_def);
    if jsonb_array_length(v_block->'errors') > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = (v_block->'errors')::text; end if;
    update hse.inspections set revision = revision + 1 where tenant_id = v_tenant and id = v_ins returning revision into v_rev;
    return jsonb_build_object('inspectionId', v_ins, 'revision', v_rev, 'findingIds', v_block->'saved', 'removedFindingIds', v_block->'removed');
  elsif v_type = 'submit' then
    -- the 062 path: the return rule, the plan and the review events live in private.inspection_submit_apply (p_op->>'reply' is the inspector's reply to a return)
    return private.inspection_submit_apply(v_tenant, v_ins, p_op->>'reply',
      coalesce((select array_agg(x) from jsonb_array_elements_text(case when jsonb_typeof(p_op->'confirmHiddenQuestionIds') = 'array' then p_op->'confirmHiddenQuestionIds' else '[]'::jsonb end) x), '{}'));
  end if;
  raise exception 'op_not_supported' using errcode = 'SY001';
end $f$;

create or replace function private.inspection_submit_apply(p_tenant uuid, p_id uuid, p_reply text, p_confirm text[]) returns jsonb
language plpgsql security invoker set search_path = '' as $f$
declare i hse.inspections; t hse.form_templates; v hse.form_versions; v_def jsonb; v_ev jsonb; v_conf text[]; v_fq text[]; v_block jsonb := '[]'::jsonb; d jsonb; v_rev int; v_plan jsonb; v_status text; v_stage text;
begin
  select * into i from hse.inspections where tenant_id = p_tenant and id = p_id;
  select * into v from hse.form_versions where tenant_id = p_tenant and template_id = i.template_id and id = i.form_version_id;
  v_def := private.form_snapshot_definition(v.snapshot);
  v_plan := private.inspection_plan_for(p_tenant, p_id);
  if i.status = 'returned' and (v_plan->>'noChange')::boolean and private.form_reason_len(p_reply) < 10 then
    raise exception 'reply_required_when_unchanged' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('reply_required_when_unchanged'))::text;
  end if;
  select * into t from hse.form_templates where tenant_id = p_tenant and id = i.template_id;
  if t.status in ('retired', 'archived') and not private.inspection_finish_on_retired_allowed() then raise exception 'template_version_retired_or_missing' using errcode = 'SY001'; end if;
  v_ev := private.inspection_evaluate(v_def, i.answers, true);
  if jsonb_array_length(v_ev->'errors') > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = (v_ev->'errors')::text; end if;
  v_conf := coalesce(p_confirm, '{}') || coalesce((select e.confirmed_hidden_findings from hse.inspection_evaluations e where e.tenant_id = p_tenant and e.inspection_id = p_id), '{}');
  v_fq := private.sync_finding_questions(p_tenant, p_id);
  for d in select * from jsonb_array_elements(v_ev->'dropped') loop
    if d->>'questionId' = any (v_fq) and not (d->>'questionId' = any (v_conf)) then
      v_block := v_block || private.form_err('finding_on_hidden_question', d->>'questionId');
    end if;
  end loop;
  if jsonb_array_length(v_block) > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = v_block::text; end if;
  perform set_config('sentriq.inspection_reply', coalesce(p_reply, ''), true);
  update hse.inspections set answers = v_ev->'kept', status = 'submitted', current_stage = 'reviewer_1', submitted_at = now(), revision = revision + 1 where tenant_id = p_tenant and id = p_id returning revision into v_rev;
  perform private.sync_save_evaluation(p_tenant, p_id, v_rev, v_ev->'dropped',
    coalesce((select array_agg(x->>'questionId') from jsonb_array_elements(v_ev->'dropped') x where x->>'questionId' = any (v_fq)), '{}'), v_ev->'score');
  select status, current_stage into v_status, v_stage from hse.inspections where tenant_id = p_tenant and id = p_id;
  return jsonb_build_object('inspectionId', p_id, 'revision', v_rev, 'status', v_status, 'stage', v_stage, 'dropped', v_ev->'dropped',
    'resumed', (v_plan->>'resumed')::boolean, 'noChange', (v_plan->>'noChange')::boolean, 'changed', v_plan->'changed');
end $f$;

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
  if not v_is_inspector and p_old.status in ('draft', 'returned', 'in_progress') and p_new.status = 'submitted' then
    raise exception 'inspection fields or transition are restricted' using errcode = '42501'; end if;
  if v_is_inspector then
    if ((to_jsonb(p_new) - array['answers', 'title', 'status', 'revision', 'updated_at', 'current_stage', 'submitted_at'])
        is distinct from (to_jsonb(p_old) - array['answers', 'title', 'status', 'revision', 'updated_at', 'current_stage', 'submitted_at'])
      or not ((p_old.status in ('draft', 'returned', 'in_progress') and p_new.status = 'submitted') or p_new.status = p_old.status)
      or (p_old.status not in ('draft', 'returned', 'in_progress') and (p_new.answers is distinct from p_old.answers or p_new.title is distinct from p_old.title))
      or p_new.revision <> p_old.revision + 1) then
      raise exception 'inspection fields or transition are restricted' using errcode = '42501';
    end if;
    if p_old.status in ('draft', 'returned', 'in_progress') and p_new.status = 'submitted' then
      -- only the assigned inspector submits: refused above for anyone else
      -- the same checks as the RPC, for a direct table update: validation, hidden answers dropped, findings on hidden questions
      select snapshot into v_snap from hse.form_versions where tenant_id = p_old.tenant_id and id = p_old.form_version_id;
      v_ev := private.inspection_evaluate(private.form_snapshot_definition(v_snap), p_new.answers, true);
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

create or replace function private.inspection_plan(p_old hse.inspections, p_new_answers jsonb)
returns jsonb language plpgsql stable security definer set search_path = '' as $f$
declare
  v_snap jsonb; v_chain text[]; v_kept jsonb; v_prev jsonb; v_changed text[]; v_flags text[]; v_entry text; v_crit boolean;
  v_resume boolean; n1 jsonb; n2 jsonb; v_insp_user uuid; v_base jsonb; v_cur jsonb; v_fq text[] := '{}'; v_gen boolean := false; v_all text[]; v_flag_changed text[]; v_unflag boolean; v_unchanged text[]; v_unc text[]; v_map jsonb;
begin
  if p_old.status in ('draft', 'returned') and exists (select 1 from hse.inspections x where x.id = p_old.id) then -- update route only: the insert guard also calls the plan for a row that does not exist yet (075 never blocked inserts)
    select m.user_id into v_insp_user from iam.memberships m where m.id = p_old.inspector_membership_id and m.tenant_id = p_old.tenant_id;
    if not private.has_default_reviewer(p_old.tenant_id, p_old.site_id, p_old.id, array_remove(array[v_insp_user, auth.uid()], null)) then
      raise exception 'no_independent_reviewer' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('no_independent_reviewer'))::text,
        hint = 'No independent reviewer is available. Ask the company to add a member with the final reviewer permission and access to this site, other than the inspector.';
    end if;
  end if;
  perform private.inspection_evidence_refs_check(p_old.tenant_id, p_old.id, p_old.form_version_id, p_new_answers);
  select snapshot into v_snap from hse.form_versions where tenant_id = p_old.tenant_id and id = p_old.form_version_id;
  v_chain := private.inspection_chain(v_snap);
  v_crit := exists (select 1 from hse.findings f where f.tenant_id = p_old.tenant_id and f.inspection_id = p_old.id and f.priority = 'critical');
  v_entry := coalesce(v_chain[1], case when v_crit then 'final_reviewer' end);
  v_kept := private.inspection_evaluate(private.form_snapshot_definition(v_snap), p_new_answers, true)->'kept';
  if p_old.status = 'draft' then
    return jsonb_build_object('event', 'submitted', 'stage', v_entry, 'changed', '[]'::jsonb, 'flags', '[]'::jsonb, 'resumed', false, 'noChange', false,
      'previousStage', null, 'forced', coalesce(array_length(v_chain, 1), 0) = 0 and v_crit, 'kept', v_kept);
  end if;
  select (h.answers_snapshot) into v_prev from hse.inspection_history h
   where h.tenant_id = p_old.tenant_id and h.inspection_id = p_old.id and h.event in ('submitted', 'resubmitted') order by h.revision desc, h.created_at desc, h.id desc limit 1;
  select coalesce(array_agg(e.id::text), '{}') into v_unc from hse.evidence_files e where e.tenant_id = p_old.tenant_id and e.inspection_id = p_old.id
     and not (e.status = 'confirmed' and e.scan_state <> 'infected' and e.sha256 is not null);
  select coalesce(jsonb_object_agg(e.id::text, to_jsonb('sha:' || e.sha256)), '{}'::jsonb) into v_map from hse.evidence_files e where e.tenant_id = p_old.tenant_id and e.inspection_id = p_old.id
     and e.status = 'confirmed' and e.scan_state <> 'infected' and e.sha256 is not null;
  n1 := private.inspection_cmp_answers(coalesce(v_prev, '[]'::jsonb), v_unc, v_map); n2 := private.inspection_cmp_answers(v_kept, v_unc, v_map);
  select coalesce(array_agg(k order by k), '{}') into v_changed from (select k from jsonb_object_keys(n1) k union select k from jsonb_object_keys(n2) k) s
   where n1->k is distinct from n2->k;
  select coalesce(r.flagged_question_ids, '{}') into v_flags from hse.inspection_reviews r
   where r.tenant_id = p_old.tenant_id and r.inspection_id = p_old.id and r.decision = 'returned' order by r.revision desc, r.created_at desc, r.id desc limit 1;
  v_flags := coalesce(v_flags, '{}');
  -- findings and evidence against the state at return (NULL baseline: skipped)
  select h.state_snapshot into v_base from hse.inspection_history h
   where h.tenant_id = p_old.tenant_id and h.inspection_id = p_old.id and h.event = 'returned' order by h.revision desc, h.created_at desc, h.id desc limit 1;
  if v_base is not null then
    v_cur := private.inspection_state_snapshot(p_old.tenant_id, p_old.id);
    select coalesce(array_agg(distinct q) filter (where q is not null), '{}'), coalesce(bool_or(q is null), false) into v_fq, v_gen from (
      select x->>'q' as q from jsonb_array_elements(v_cur->'findings') x where not ((v_base->'findings') @> jsonb_build_array(x))
      union all
      select y->>'q' from jsonb_array_elements(v_base->'findings') y where not ((v_cur->'findings') @> jsonb_build_array(y))
      union all
      select coalesce((select ff->>'q' from jsonb_array_elements(v_cur->'findings') ff where ff->>'id' = e->>'f' limit 1),
                       (select a->>'questionId' from jsonb_array_elements(coalesce(v_kept, '[]'::jsonb)) a where jsonb_typeof(a->'value') = 'array' and (a->'value') @> to_jsonb(e->>'id') limit 1))
        from jsonb_array_elements(v_cur->'evidence') e where not ((v_base->'evidence') @> jsonb_build_array(e - 'id'))) s;
  end if;
  select coalesce(array_agg(distinct k order by k), '{}') into v_all from unnest(v_changed || v_fq) k;
  select coalesce(array_agg(k order by k), '{}') into v_flag_changed from unnest(v_all) k where k = any (v_flags);
  v_unflag := v_gen or exists (select 1 from unnest(v_all) k where not (k = any (v_flags)));
  if coalesce(array_length(v_flags, 1), 0) > 0 then
    if coalesce(array_length(v_flag_changed, 1), 0) = 0 then
      select coalesce(array_agg(k order by k), '{}') into v_unchanged from unnest(v_flags) k;
      raise exception 'resubmit_no_real_change' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('resubmit_no_real_change', null, array_to_string(v_unchanged, ',')))::text;
    end if;
    v_resume := not v_unflag;
  else
    if coalesce(array_length(v_all, 1), 0) = 0 and not v_gen then
      raise exception 'resubmit_no_real_change' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('resubmit_no_real_change'))::text;
    end if;
    v_resume := false;
  end if;
  return jsonb_build_object('event', 'resubmitted', 'stage', case when v_resume then p_old.current_stage else v_entry end,
    'changed', to_jsonb(v_all), 'flags', to_jsonb(v_flags), 'resumed', v_resume, 'noChange', false, 'previousStage', p_old.current_stage,
    'forced', false, 'kept', v_kept);
end $f$;

create or replace function private.inspection_chain(p_snapshot jsonb) returns text[] language sql immutable set search_path = '' as $f$
  select case coalesce(nullif(private.form_snapshot_definition(p_snapshot)->>'reviewStages', '')::int, 3)
    when 0 then '{}'::text[] when 1 then array['final_reviewer'] when 2 then array['reviewer_1', 'final_reviewer']
    else array['reviewer_1', 'reviewer_2', 'final_reviewer'] end
$f$;
-- 043 pinned every SECURITY DEFINER routine to an empty search_path; replacing the body would
-- otherwise restore the inline one from 202612150024.
alter function api.hse_form_publish(uuid, integer) set search_path = '';

commit;

-- Rollback of 062. Drops the inspection history and the review flags (their data is lost) and restores the 061 functions.
drop trigger if exists a_inspection_review_rules on hse.inspection_reviews;
drop function if exists private.guard_inspection_review_rules();
drop function if exists api.inspection_reassign(uuid, integer, uuid);
drop view if exists api.v_inspection_history;
drop function if exists api.inspection_review_decide(uuid, integer, text, text, text[]);
drop function if exists api.inspection_resubmit(uuid, integer, text);
drop trigger if exists z_inspection_history on hse.inspections;
drop function if exists private.inspection_history_write();
CREATE OR REPLACE FUNCTION private.guard_inspection_update()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_is_inspector boolean; v_is_reviewer boolean; v_is_manager boolean;
begin
 v_is_manager:=exists(select 1 from iam.memberships m where m.tenant_id=old.tenant_id
   and m.user_id=auth.uid() and m.member_role='company_superadmin' and m.status='active')
   and private.can_access_hse(old.tenant_id,'hse.inspections.create',old.site_id,true);
 if v_is_manager then return new; end if;
 v_is_inspector:=old.inspector_membership_id=private.current_membership_id(old.tenant_id)
   and private.can_access_hse(old.tenant_id,'hse.inspections.create',old.site_id,true);
 v_is_reviewer:=old.current_stage is not null
   and (private.can_access_hse(old.tenant_id,'hse.inspections.review',old.site_id,true,'review',old.id)
     or private.can_access_hse(old.tenant_id,'hse.inspections.review.'||old.current_stage,old.site_id,true,'review',old.id));
 if v_is_inspector then
  if (to_jsonb(new)-array['answers','title','status','revision','updated_at']) is distinct from (to_jsonb(old)-array['answers','title','status','revision','updated_at'])
   or not ((old.status in ('draft','returned') and new.status='submitted') or new.status=old.status)
   or (old.status not in ('draft','returned') and (new.answers is distinct from old.answers or new.title is distinct from old.title))
   or (new.current_stage is distinct from old.current_stage and not(old.status in ('draft','returned') and new.status='submitted' and new.current_stage='reviewer_1'))
   or new.revision<>old.revision+1 then raise exception 'inspection fields or transition are restricted' using errcode='42501'; end if;
  if old.status in ('draft','returned') and new.status='submitted' then new.current_stage:='reviewer_1'; new.submitted_at:=now(); end if;
 elsif v_is_reviewer then
  if (to_jsonb(new)-array['status','current_stage','revision','updated_at']) is distinct from (to_jsonb(old)-array['status','current_stage','revision','updated_at']) then
    raise exception 'reviewers can only change workflow state' using errcode='42501'; end if;
  if new.revision<>old.revision+1 or not (
   (old.status='submitted' and old.current_stage='reviewer_1' and new.status='in_review' and new.current_stage='reviewer_2')
   or (old.status in ('submitted','in_review') and new.status='returned' and new.current_stage=old.current_stage)
   or (old.status='in_review' and ((old.current_stage='reviewer_2' and new.status='in_review' and new.current_stage='final_reviewer')
      or (old.current_stage='final_reviewer' and new.status='approved' and new.current_stage=old.current_stage)))) then
   raise exception 'invalid inspection workflow transition' using errcode='23514'; end if;
 else raise exception 'insufficient_privilege' using errcode='42501'; end if;
 return new;
end $function$
;
CREATE OR REPLACE FUNCTION private.apply_inspection_review()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_rows integer;
begin
  update hse.inspections set
    status=case when new.decision='returned' then 'returned'
      when new.stage='final_reviewer' then 'approved' else 'in_review' end,
    current_stage=case when new.decision='returned' or new.stage='final_reviewer' then new.stage
      when new.stage='reviewer_1' then 'reviewer_2' else 'final_reviewer' end,
    revision=revision+1, updated_at=now()
  where tenant_id=new.tenant_id and id=new.inspection_id
    and current_stage=new.stage and status in ('submitted','in_review') and revision=new.revision;
  get diagnostics v_rows = row_count;
  if v_rows<>1 then raise exception 'inspection review is stale' using errcode='40001'; end if;
  return new;
end $function$
;
CREATE OR REPLACE FUNCTION private.guard_inspection_insert()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
begin
 if new.status='draft' and (new.current_stage is not null or new.submitted_at is not null) then
   raise exception 'draft inspection has invalid workflow fields' using errcode='23514';
 elsif new.status='submitted' and (new.current_stage is distinct from 'reviewer_1' or new.submitted_at is null) then
   raise exception 'submitted inspection must enter reviewer_1' using errcode='23514';
 elsif new.status not in ('draft','submitted') then
   raise exception 'inspection must start as draft or submitted' using errcode='23514';
 end if;
 if new.revision<>1 then raise exception 'new inspection revision must be 1' using errcode='23514'; end if;
 if not private.can_access_hse(new.tenant_id,'hse.inspections.create',new.site_id,true)
   or (new.inspector_membership_id is distinct from private.current_membership_id(new.tenant_id)
       and not private.can_manage_tenant(new.tenant_id)) then
   raise exception 'inspection_create_not_allowed' using errcode='42501';
 end if;
 return new;
end $function$
;
CREATE OR REPLACE FUNCTION private.sync_apply_op(p_op jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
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
  if i.status <> 'draft' then
    raise exception '%', case when i.status = 'returned' then 'inspection_returned' else 'inspection_already_submitted' end using errcode = 'SY001'; end if;
  if jsonb_typeof(p_op->'expectedRevision') is distinct from 'number' then
    raise exception 'validation_failed' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('expected_revision_required'))::text; end if;
  if (p_op->>'expectedRevision')::int <> i.revision then raise exception 'revision_conflict' using errcode = 'SY001'; end if;
  select * into v from hse.form_versions where tenant_id = v_tenant and template_id = i.template_id and id = i.form_version_id;
  v_def := v.snapshot->'definition';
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
  elsif v_type = 'submit' then
    select * into t from hse.form_templates where tenant_id = v_tenant and id = i.template_id;
    if t.status in ('retired', 'archived') and not private.inspection_finish_on_retired_allowed() then raise exception 'template_version_retired_or_missing' using errcode = 'SY001'; end if;
    v_ev := private.inspection_evaluate(v_def, i.answers, true);
    if jsonb_array_length(v_ev->'errors') > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = (v_ev->'errors')::text; end if;
    select coalesce(array_agg(x), '{}') into v_conf from jsonb_array_elements_text(coalesce(p_op->'confirmHiddenQuestionIds', '[]'::jsonb)) x;
    v_fq := private.sync_finding_questions(v_tenant, v_ins);
    for d in select * from jsonb_array_elements(v_ev->'dropped') loop
      if d->>'questionId' = any (v_fq) and not (d->>'questionId' = any (v_conf)) then
        v_block := v_block || private.form_err('finding_on_hidden_question', d->>'questionId');
      end if;
    end loop;
    if jsonb_array_length(v_block) > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = v_block::text; end if;
    update hse.inspections set answers = v_ev->'kept', status = 'submitted', current_stage = 'reviewer_1', submitted_at = now(), revision = revision + 1 where tenant_id = v_tenant and id = v_ins returning revision into v_rev;
    perform private.sync_save_evaluation(v_tenant, v_ins, v_rev, v_ev->'dropped',
      coalesce((select array_agg(x->>'questionId') from jsonb_array_elements(v_ev->'dropped') x where x->>'questionId' = any (v_fq)), '{}'), v_ev->'score');
    return jsonb_build_object('inspectionId', v_ins, 'revision', v_rev, 'dropped', v_ev->'dropped');
  end if;
  raise exception 'op_not_supported' using errcode = 'SY001';
end $function$
;
drop function if exists private.inspection_submit_apply(uuid, uuid, text, text[]);
drop function if exists private.inspection_plan_for(uuid, uuid);
drop function if exists private.inspection_plan(hse.inspections, jsonb);
drop function if exists private.inspection_norm(jsonb);
drop table if exists hse.inspection_history;
alter table hse.inspection_reviews drop column if exists flagged_question_ids;
drop function if exists private.validate_form_definition(jsonb, text[], jsonb);
alter function private.validate_form_definition_base(jsonb, text[], jsonb) rename to validate_form_definition;
drop function if exists private.inspection_chain(jsonb);
drop table if exists private.inspection_reassign_ok;
drop table if exists private.inspection_review_ok;

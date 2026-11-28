-- Rollback of 076: restores the previous plan and history_write bodies and DROPS hse.inspection_history.state_snapshot (copy it out first).
CREATE OR REPLACE FUNCTION private.inspection_plan(p_old hse.inspections, p_new_answers jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  v_snap jsonb; v_chain text[]; v_kept jsonb; v_prev jsonb; v_changed text[]; v_flags text[]; v_entry text; v_crit boolean;
  v_resume boolean; v_none boolean; n1 jsonb; n2 jsonb;
begin
  select snapshot into v_snap from hse.form_versions where tenant_id = p_old.tenant_id and id = p_old.form_version_id;
  v_chain := private.inspection_chain(v_snap);
  v_crit := exists (select 1 from hse.findings f where f.tenant_id = p_old.tenant_id and f.inspection_id = p_old.id and f.priority = 'critical');
  v_entry := coalesce(v_chain[1], case when v_crit then 'final_reviewer' end);
  v_kept := private.inspection_evaluate(v_snap->'definition', p_new_answers, true)->'kept';
  if p_old.status = 'draft' then
    return jsonb_build_object('event', 'submitted', 'stage', v_entry, 'changed', '[]'::jsonb, 'flags', '[]'::jsonb, 'resumed', false, 'noChange', false,
      'previousStage', null, 'forced', coalesce(array_length(v_chain, 1), 0) = 0 and v_crit, 'kept', v_kept);
  end if;
  select (h.answers_snapshot) into v_prev from hse.inspection_history h
   where h.tenant_id = p_old.tenant_id and h.inspection_id = p_old.id and h.event in ('submitted', 'resubmitted') order by h.revision desc, h.created_at desc, h.id desc limit 1;
  n1 := private.inspection_norm(coalesce(v_prev, '[]'::jsonb)); n2 := private.inspection_norm(v_kept);
  select coalesce(array_agg(k order by k), '{}') into v_changed from (select k from jsonb_object_keys(n1) k union select k from jsonb_object_keys(n2) k) s
   where n1->k is distinct from n2->k;
  select coalesce(r.flagged_question_ids, '{}') into v_flags from hse.inspection_reviews r
   where r.tenant_id = p_old.tenant_id and r.inspection_id = p_old.id and r.decision = 'returned' order by r.revision desc, r.created_at desc, r.id desc limit 1;
  v_flags := coalesce(v_flags, '{}');
  v_none := coalesce(array_length(v_changed, 1), 0) = 0;
  v_resume := v_none or (coalesce(array_length(v_flags, 1), 0) > 0 and v_changed <@ v_flags);
  return jsonb_build_object('event', 'resubmitted', 'stage', case when v_resume then p_old.current_stage else v_entry end,
    'changed', to_jsonb(v_changed), 'flags', to_jsonb(v_flags), 'resumed', v_resume, 'noChange', v_none, 'previousStage', p_old.current_stage,
    'forced', false, 'kept', v_kept);
end $function$;
CREATE OR REPLACE FUNCTION private.inspection_history_write()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_plan jsonb := nullif(current_setting('sentriq.inspection_plan', true), '')::jsonb; v_rev hse.inspection_reviews; v_reply text := nullif(btrim(current_setting('sentriq.inspection_reply', true)), '');
begin
  if old.status in ('draft', 'returned') and new.status in ('submitted', 'approved') and v_plan is not null then
    insert into hse.inspection_history(tenant_id, inspection_id, event, revision, actor_user_id, previous_stage, next_stage, reason, changed_question_ids,
        flagged_question_ids, no_change, resumed, forced_review, answers_snapshot)
    values (new.tenant_id, new.id, v_plan->>'event', new.revision, auth.uid(), v_plan->>'previousStage', new.current_stage,
        case when v_plan->>'event' = 'resubmitted' then v_reply end,
        coalesce(array(select jsonb_array_elements_text(v_plan->'changed')), '{}'), coalesce(array(select jsonb_array_elements_text(v_plan->'flags')), '{}'),
        (v_plan->>'noChange')::boolean, (v_plan->>'resumed')::boolean, (v_plan->>'forced')::boolean, v_plan->'kept');
    perform set_config('sentriq.inspection_plan', '', true);
    perform set_config('sentriq.inspection_reply', '', true);
    if new.status = 'approved' then
      insert into hse.inspection_history(tenant_id, inspection_id, event, revision, actor_user_id, previous_stage, next_stage) values (new.tenant_id, new.id, 'approved', new.revision, auth.uid(), null, null);
    end if;
  elsif old.status in ('submitted', 'in_review') and new.status in ('in_review', 'approved', 'returned') then
    select * into v_rev from hse.inspection_reviews r where r.tenant_id = new.tenant_id and r.inspection_id = new.id order by r.revision desc, r.created_at desc, r.id desc limit 1;
    insert into hse.inspection_history(tenant_id, inspection_id, event, revision, actor_user_id, previous_stage, next_stage, reason, flagged_question_ids)
    values (new.tenant_id, new.id, case new.status when 'returned' then 'returned' when 'approved' then 'approved' else 'stage_approved' end, new.revision, auth.uid(),
        old.current_stage, case when new.status = 'in_review' then new.current_stage end, v_rev.reason, coalesce(case when new.status = 'returned' then v_rev.flagged_question_ids end, '{}'));
  end if;
  return null;
end $function$;
alter table hse.inspection_history drop column if exists state_snapshot;
drop function if exists private.inspection_state_snapshot(uuid, uuid);
drop trigger if exists inspection_update_evidence_refs_076 on hse.inspections;
drop function if exists private.guard_inspection_evidence_refs();
drop function if exists private.inspection_evidence_refs_check(uuid, uuid, uuid, jsonb);
drop function if exists private.inspection_cmp_answers(jsonb, text[], jsonb);
drop function if exists private.inspection_cmp_value(jsonb, text[], jsonb);
drop function if exists private.inspection_cmp_text(text);

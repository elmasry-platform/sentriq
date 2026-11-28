-- 079 (HSE M04, DRAFT, DE): api.inspection_review_decide becomes SECURITY DEFINER so a reviewer who is a plain employee (no manager right) can decide.
-- Why: 062's decide did select ... for update as the caller. hse.inspections has one UPDATE row policy (tenant manager or the inspector), so a reviewer with only a reviewer role got "inspection_not_found" (measured).
-- No policy change and no direct update right: reviewers still cannot UPDATE the table. The review row insert, the 062 triggers (history, stage move, audit) are unchanged. auth.uid() stays the caller.
-- Checks in order: valid decision; session and ACTIVE membership in the inspection's company (non-member, other company and suspended member all get inspection_not_found, same as a missing id);
-- review key for this stage and site (inspection_review_not_permitted); only then the row lock (an outsider never locks a row); after the lock the key check runs again on the locked row (stage may have moved) and a deleted row gives inspection_not_found; expected revision; status submitted or in_review; inspector deciding own inspection (self_review_not_allowed, as 062); caller holds the review key for THIS stage and site (same engine and call as the 062 guard,
-- private.can_access_hse with task scope, 'hse.inspections.review' or 'hse.inspections.review.<current stage>') else inspection_review_not_permitted (42501);
-- independence: anyone recorded earlier as inspector (reassign) or as sender (submitted/resubmitted) of THIS inspection cannot decide: review_not_independent (42501, new name, needs EN/AR text in the app).
-- 062's rule for the same person deciding two stages is not changed (no extra check here). Decision/flag rules are as in 062 (invalid_decision, reason_too_short, flag_unknown_question, flags_only_on_return).
-- Rollback: 202611250079_hse_reviewer_decide_definer.rollback.sql (puts the 062 invoker body back).
create or replace function api.inspection_review_decide(p_id uuid, p_expected_revision integer, p_decision text, p_reason text, p_flagged_question_ids text[] default null)
returns jsonb language plpgsql security definer set search_path = '' as $f$
declare i hse.inspections; v_snap jsonb; v_flags text[] := coalesce(p_flagged_question_ids, '{}'); v_q text; v_out hse.inspections; v_me uuid; v_uid uuid := auth.uid();
begin
  if p_decision not in ('approved', 'returned') then raise exception 'invalid_decision' using errcode = '22023'; end if;
  select * into i from hse.inspections where id = p_id;
  if i.id is null or v_uid is null then raise exception 'inspection_not_found' using errcode = '22023'; end if;
  select m.id into v_me from iam.memberships m where m.tenant_id = i.tenant_id and m.user_id = v_uid and m.status = 'active';
  if v_me is null then raise exception 'inspection_not_found' using errcode = '22023'; end if;
  if not (private.can_access_hse(i.tenant_id, 'hse.inspections.review', i.site_id, true, 'review', i.id)
       or private.can_access_hse(i.tenant_id, 'hse.inspections.review.' || i.current_stage, i.site_id, true, 'review', i.id)) then
    raise exception 'inspection_review_not_permitted' using errcode = '42501'; end if;
  select * into i from hse.inspections where id = p_id for update;
  if i.id is null then raise exception 'inspection_not_found' using errcode = '22023'; end if;
  if not (private.can_access_hse(i.tenant_id, 'hse.inspections.review', i.site_id, true, 'review', i.id)
       or private.can_access_hse(i.tenant_id, 'hse.inspections.review.' || i.current_stage, i.site_id, true, 'review', i.id)) then
    raise exception 'inspection_review_not_permitted' using errcode = '42501'; end if;
  if i.revision <> p_expected_revision then raise exception 'inspection_revision_conflict' using errcode = 'P0409'; end if;
  if i.status not in ('submitted', 'in_review') then raise exception 'inspection_not_reviewable' using errcode = '23514'; end if;
  if i.inspector_membership_id = v_me then raise exception 'self_review_not_allowed' using errcode = '42501'; end if;
  if exists (select 1 from hse.inspection_history h where h.tenant_id = i.tenant_id and h.inspection_id = i.id
              and ((h.event = 'reassigned' and (h.from_membership_id = v_me or h.to_membership_id = v_me))
                   or (h.event in ('submitted', 'resubmitted') and h.actor_user_id = v_uid))) then
    raise exception 'review_not_independent' using errcode = '42501'; end if;
  if p_decision = 'returned' then
    if private.form_reason_len(p_reason) < 5 then raise exception 'reason_too_short' using errcode = '23514'; end if;
    select snapshot into v_snap from hse.form_versions where tenant_id = i.tenant_id and id = i.form_version_id;
    foreach v_q in array v_flags loop
      if not exists (select 1 from jsonb_array_elements(v_snap->'definition'->'questions') q where q->>'id' = v_q) then
        raise exception 'flag_unknown_question' using errcode = '22023', detail = v_q; end if;
    end loop;
  elsif cardinality(v_flags) > 0 then raise exception 'flags_only_on_return' using errcode = '22023';
  end if;
  begin
    insert into hse.inspection_reviews(tenant_id, inspection_id, stage, decision, actor_membership_id, actor_user_id, reason, revision, flagged_question_ids)
    values (i.tenant_id, i.id, i.current_stage, p_decision, v_me, v_uid, nullif(btrim(p_reason), ''), i.revision, coalesce((select array_agg(distinct x) from unnest(v_flags) x), '{}'));
  exception when insufficient_privilege then
    raise exception 'inspection_review_not_permitted' using errcode = '42501';
  end;
  select * into v_out from hse.inspections where id = p_id;
  return jsonb_build_object('inspectionId', v_out.id, 'status', v_out.status, 'stage', v_out.current_stage, 'revision', v_out.revision);
end $f$;
revoke all on function api.inspection_review_decide(uuid, integer, text, text, text[]) from public, anon;
grant execute on function api.inspection_review_decide(uuid, integer, text, text, text[]) to authenticated;

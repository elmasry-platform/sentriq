-- restores the 062 body of api.inspection_review_decide (invoker), exactly as pg_get_functiondef printed it before 079
CREATE OR REPLACE FUNCTION api.inspection_review_decide(p_id uuid, p_expected_revision integer, p_decision text, p_reason text, p_flagged_question_ids text[] DEFAULT NULL::text[])
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare i hse.inspections; v_snap jsonb; v_flags text[] := coalesce(p_flagged_question_ids, '{}'); v_q text; v_out hse.inspections;
begin
  if p_decision not in ('approved', 'returned') then raise exception 'invalid_decision' using errcode = '22023'; end if;
  select * into i from hse.inspections where id = p_id for update;
  if i.id is null then raise exception 'inspection_not_found' using errcode = '22023'; end if;
  if i.revision <> p_expected_revision then raise exception 'inspection_revision_conflict' using errcode = 'P0409'; end if;
  if i.status not in ('submitted', 'in_review') then raise exception 'inspection_not_reviewable' using errcode = '23514'; end if;
  -- never self-review (decision D10): the assigned inspector cannot decide on their own inspection
  if i.inspector_membership_id = private.current_membership_id(i.tenant_id) then raise exception 'self_review_not_allowed' using errcode = '42501'; end if;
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
    values (i.tenant_id, i.id, i.current_stage, p_decision, private.current_membership_id(i.tenant_id), auth.uid(), nullif(btrim(p_reason), ''), i.revision, coalesce((select array_agg(distinct x) from unnest(v_flags) x), '{}'));
  exception when insufficient_privilege then
    raise exception 'inspection_review_not_permitted' using errcode = '42501';
  end;
  select * into v_out from hse.inspections where id = p_id;
  return jsonb_build_object('inspectionId', v_out.id, 'status', v_out.status, 'stage', v_out.current_stage, 'revision', v_out.revision);
end $function$;
revoke all on function api.inspection_review_decide(uuid, integer, text, text, text[]) from public, anon;
grant execute on function api.inspection_review_decide(uuid, integer, text, text, text[]) to authenticated;

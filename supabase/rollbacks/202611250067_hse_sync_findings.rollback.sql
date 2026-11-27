-- Rollback of 067. Restores the 061 sync functions. Findings sync log rows are deleted and photo_refs is dropped (that data is lost).
-- After this rollback deviceNowAtSend is hashed again with the op (a retry with a new value gets payload_mismatch, the old conflict returns),
-- and a findings op that was retried around the rollback may have moved the revision twice.
delete from hse.sync_operations where op_type = 'findings';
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
end $f$;
revoke all on function private.sync_apply_op(jsonb) from public, anon, authenticated;
grant execute on function private.sync_apply_op(jsonb) to authenticated;
create or replace function api.inspection_sync(p_ops jsonb) returns jsonb
language plpgsql security invoker set search_path = '' as $f$
declare
  v_op jsonb; v_out jsonb := '[]'::jsonb; v_res jsonb; v_tenant uuid; v_cid uuid; v_ins uuid; v_hash text; v_prev hse.sync_operations;
  v_failed uuid[] := '{}'; v_reason text; v_detail text; v_type text;
begin
  if auth.uid() is null then raise exception 'not_authenticated' using errcode = '42501'; end if;
  if p_ops is null or jsonb_typeof(p_ops) <> 'array' then raise exception 'ops_not_an_array' using errcode = '22023'; end if;
  if jsonb_array_length(p_ops) > 200 then raise exception 'too_many_ops' using errcode = '22023'; end if;
  if octet_length(p_ops::text) > 1048576 then raise exception 'payload_too_large' using errcode = '22023'; end if;
  for v_op in select * from jsonb_array_elements(p_ops) loop
    begin
      v_tenant := (v_op->>'tenantId')::uuid; v_cid := (v_op->>'clientOpId')::uuid; v_ins := (v_op->>'inspectionId')::uuid; v_type := v_op->>'op';
    exception when others then
      v_out := v_out || jsonb_build_object('status', 'rejected', 'reason', 'validation_failed', 'errors', jsonb_build_array(private.form_err('op_malformed')));
      continue;
    end;
    if v_tenant is null or v_cid is null or v_ins is null or v_type not in ('start', 'answers', 'submit') then
      v_out := v_out || jsonb_build_object('clientOpId', v_cid, 'status', 'rejected', 'reason', case when v_type = 'attach_evidence' then 'op_not_supported' else 'validation_failed' end,
        'errors', jsonb_build_array(private.form_err('op_malformed')));
      continue;
    end if;
    v_hash := encode(sha256(convert_to(v_op::text, 'UTF8')), 'hex');
    select * into v_prev from hse.sync_operations where tenant_id = v_tenant and client_op_id = v_cid and user_id = auth.uid();
    if v_prev.client_op_id is not null then
      if v_prev.payload_hash <> v_hash then
        v_out := v_out || jsonb_build_object('clientOpId', v_cid, 'inspectionId', v_ins, 'status', 'rejected', 'reason', 'payload_mismatch');
      else
        if v_prev.result->>'status' = 'rejected' then v_failed := v_failed || v_ins; end if;
        v_out := v_out || (v_prev.result || jsonb_build_object('status', case when v_prev.result->>'status' = 'applied' then 'duplicate' else v_prev.result->>'status' end,
          'duplicate', true, 'originalStatus', v_prev.result->>'status'));
      end if;
      continue;
    end if;
    if exists (select 1 from hse.sync_operations where tenant_id = v_tenant and client_op_id = v_cid) then
      v_out := v_out || jsonb_build_object('clientOpId', v_cid, 'status', 'rejected', 'reason', 'payload_mismatch');
      continue;
    end if;
    if v_ins = any (v_failed) then
      v_out := v_out || jsonb_build_object('clientOpId', v_cid, 'inspectionId', v_ins, 'status', 'rejected', 'reason', 'previous_op_rejected');
      continue;
    end if;
    begin
      v_res := private.sync_apply_op(v_op) || jsonb_build_object('clientOpId', v_cid, 'status', 'applied');
    exception when others then
      get stacked diagnostics v_detail = pg_exception_detail;
      v_reason := case when sqlstate = 'SY001' then sqlerrm when sqlstate = '42501' then 'not_permitted' else 'validation_failed' end;
      v_res := jsonb_build_object('clientOpId', v_cid, 'inspectionId', v_ins, 'status', 'rejected', 'reason', v_reason);
      if sqlstate = 'SY001' and v_detail is not null and v_detail ~ '^\[' then v_res := v_res || jsonb_build_object('errors', v_detail::jsonb);
      elsif sqlstate <> 'SY001' then v_res := v_res || jsonb_build_object('errors', jsonb_build_array(private.form_err('op_failed', null, sqlstate))); end if;
      v_failed := v_failed || v_ins;
    end;
    if v_res->>'reason' is distinct from 'op_not_supported' then
      perform private.sync_log(v_tenant, v_cid, v_type, v_ins, v_hash, v_res);
    end if;
    v_out := v_out || v_res;
  end loop;
  return jsonb_build_object('results', v_out);
end $f$;
revoke all on function api.inspection_sync(jsonb) from public, anon;
grant execute on function api.inspection_sync(jsonb) to authenticated;
drop function if exists private.sync_apply_findings(uuid, uuid, jsonb, jsonb, text[], jsonb);
drop function if exists private.sync_log(uuid, uuid, text, uuid, text, jsonb, timestamptz, integer);
create or replace function private.sync_log(p_tenant uuid, p_op uuid, p_type text, p_inspection uuid, p_hash text, p_result jsonb) returns void
language plpgsql security definer set search_path = '' as $f$
begin
  if auth.uid() is null or private.current_membership_id(p_tenant) is null then return; end if;
  insert into hse.sync_operations(tenant_id, client_op_id, user_id, op_type, inspection_id, payload_hash, result, reason)
  values (p_tenant, p_op, auth.uid(), p_type, p_inspection, p_hash, p_result, p_result->>'reason');
end $f$;
revoke all on function private.sync_log(uuid, uuid, text, uuid, text, jsonb) from public, anon, authenticated;
grant execute on function private.sync_log(uuid, uuid, text, uuid, text, jsonb) to authenticated;
alter table hse.sync_operations drop constraint if exists sync_operations_op_type_check;
alter table hse.sync_operations add constraint sync_operations_op_type_check check (op_type in ('start', 'answers', 'submit'));
alter table hse.sync_operations drop column if exists device_now_at_send;
alter table hse.sync_operations drop column if exists device_clock_skew_seconds;
alter table hse.findings drop constraint if exists findings_photo_refs_check;
alter table hse.findings drop column if exists photo_refs;

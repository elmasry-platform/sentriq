-- 072 (DRAFT, outside the approved stack): restore the 062 behaviour of private.sync_apply_op that 067 overwrote.
-- 067 rebuilt the function from the 061 text, so after 062 then 067 the sync op (a) refused a returned inspection (inspection_returned) and
-- (b) submitted inline, ignoring the 062 return rule, plan, review events and the 'reply' key. This function is the 067 text (findings op, same checks)
-- with the two 062 changes put back: status in (draft, returned), and submit through private.inspection_submit_apply with reply and confirm ids.
-- Needs 062 and 067 applied. Same signature, security invoker and grants as 067. No table change.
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
  if i.status not in ('draft', 'returned') then raise exception 'inspection_already_submitted' using errcode = 'SY001'; end if;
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
      coalesce((select array_agg(x) from jsonb_array_elements_text(coalesce(p_op->'confirmHiddenQuestionIds', '[]'::jsonb)) x), '{}'));
  end if;
  raise exception 'op_not_supported' using errcode = 'SY001';
end $f$;

revoke all on function private.sync_apply_op(jsonb) from public, anon, authenticated;
grant execute on function private.sync_apply_op(jsonb) to authenticated;

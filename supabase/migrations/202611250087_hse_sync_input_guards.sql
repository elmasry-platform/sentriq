-- 087 (DRAFT, not applied): input guards for the sync op. Same signatures, same security mode, same grants. No table change.
-- 1) private.sync_apply_op, submit path: confirmHiddenQuestionIds that is not a JSON array (string, number, true, object, JSON null) used to raise 22023
--    (cannot extract elements from a scalar/object). It is now read as an empty list, like the findings path already did (067 line 142).
-- 2) private.sync_apply_op: expectedRevision must be a whole number of 1 to 9 digits. A decimal (1.5) raised 22P02 and a huge number raised 22003; now the same
--    expected_revision_required validation error as a missing value. (Small extra, same poison-pill class; Reviewer may drop this line.)
-- 3) private.sync_apply_findings: p_confirmed is read with coalesce(p_confirmed, '{}'): a NULL list made the hidden-question check evaluate to NULL and let the finding pass.
-- Everything else in both functions is the live text (sync_apply_op = 072, sync_apply_findings = 067; 073 did not change either). Needs 067 and 072 applied.

create or replace function private.sync_apply_findings(p_tenant uuid, p_inspection uuid, p_findings jsonb, p_remove jsonb, p_confirmed text[], p_def jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare
  v_me uuid := private.current_membership_id(p_tenant); i hse.inspections; f jsonb; v_errs jsonb := '[]'::jsonb; v_saved jsonb := '[]'::jsonb; v_removed jsonb := '[]'::jsonb;
  v_id uuid; v_q text; v_title text; v_desc text; v_pri text; v_photos text[]; v_n int; r text; v_hidden text[];
begin
  select * into i from hse.inspections where tenant_id = p_tenant and id = p_inspection;
  if auth.uid() is null or v_me is null or i.id is null or i.inspector_membership_id <> v_me or i.status <> 'draft' then
    raise exception 'evaluation_not_permitted' using errcode = '42501'; end if;
  if jsonb_typeof(p_findings) is distinct from 'array' then return jsonb_build_object('errors', jsonb_build_array(private.form_err('findings_not_an_array'))); end if;
  if jsonb_typeof(p_remove) is distinct from 'array' then return jsonb_build_object('errors', jsonb_build_array(private.form_err('remove_not_an_array'))); end if;
  if jsonb_array_length(p_findings) > 100 or jsonb_array_length(p_remove) > 100 then
    return jsonb_build_object('errors', jsonb_build_array(private.form_err('too_many_findings'))); end if;
  -- hidden state comes from the rules over the saved answers, so a hidden question with no answer is covered too
  select coalesce(array_agg(e.qid), '{}') into v_hidden from jsonb_each(private.form_visibility(p_def, i.answers)) e(qid, st) where (e.st->>'visible')::boolean is false;
  for f in select * from jsonb_array_elements(p_findings) loop
    if jsonb_typeof(f) is distinct from 'object' then v_errs := v_errs || private.form_err('finding_malformed'); continue; end if;
    begin v_id := (f->>'id')::uuid; exception when others then v_id := null; end;
    if v_id is null then v_errs := v_errs || private.form_err('finding_id_required'); continue; end if;
    v_q := nullif(f->>'questionId', '');
    v_title := btrim(coalesce(f->>'title', ''));
    v_desc := f->>'description';
    v_pri := coalesce(f->>'priority', 'medium');
    if jsonb_typeof(f->'title') is distinct from 'string' or private.form_reason_len(v_title) < 1 or char_length(v_title) > 200 then v_errs := v_errs || private.form_err('finding_title_invalid', v_q, v_id::text); end if;
    if v_desc is not null and (jsonb_typeof(f->'description') is distinct from 'string' or char_length(v_desc) > 4000) then v_errs := v_errs || private.form_err('finding_description_invalid', v_q, v_id::text); end if;
    if v_pri not in ('low', 'medium', 'high', 'critical') then v_errs := v_errs || private.form_err('finding_priority_invalid', v_q, v_id::text); end if;
    if v_q is not null and not exists (select 1 from jsonb_array_elements(p_def->'questions') q where q->>'id' = v_q) then
      v_errs := v_errs || private.form_err('finding_unknown_question', v_q, v_id::text); end if;
    if v_q is not null and v_q = any (v_hidden) and not (v_q = any (coalesce(p_confirmed, '{}'::text[]))) then v_errs := v_errs || private.form_err('finding_on_hidden_question', v_q, v_id::text); end if;
    v_photos := '{}';
    if f->'photoRefs' is not null and f->'photoRefs' <> 'null'::jsonb then
      if jsonb_typeof(f->'photoRefs') is distinct from 'array' or jsonb_array_length(f->'photoRefs') > 10
         or exists (select 1 from jsonb_array_elements(f->'photoRefs') p where jsonb_typeof(p) <> 'string' or char_length(p #>> '{}') not between 1 and 200) then
        v_errs := v_errs || private.form_err('finding_photo_refs_invalid', v_q, v_id::text);
      else select coalesce(array_agg(p #>> '{}'), '{}') into v_photos from jsonb_array_elements(f->'photoRefs') p; end if;
    end if;
    if jsonb_array_length(v_errs) > 0 and exists (select 1 from jsonb_array_elements(v_errs) e where e->>'detail' = v_id::text) then continue; end if;
    insert into hse.findings(id, tenant_id, site_id, inspection_id, question_id, title, description, priority, created_by, photo_refs)
    values (v_id, p_tenant, i.site_id, p_inspection, v_q, v_title, v_desc, v_pri, auth.uid(), v_photos)
    on conflict (id) do update set question_id = excluded.question_id, title = excluded.title, description = excluded.description,
      priority = excluded.priority, photo_refs = excluded.photo_refs, updated_at = now()
      where hse.findings.tenant_id = p_tenant and hse.findings.inspection_id = p_inspection and hse.findings.status = 'open' and hse.findings.created_by = auth.uid();
    get diagnostics v_n = row_count;
    if v_n <> 1 then v_errs := v_errs || private.form_err('finding_id_conflict', v_q, v_id::text); else v_saved := v_saved || to_jsonb(v_id); end if;
  end loop;
  for r in select x from jsonb_array_elements_text(p_remove) x loop
    begin v_id := r::uuid; exception when others then v_errs := v_errs || private.form_err('finding_id_required'); continue; end;
    delete from hse.findings f2 where f2.id = v_id and f2.tenant_id = p_tenant and f2.inspection_id = p_inspection and f2.status = 'open' and f2.created_by = auth.uid()
      and not exists (select 1 from hse.corrective_actions ca where ca.tenant_id = p_tenant and ca.finding_id = f2.id);
    get diagnostics v_n = row_count;
    if v_n <> 1 then v_errs := v_errs || private.form_err('finding_not_removable', null, v_id::text); else v_removed := v_removed || to_jsonb(v_id); end if;
  end loop;
  return jsonb_build_object('errors', v_errs, 'saved', v_saved, 'removed', v_removed);
end $f$;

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
  if jsonb_typeof(p_op->'expectedRevision') is distinct from 'number' or (p_op->>'expectedRevision') !~ '^[0-9]{1,9}$' then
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
      coalesce((select array_agg(x) from jsonb_array_elements_text(case when jsonb_typeof(p_op->'confirmHiddenQuestionIds') = 'array' then p_op->'confirmHiddenQuestionIds' else '[]'::jsonb end) x), '{}'));
  end if;
  raise exception 'op_not_supported' using errcode = 'SY001';
end $f$;

revoke all on function private.sync_apply_op(jsonb) from public, anon, authenticated;
grant execute on function private.sync_apply_op(jsonb) to authenticated;
revoke all on function private.sync_apply_findings(uuid, uuid, jsonb, jsonb, text[], jsonb) from public, anon, authenticated;
grant execute on function private.sync_apply_findings(uuid, uuid, jsonb, jsonb, text[], jsonb) to authenticated;

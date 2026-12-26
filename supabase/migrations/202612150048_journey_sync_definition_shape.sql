-- A journey form keeps its questions inside sections[].questions[]. The sync path could not work
-- for one at all, for two separate reasons:
--
--   1. private.inspection_evaluate looked for a top-level definition->'questions', so every answer
--      to a journey form came back question_unknown. The same evaluator serves the sync submit op.
--   2. The sync op guards only accepted an inspection in 'draft', and api.hse_inspection_start
--      moves a journey inspection to 'in_progress' in the same transaction, so the sync path
--      refused a journey inspection as already submitted before it looked at any answer.
--
-- The older journey pair works because api.hse_inspection_start flattens the sections itself.
-- Here private.form_questions reads both shapes and the evaluator and visibility pass take their
-- question list from it, and the sync guards admit the journey's in_progress state alongside draft
-- and returned. A flat form behaves exactly as before.
begin;

create or replace function private.form_questions(p_definition jsonb) returns jsonb
language sql immutable set search_path = '' as $f$
  select case
    when jsonb_typeof(p_definition->'questions') = 'array' then p_definition->'questions'
    when jsonb_typeof(p_definition->'sections') = 'array' then coalesce((
      select jsonb_agg(q order by si.ord, qi.ord)
        from jsonb_array_elements(p_definition->'sections') with ordinality si(sec, ord)
        cross join lateral jsonb_array_elements(coalesce(sec->'questions', '[]'::jsonb)) with ordinality qi(q, ord)), '[]'::jsonb)
    else '[]'::jsonb
  end
$f$;

revoke all on function private.form_questions(jsonb) from public, anon;
grant execute on function private.form_questions(jsonb) to authenticated, service_role;

create or replace function private.form_visibility(p_definition jsonb, p_answers jsonb) returns jsonb
language plpgsql immutable set search_path = '' as $f$
declare
  v_map jsonb := '{}'::jsonb; v_types jsonb := '{}'::jsonb; v_q jsonb; v_r jsonb; v_id text;
  v_has_show boolean; v_show_match boolean; v_hide_ids jsonb; v_show_ids jsonb; v_req boolean; v_ev boolean; v_visible boolean;
  v_matched boolean; v_ans jsonb; v_out jsonb := '{}'::jsonb;
begin
  select coalesce(jsonb_object_agg(a->>'questionId', a->'value'), '{}'::jsonb) into v_map
    from jsonb_array_elements(coalesce(p_answers, '[]'::jsonb)) a;
  for v_q in select * from jsonb_array_elements(private.form_questions(p_definition)) loop
    v_types := v_types || jsonb_build_object(v_q->>'id', v_q->>'type');
  end loop;
  for v_q in select * from jsonb_array_elements(private.form_questions(p_definition)) loop
    v_id := v_q->>'id'; v_has_show := false; v_show_match := false; v_hide_ids := '[]'::jsonb; v_show_ids := '[]'::jsonb;
    v_req := coalesce((v_q->>'required')::boolean, false); v_ev := false;
    for v_r in select r from jsonb_array_elements(private.form_questions(p_definition)) o, jsonb_array_elements(coalesce(o->'conditions', '[]'::jsonb)) r
        where r->>'targetQuestionId' = v_id loop
      v_matched := private.form_condition_matches(v_r, v_map->(v_r->>'sourceQuestionId'), v_types->>(v_r->>'sourceQuestionId'));
      if v_r->>'effect' = 'show' then v_has_show := true; v_show_ids := v_show_ids || to_jsonb(v_r->>'id'); if v_matched then v_show_match := true; end if;
      elsif v_r->>'effect' = 'hide' and v_matched then v_hide_ids := v_hide_ids || to_jsonb(v_r->>'id');
      elsif v_r->>'effect' = 'require' and v_matched then v_req := true;
      elsif v_r->>'effect' = 'require_evidence' and v_matched then v_ev := true;
      end if;
    end loop;
    v_visible := (not v_has_show or v_show_match) and jsonb_array_length(v_hide_ids) = 0;
    v_out := v_out || jsonb_build_object(v_id, jsonb_build_object('visible', v_visible, 'required', v_req, 'evidenceRequired', v_ev,
      'hiddenBy', case when v_visible then '[]'::jsonb when jsonb_array_length(v_hide_ids) > 0 then v_hide_ids else v_show_ids end));
  end loop;
  return v_out;
end $f$;

create or replace function private.inspection_evaluate(p_definition jsonb, p_answers jsonb, p_strict boolean) returns jsonb
language plpgsql immutable set search_path = '' as $f$
declare
  v_vis jsonb := private.form_visibility(p_definition, p_answers);
  v_qs jsonb := private.form_questions(p_definition);
  v_a jsonb; v_q jsonb; v_id text; v_type text; v_val jsonb; v_state jsonb; v_cfg jsonb; v_valid jsonb;
  v_kept jsonb := '[]'::jsonb; v_dropped jsonb := '[]'::jsonb; v_err jsonb := '[]'::jsonb; v_seen text[] := '{}';
  v_earned numeric := 0; v_max numeric := 0; v_w numeric; v_choice jsonb; v_c text; v_n numeric; v_ok boolean;
  v_min numeric; v_max_v numeric; v_txt text; v_scale int;
begin
  if p_answers is null or jsonb_typeof(p_answers) <> 'array' then
    return jsonb_build_object('kept','[]'::jsonb,'dropped','[]'::jsonb,'errors',jsonb_build_array(private.form_err('answers_not_an_array', null, null)),'score',null);
  end if;
  for v_a in select * from jsonb_array_elements(p_answers) loop
    v_id := v_a->>'questionId'; v_val := v_a->'value';
    if v_id is null or jsonb_typeof(v_a) <> 'object' then v_err := v_err || private.form_err('answer_malformed', v_id, null); continue; end if;
    if v_id = any (v_seen) then v_err := v_err || private.form_err('answer_duplicate', v_id, null); continue; end if;
    v_seen := v_seen || v_id;
    select q into v_q from jsonb_array_elements(v_qs) q where q->>'id' = v_id;
    if v_q is null then v_err := v_err || private.form_err('question_unknown', v_id, null); continue; end if;
    v_state := v_vis->v_id;
    if not (v_state->>'visible')::boolean then
      if not private.form_is_empty(v_val) then
        v_dropped := v_dropped || jsonb_build_object('questionId', v_id, 'ruleIds', v_state->'hiddenBy');
      end if;
      continue;
    end if;
    if private.form_is_empty(v_val) then continue; end if;
    v_type := v_q->>'type'; v_cfg := coalesce(v_q->'config', '{}'::jsonb); v_valid := coalesce(v_q->'validation', '{}'::jsonb);
    v_ok := true;
    if v_type in ('short_text','long_text') then
      v_ok := jsonb_typeof(v_val) = 'string';
      if v_ok then
        v_txt := v_val #>> '{}';
        if length(v_txt) > least(coalesce(nullif(v_valid->>'maxLength','')::int, nullif(v_cfg->>'maxLength','')::int, 20000), 20000) then v_err := v_err || private.form_err('answer_too_long', v_id, null); end if;
        if length(v_txt) < coalesce(nullif(v_cfg->>'minLength','')::int, 0) then v_err := v_err || private.form_err('answer_too_short', v_id, null); end if;
      end if;
    elsif v_type in ('integer','decimal') then
      v_ok := jsonb_typeof(v_val) = 'number';
      if v_ok then
        v_n := (v_val #>> '{}')::numeric;
        if v_type = 'integer' and v_n <> trunc(v_n) then v_err := v_err || private.form_err('answer_not_integer', v_id, null); end if;
        if v_type = 'decimal' then
          v_scale := coalesce(nullif(v_cfg->>'precision','')::int, 10);
          if v_n <> round(v_n, v_scale) then v_err := v_err || private.form_err('answer_precision_exceeded', v_id, null); end if;
        end if;
        v_min := nullif(v_valid->>'min','')::numeric; v_max_v := nullif(v_valid->>'max','')::numeric;
        if v_min is not null and v_n < v_min then v_err := v_err || private.form_err('answer_below_min', v_id, null); end if;
        if v_max_v is not null and v_n > v_max_v then v_err := v_err || private.form_err('answer_above_max', v_id, null); end if;
      end if;
    elsif v_type = 'boolean' then v_ok := jsonb_typeof(v_val) = 'boolean';
    elsif v_type = 'attestation' then v_ok := v_val = 'true'::jsonb;
    elsif v_type = 'date' then
      v_ok := jsonb_typeof(v_val) = 'string' and (v_val #>> '{}') ~ '^\d{4}-\d{2}-\d{2}$';
      if v_ok then
        begin
          if to_char((v_val #>> '{}')::date, 'YYYY-MM-DD') <> (v_val #>> '{}') then v_ok := false; end if;
        exception when others then v_ok := false;
        end;
      end if;
      if v_ok and nullif(v_cfg->>'minDate','') is not null and (v_val #>> '{}') < (v_cfg->>'minDate') then v_err := v_err || private.form_err('answer_before_min_date', v_id, null); end if;
      if v_ok and nullif(v_cfg->>'maxDate','') is not null and (v_val #>> '{}') > (v_cfg->>'maxDate') then v_err := v_err || private.form_err('answer_after_max_date', v_id, null); end if;
    elsif v_type = 'time' then
      v_ok := jsonb_typeof(v_val) = 'string' and (v_val #>> '{}') ~ '^([01]\d|2[0-3]):[0-5]\d$';
    elsif v_type = 'datetime' then
      v_ok := jsonb_typeof(v_val) = 'string';
      if v_ok then
        begin perform (v_val #>> '{}')::timestamptz; exception when others then v_ok := false; end;
      end if;
    elsif v_type = 'single_select' then
      v_ok := jsonb_typeof(v_val) = 'string' and exists (select 1 from jsonb_array_elements(coalesce(v_cfg->'choices','[]'::jsonb)) c where c->>'id' = (v_val #>> '{}'));
    elsif v_type = 'multi_select' then
      v_ok := jsonb_typeof(v_val) = 'array' and not exists (
        select 1 from jsonb_array_elements(v_val) e where jsonb_typeof(e) <> 'string'
          or not exists (select 1 from jsonb_array_elements(coalesce(v_cfg->'choices','[]'::jsonb)) c where c->>'id' = (e #>> '{}')))
        and (select count(distinct e) from jsonb_array_elements(v_val) e) = jsonb_array_length(v_val);
    elsif v_type in ('photo','file') then
      v_ok := jsonb_typeof(v_val) = 'array' and not exists (select 1 from jsonb_array_elements(v_val) e where jsonb_typeof(e) <> 'string')
        and jsonb_array_length(v_val) <= coalesce(nullif(v_cfg->>'maxFiles','')::int, 1000000);
    elsif v_type = 'signature' then v_ok := jsonb_typeof(v_val) = 'string' and length(v_val #>> '{}') > 0;
    elsif v_type = 'gps' then
      v_ok := jsonb_typeof(v_val) = 'object' and jsonb_typeof(v_val->'lat') = 'number' and jsonb_typeof(v_val->'lon') = 'number';
      if v_ok then v_ok := (v_val->>'lat')::numeric between -90 and 90 and (v_val->>'lon')::numeric between -180 and 180; end if;
    elsif v_type is null then
      -- A journey form's questions carry no type. The journey path stores their answers as
      -- free-form values and never type-checks them, so a scalar is accepted here as well.
      v_ok := jsonb_typeof(v_val) in ('string','number','boolean');
    else
      v_ok := false;
    end if;
    if not v_ok then v_err := v_err || private.form_err('answer_type_invalid', v_id, v_type); continue; end if;
    v_kept := v_kept || jsonb_build_array(jsonb_build_object('questionId', v_id, 'value', v_val));
  end loop;
  if p_strict then
    for v_q in select * from jsonb_array_elements(v_qs) loop
      v_id := v_q->>'id'; v_state := v_vis->v_id;
      if (v_state->>'visible')::boolean and (v_state->>'required')::boolean and v_q->>'type' <> 'instruction' and v_q->>'type' <> 'calculated'
         and not exists (select 1 from jsonb_array_elements(v_kept) k where k->>'questionId' = v_id) then
        v_err := v_err || private.form_err('answer_required', v_id, null);
      end if;
    end loop;
  end if;
  -- score: weight * choice score for single_select, weight when a boolean equals its pass value (visible, answered, included only)
  for v_q in select * from jsonb_array_elements(v_qs) loop
    v_id := v_q->>'id';
    if coalesce((v_q->'scoring'->>'included')::boolean, false) and coalesce((v_vis->v_id->>'visible')::boolean, false) then
      select k->'value' into v_val from jsonb_array_elements(v_kept) k where k->>'questionId' = v_id;
      v_w := coalesce(nullif(v_q->'scoring'->>'weight','')::numeric, 0);
      if v_val is null then
        if v_q->'scoring' ? 'passValue' and coalesce(v_q->'scoring'->>'denominator', 'answered') = 'all' then v_max := v_max + v_w; end if;
        continue;
      end if;
      if v_q->'scoring' ? 'passValue' then
        v_max := v_max + v_w;
        if v_val = (v_q->'scoring'->'passValue') then v_earned := v_earned + v_w; end if;
      elsif v_q->>'type' = 'single_select' then
        select c into v_choice from jsonb_array_elements(coalesce(v_q->'config'->'choices','[]'::jsonb)) c where c->>'id' = (v_val #>> '{}');
        if v_choice is not null and jsonb_typeof(v_choice->'score') = 'number' then
          v_earned := v_earned + v_w * (v_choice->>'score')::numeric;
          v_max := v_max + v_w * coalesce((select max((c->>'score')::numeric) from jsonb_array_elements(v_q->'config'->'choices') c where jsonb_typeof(c->'score') = 'number'), 0);
        end if;
      end if;
    end if;
  end loop;
  return jsonb_build_object('kept', v_kept, 'dropped', v_dropped, 'errors', v_err,
    'score', jsonb_build_object('earned', v_earned, 'max', v_max, 'percent', case when v_max > 0 then round(v_earned * 100 / v_max, 2) end));
end $f$;

create or replace function private.sync_apply_findings(p_tenant uuid, p_inspection uuid, p_findings jsonb, p_remove jsonb, p_confirmed text[], p_def jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare
  v_me uuid := private.current_membership_id(p_tenant); i hse.inspections; f jsonb; v_errs jsonb := '[]'::jsonb; v_saved jsonb := '[]'::jsonb; v_removed jsonb := '[]'::jsonb;
  v_id uuid; v_q text; v_title text; v_desc text; v_pri text; v_photos text[]; v_n int; r text; v_hidden text[];
begin
  select * into i from hse.inspections where tenant_id = p_tenant and id = p_inspection;
  if auth.uid() is null or v_me is null or i.id is null or i.inspector_membership_id <> v_me or i.status not in ('draft', 'in_progress') then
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
  if i.status not in ('draft', 'returned', 'in_progress') then raise exception 'inspection_already_submitted' using errcode = 'SY001'; end if;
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


-- A journey inspection is 'in_progress' from the moment it starts, and the base guard only let the
-- assigned inspector submit from 'draft' or 'returned'. Submitting from 'in_progress' now runs
-- exactly the checks the draft path runs: the same validation, the same hidden-answer findings
-- block, the same review plan, and the same refusal for anyone but the assigned inspector.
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


-- The response seed for a new inspection, from either definition shape.
--
-- A journey form is authored with its questions inside sections[].questions[]. The form library
-- shape keeps a top-level questions array and names the members of each section by questionIds or
-- by a question's sectionId. api.hse_inspection_start only read the first shape, so a form in the
-- second started with an empty responses array and the runner then had no question to address:
-- every answer came back unknown_question. This reads both, in section then question order, and
-- the section titles travel with each seeded response.
create or replace function private.form_response_seed(p_definition jsonb) returns jsonb
language sql immutable set search_path = '' as $f$
  select coalesce(jsonb_agg(jsonb_build_object(
    'questionId', x.q->>'id', 'questionCode', x.q->>'code',
    'sectionTitleEn', x.sec_en, 'sectionTitleAr', x.sec_ar,
    'promptEn', x.q->>'promptEn', 'promptAr', x.q->>'promptAr',
    'value', '', 'flagged', false, 'flagNote', null,
    'suggestedSeverity', coalesce(x.q->>'defaultFindingSeverity', 'medium'),
    'evidence', '[]'::jsonb) order by x.ord), '[]'::jsonb)
  from (
    select q, sec->>'titleEn' as sec_en, sec->>'titleAr' as sec_ar, si.ord * 1000 + qi.ord as ord
      from jsonb_array_elements(coalesce(p_definition->'sections', '[]'::jsonb)) with ordinality si(sec, ord)
      cross join lateral jsonb_array_elements(coalesce(sec->'questions', '[]'::jsonb)) with ordinality qi(q, ord)
     where jsonb_typeof(p_definition->'questions') is distinct from 'array'
    union all
    select q, coalesce(sx.s->>'titleEn', ''), coalesce(sx.s->>'titleAr', ''), qi.ord
      from jsonb_array_elements(p_definition->'questions') with ordinality qi(q, ord)
      left join lateral (
        select s from jsonb_array_elements(coalesce(p_definition->'sections', '[]'::jsonb)) s
         where s->>'id' = q->>'sectionId'
            or exists (select 1 from jsonb_array_elements(coalesce(s->'questionIds', '[]'::jsonb)) qid
                        where qid #>> '{}' = q->>'id')
         order by s->>'id' limit 1) sx on true
     where jsonb_typeof(p_definition->'questions') = 'array'
  ) x
$f$;

revoke all on function private.form_response_seed(jsonb) from public, anon;
grant execute on function private.form_response_seed(jsonb) to authenticated, service_role;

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
  v_code := private.next_code('inspection', p_tenant);

  v_resp := private.form_response_seed(f.definition);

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

-- 043 pinned every SECURITY DEFINER routine to an empty search_path, and replacing the body above
-- would otherwise restore the inline one from 202612150024 and fail the security catalog check.
alter function api.hse_inspection_start(uuid, uuid, uuid, text, uuid, text) set search_path = '';

commit;

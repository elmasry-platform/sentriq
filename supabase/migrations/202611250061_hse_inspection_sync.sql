-- 061 (HSE M03): inspection answers, server-side evaluation and idempotent offline sync.
-- Answers are a jsonb array [{questionId, value}] stored on hse.inspections. The server evaluates them against the
-- PINNED published snapshot (form_version_id), never against the template: visibility, required, types, ranges,
-- choice keys. Hidden answers are dropped (kept on the device only), and the dropped list with the rule that hid
-- each question is stored and audited at submit. A finding on a hidden question is never deleted.
-- Visibility is computed from the raw answers, hidden ones included, in one pass with no chaining (same as the UI evaluator).
-- Roll back with supabase/rollbacks/202611250061_hse_inspection_sync.rollback.sql.

create or replace function private.form_is_empty(p_value jsonb) returns boolean language sql immutable set search_path = '' as $f$
  select p_value is null or p_value = 'null'::jsonb or p_value = '""'::jsonb or p_value = '[]'::jsonb
$f$;

-- One rule against one answer. Same semantics as the UI evaluator (domain.ts conditionMatches).
create or replace function private.form_condition_matches(p_rule jsonb, p_answer jsonb, p_source_type text) returns boolean
language plpgsql immutable set search_path = '' as $f$
declare v_op text := p_rule->>'operator'; v_val jsonb := p_rule->'value'; a numeric; b numeric;
begin
  if v_op = 'is_empty' then return private.form_is_empty(p_answer); end if;
  if v_op = 'is_not_empty' then return not private.form_is_empty(p_answer); end if;
  if v_op in ('equals','not_equals') then
    if p_answer is not null and jsonb_typeof(p_answer) = 'array' then
      return (p_answer @> jsonb_build_array(v_val)) = (v_op = 'equals');
    end if;
    return (p_answer is not distinct from v_val) = (v_op = 'equals');
  end if;
  if v_op = 'contains' then
    if p_answer is not null and jsonb_typeof(p_answer) = 'array' then return p_answer @> jsonb_build_array(v_val); end if;
    return p_answer is not null and jsonb_typeof(p_answer) = 'string' and position((v_val #>> '{}') in (p_answer #>> '{}')) > 0;
  end if;
  if v_op in ('greater_than','less_than') then
    if p_answer is null or private.form_is_empty(p_answer) then return false; end if;
    begin
      if p_source_type = 'time' then
        a := split_part(p_answer #>> '{}', ':', 1)::numeric * 60 + split_part(p_answer #>> '{}', ':', 2)::numeric;
        b := split_part(v_val #>> '{}', ':', 1)::numeric * 60 + split_part(v_val #>> '{}', ':', 2)::numeric;
      elsif p_source_type in ('date','datetime') then
        a := extract(epoch from (p_answer #>> '{}')::timestamptz); b := extract(epoch from (v_val #>> '{}')::timestamptz);
      else
        a := (p_answer #>> '{}')::numeric; b := (v_val #>> '{}')::numeric;
      end if;
    exception when others then return false;
    end;
    return case when v_op = 'greater_than' then a > b else a < b end;
  end if;
  return false;
end $f$;

-- Visibility, required and evidence-required for every question, from the raw answers (one pass, no chaining,
-- same as the UI). Returns {questionId: {visible, required, evidenceRequired, hiddenBy}}; hiddenBy lists the rule
-- ids responsible when the question is hidden.
create or replace function private.form_visibility(p_definition jsonb, p_answers jsonb) returns jsonb
language plpgsql immutable set search_path = '' as $f$
declare
  v_map jsonb := '{}'::jsonb; v_types jsonb := '{}'::jsonb; v_q jsonb; v_r jsonb; v_id text;
  v_has_show boolean; v_show_match boolean; v_hide_ids jsonb; v_show_ids jsonb; v_req boolean; v_ev boolean; v_visible boolean;
  v_matched boolean; v_ans jsonb; v_out jsonb := '{}'::jsonb;
begin
  select coalesce(jsonb_object_agg(a->>'questionId', a->'value'), '{}'::jsonb) into v_map
    from jsonb_array_elements(coalesce(p_answers, '[]'::jsonb)) a;
  for v_q in select * from jsonb_array_elements(coalesce(p_definition->'questions', '[]'::jsonb)) loop
    v_types := v_types || jsonb_build_object(v_q->>'id', v_q->>'type');
  end loop;
  for v_q in select * from jsonb_array_elements(coalesce(p_definition->'questions', '[]'::jsonb)) loop
    v_id := v_q->>'id'; v_has_show := false; v_show_match := false; v_hide_ids := '[]'::jsonb; v_show_ids := '[]'::jsonb;
    v_req := coalesce((v_q->>'required')::boolean, false); v_ev := false;
    for v_r in select r from jsonb_array_elements(coalesce(p_definition->'questions', '[]'::jsonb)) o, jsonb_array_elements(coalesce(o->'conditions', '[]'::jsonb)) r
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

-- Server evaluation of an answer set against a pinned snapshot definition.
-- Returns {kept: [...], dropped: [{questionId, ruleIds, effect}], errors: [{code, question_id, detail}], score: {earned, max, percent}}.
-- p_strict = false (draft save): unknown ids, wrong types, bad ranges and bad choice keys are errors; missing required
-- answers are not. p_strict = true (submit): required answers of visible questions must be present too.
-- Hidden answers are dropped from kept and listed in dropped (with the rule ids that hid the question).
create or replace function private.inspection_evaluate(p_definition jsonb, p_answers jsonb, p_strict boolean) returns jsonb
language plpgsql immutable set search_path = '' as $f$
declare
  v_vis jsonb := private.form_visibility(p_definition, p_answers);
  v_qs jsonb := coalesce(p_definition->'questions', '[]'::jsonb);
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

-- Pure helpers, called by the invoker-rights sync function.
revoke all on function private.form_is_empty(jsonb), private.form_condition_matches(jsonb, jsonb, text), private.form_visibility(jsonb, jsonb),
  private.inspection_evaluate(jsonb, jsonb, boolean) from public, anon, authenticated;
grant execute on function private.form_is_empty(jsonb), private.form_condition_matches(jsonb, jsonb, text), private.form_visibility(jsonb, jsonb),
  private.inspection_evaluate(jsonb, jsonb, boolean) to authenticated;

-- Sync log: one row per client operation id. Written only by the sync function (definer helpers); users can read their own rows.
create table if not exists hse.sync_operations (
  tenant_id uuid not null references core.tenants(id) on delete restrict,
  client_op_id uuid not null,
  user_id uuid not null,
  op_type text not null check (op_type in ('start','answers','submit')),
  inspection_id uuid,
  payload_hash text not null,
  result jsonb not null,
  reason text,
  received_at timestamptz not null default now(),
  primary key (tenant_id, client_op_id)
);
alter table hse.sync_operations enable row level security;
alter table hse.sync_operations force row level security;
drop policy if exists sync_operations_read on hse.sync_operations;
create policy sync_operations_read on hse.sync_operations for select to authenticated
  using (user_id = (select auth.uid()) and not (select private.is_platform_operator()));
revoke all on hse.sync_operations from public, anon, authenticated;
grant select on hse.sync_operations to authenticated;

-- Server evaluation of an inspection at its last save/submit. Written only by the sync function.
create table if not exists hse.inspection_evaluations (
  tenant_id uuid not null references core.tenants(id) on delete restrict,
  inspection_id uuid not null,
  revision integer not null,
  dropped jsonb not null default '[]'::jsonb,
  confirmed_hidden_findings text[] not null default '{}',
  score jsonb,
  evaluated_at timestamptz not null default now(),
  primary key (tenant_id, inspection_id),
  foreign key (tenant_id, inspection_id) references hse.inspections(tenant_id, id) on delete restrict
);
alter table hse.inspection_evaluations enable row level security;
alter table hse.inspection_evaluations force row level security;
drop policy if exists inspection_evaluations_read on hse.inspection_evaluations;
create policy inspection_evaluations_read on hse.inspection_evaluations for select to authenticated
  using (not (select private.is_platform_operator()) and exists (select 1 from hse.inspections i where i.tenant_id = inspection_evaluations.tenant_id and i.id = inspection_evaluations.inspection_id
    and i.inspector_membership_id is distinct from private.current_membership_id(i.tenant_id)));
revoke all on hse.inspection_evaluations from public, anon, authenticated;
grant select on hse.inspection_evaluations to authenticated;
drop trigger if exists audit_row_change on hse.inspection_evaluations;
create trigger audit_row_change after insert or update or delete on hse.inspection_evaluations for each row execute function private.audit_row_change();

create or replace function private.sync_log(p_tenant uuid, p_op uuid, p_type text, p_inspection uuid, p_hash text, p_result jsonb) returns void
language plpgsql security definer set search_path = '' as $f$
begin
  if auth.uid() is null or private.current_membership_id(p_tenant) is null then return; end if;
  insert into hse.sync_operations(tenant_id, client_op_id, user_id, op_type, inspection_id, payload_hash, result, reason)
  values (p_tenant, p_op, auth.uid(), p_type, p_inspection, p_hash, p_result, p_result->>'reason');
end $f$;
create or replace function private.sync_finding_questions(p_tenant uuid, p_inspection uuid) returns text[]
language sql stable security definer set search_path = '' as $f$
  select coalesce(array_agg(distinct f.question_id), '{}') from hse.findings f
   where f.tenant_id = p_tenant and f.inspection_id = p_inspection and f.question_id is not null
$f$;
create or replace function private.sync_save_evaluation(p_tenant uuid, p_inspection uuid, p_revision int, p_dropped jsonb, p_confirmed text[], p_score jsonb) returns void
language plpgsql security definer set search_path = '' as $f$
declare v_me uuid := private.current_membership_id(p_tenant);
begin
  if auth.uid() is null or v_me is null or not exists (select 1 from hse.inspections i where i.tenant_id = p_tenant and i.id = p_inspection and i.inspector_membership_id = v_me) then
    raise exception 'evaluation_not_permitted' using errcode = '42501';
  end if;
  insert into hse.inspection_evaluations(tenant_id, inspection_id, revision, dropped, confirmed_hidden_findings, score)
  values (p_tenant, p_inspection, p_revision, p_dropped, p_confirmed, p_score)
  on conflict (tenant_id, inspection_id) do update set revision = excluded.revision, dropped = excluded.dropped,
    confirmed_hidden_findings = excluded.confirmed_hidden_findings, score = excluded.score, evaluated_at = now();
  -- the submit audit: which questions were dropped, which rule hid each, which hidden findings were confirmed
  insert into audit.events(tenant_id, actor_user_id, actor_membership_id, scope_kind, action_key, record_type, record_id, summary)
  values (p_tenant, auth.uid(), v_me, 'tenant', 'hse.inspection.submit', 'hse.inspections', p_inspection,
    jsonb_build_object('revision', p_revision, 'dropped', p_dropped, 'confirmed_hidden_findings', to_jsonb(p_confirmed)));
end $f$;
revoke all on function private.sync_log(uuid,uuid,text,uuid,text,jsonb), private.sync_finding_questions(uuid,uuid),
  private.sync_save_evaluation(uuid,uuid,int,jsonb,text[],jsonb) from public, anon, authenticated;
grant execute on function private.sync_log(uuid,uuid,text,uuid,text,jsonb), private.sync_finding_questions(uuid,uuid),
  private.sync_save_evaluation(uuid,uuid,int,jsonb,text[],jsonb) to authenticated;

-- One switch: may an inspection that was started on a version finish after its template is retired or archived? Default yes
-- (it finishes on its pinned version; only new starts are refused). Changing it needs a new migration. Decision pending Mohamed.
create or replace function private.inspection_finish_on_retired_allowed() returns boolean language sql immutable set search_path = '' as $f$ select true $f$;
revoke all on function private.inspection_finish_on_retired_allowed() from public, anon, authenticated;
grant execute on function private.inspection_finish_on_retired_allowed() to authenticated;

-- One operation. Runs inside the caller's sub-transaction; raises SY001 with the reason as message and an errors list as detail.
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

-- api.inspection_sync: ordered batch, one sub-transaction per op, idempotent on (tenant, clientOpId).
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

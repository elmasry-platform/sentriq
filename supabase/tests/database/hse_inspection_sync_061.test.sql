-- 061 (HSE M03): evaluator, sync log and api.inspection_sync. The test embeds the rollback and the migration
-- (checked against the files by scripts/check_061_embed.sh). Needs 058, 059 and 060 applied. Rolled back at the end.
begin;
select extensions.plan(101);
grant usage on schema extensions to anon, authenticated, service_role;
insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at) select ('e0000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','m-'||i||'@example.test',now(),now(),now() from generate_series(1,8) i;
select private.bootstrap_platform_owner('e0000000-0000-0000-0000-000000000001');
insert into core.tenants(id,name,created_by) values ('e1000000-0000-0000-0000-00000000000a','M58','e0000000-0000-0000-0000-000000000001'),('e1000000-0000-0000-0000-00000000000b','M58 other','e0000000-0000-0000-0000-000000000001');
insert into iam.memberships(id,tenant_id,user_id,member_role,email,status) values
('e2000000-0000-0000-0000-000000000002','e1000000-0000-0000-0000-00000000000a','e0000000-0000-0000-0000-000000000002','company_superadmin','m-2@example.test','active'),
('e2000000-0000-0000-0000-000000000003','e1000000-0000-0000-0000-00000000000a','e0000000-0000-0000-0000-000000000003','company_superadmin','m-3@example.test','active'),
('e2000000-0000-0000-0000-000000000004','e1000000-0000-0000-0000-00000000000a','e0000000-0000-0000-0000-000000000004','employee','m-4@example.test','active'),
('e2000000-0000-0000-0000-000000000005','e1000000-0000-0000-0000-00000000000a','e0000000-0000-0000-0000-000000000005','company_superadmin','m-5@example.test','active'),
('e2000000-0000-0000-0000-000000000008','e1000000-0000-0000-0000-00000000000a','e0000000-0000-0000-0000-000000000008','company_superadmin','m-8@example.test','active'),
('e2000000-0000-0000-0000-000000000006','e1000000-0000-0000-0000-00000000000b','e0000000-0000-0000-0000-000000000006','company_superadmin','m-6@example.test','active');
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment) values ('e1000000-0000-0000-0000-00000000000a','hse',now()-interval '1 day',now()+interval '30 days','e0000000-0000-0000-0000-000000000001','M58 fixture','complimentary'),('e1000000-0000-0000-0000-00000000000b','hse',now()-interval '1 day',now()+interval '30 days','e0000000-0000-0000-0000-000000000001','M58 fixture','complimentary');
create function extensions.d61() returns jsonb language sql immutable as $f$ select $j${"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q4", "q5", "q6"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 2, "included": true}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q4", "sectionId": "s1", "type": "boolean", "title": {"en": "q4", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": true, "passValue": true}}, {"id": "q5", "sectionId": "s1", "type": "short_text", "title": {"en": "q5", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r3", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q5", "effect": "require"}], "scoring": {"weight": 1, "included": false}}, {"id": "q6", "sectionId": "s1", "type": "short_text", "title": {"en": "q6", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r4", "sourceQuestionId": "q1", "operator": "equals", "value": "yes", "targetQuestionId": "q6", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}]}$j$::jsonb $f$;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
-- BEGIN EMBEDDED 061 ROLLBACK
-- Rollback of 061. Drops the sync log and the stored evaluations (their data is lost); inspections and their answers stay.
drop function if exists api.inspection_sync(jsonb);
drop function if exists private.sync_apply_op(jsonb);
drop function if exists private.sync_save_evaluation(uuid, uuid, int, jsonb, text[], jsonb);
drop function if exists private.sync_finding_questions(uuid, uuid);
drop function if exists private.sync_log(uuid, uuid, text, uuid, text, jsonb);
drop table if exists hse.inspection_evaluations;
drop table if exists hse.sync_operations;
drop function if exists private.inspection_evaluate(jsonb, jsonb, boolean);
drop function if exists private.form_visibility(jsonb, jsonb);
drop function if exists private.form_condition_matches(jsonb, jsonb, text);
drop function if exists private.form_is_empty(jsonb);
-- END EMBEDDED 061 ROLLBACK
reset role;
-- BEGIN EMBEDDED 061
-- 061 (HSE M03): inspection answers, server-side evaluation and idempotent offline sync.
-- Answers are a jsonb array [{questionId, value}] stored on hse.inspections. The server evaluates them against the
-- PINNED published snapshot (form_version_id), never against the template: visibility, required, types, ranges,
-- choice keys. Hidden answers are dropped (kept on the device only), and the dropped list with the rule that hid
-- each question is stored and audited at submit. A finding on a hidden question is never deleted.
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
        if length(v_txt) > coalesce(nullif(v_valid->>'maxLength','')::int, nullif(v_cfg->>'maxLength','')::int, 100000) then v_err := v_err || private.form_err('answer_too_long', v_id, null); end if;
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
  using (not (select private.is_platform_operator()) and exists (select 1 from hse.inspections i where i.tenant_id = inspection_evaluations.tenant_id and i.id = inspection_evaluations.inspection_id));
revoke all on hse.inspection_evaluations from public, anon, authenticated;
grant select on hse.inspection_evaluations to authenticated;
drop trigger if exists audit_row_change on hse.inspection_evaluations;
create trigger audit_row_change after insert or update or delete on hse.inspection_evaluations for each row execute function private.audit_row_change();

create or replace function private.sync_log(p_tenant uuid, p_op uuid, p_type text, p_inspection uuid, p_hash text, p_result jsonb) returns void
language sql security definer set search_path = '' as $f$
  insert into hse.sync_operations(tenant_id, client_op_id, user_id, op_type, inspection_id, payload_hash, result, reason)
  values (p_tenant, p_op, auth.uid(), p_type, p_inspection, p_hash, p_result, p_result->>'reason')
$f$;
create or replace function private.sync_finding_questions(p_tenant uuid, p_inspection uuid) returns text[]
language sql stable security definer set search_path = '' as $f$
  select coalesce(array_agg(distinct f.question_id), '{}') from hse.findings f
   where f.tenant_id = p_tenant and f.inspection_id = p_inspection and f.question_id is not null
$f$;
create or replace function private.sync_save_evaluation(p_tenant uuid, p_inspection uuid, p_revision int, p_dropped jsonb, p_confirmed text[], p_score jsonb) returns void
language sql security definer set search_path = '' as $f$
  insert into hse.inspection_evaluations(tenant_id, inspection_id, revision, dropped, confirmed_hidden_findings, score)
  values (p_tenant, p_inspection, p_revision, p_dropped, p_confirmed, p_score)
  on conflict (tenant_id, inspection_id) do update set revision = excluded.revision, dropped = excluded.dropped,
    confirmed_hidden_findings = excluded.confirmed_hidden_findings, score = excluded.score, evaluated_at = now()
$f$;
revoke all on function private.sync_log(uuid,uuid,text,uuid,text,jsonb), private.sync_finding_questions(uuid,uuid),
  private.sync_save_evaluation(uuid,uuid,int,jsonb,text[],jsonb) from public, anon, authenticated;
grant execute on function private.sync_log(uuid,uuid,text,uuid,text,jsonb), private.sync_finding_questions(uuid,uuid),
  private.sync_save_evaluation(uuid,uuid,int,jsonb,text[],jsonb) to authenticated;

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
  select * into i from hse.inspections where tenant_id = v_tenant and id = v_ins;
  if i.id is null then raise exception 'assignment_revoked' using errcode = 'SY001'; end if;
  if i.inspector_membership_id <> v_me and not private.can_manage_tenant(v_tenant) then raise exception 'assignment_revoked' using errcode = 'SY001'; end if;
  if not private.can_access_hse(v_tenant, 'hse.inspections.create', i.site_id, true) then raise exception 'site_access_lost' using errcode = 'SY001'; end if;
  if i.status <> 'draft' then
    raise exception '%', case when i.status = 'returned' then 'inspection_returned' else 'inspection_already_submitted' end using errcode = 'SY001'; end if;
  if p_op ? 'expectedRevision' and (p_op->>'expectedRevision')::int <> i.revision then raise exception 'revision_conflict' using errcode = 'SY001'; end if;
  select * into v from hse.form_versions where tenant_id = v_tenant and template_id = i.template_id and id = i.form_version_id;
  v_def := v.snapshot->'definition';
  if v_type = 'answers' then
    if jsonb_typeof(p_op->'answers') is distinct from 'array' then raise exception 'validation_failed' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('answers_not_an_array'))::text; end if;
    select coalesce(jsonb_agg(m), '[]'::jsonb) into v_merged from (
      select o as m from jsonb_array_elements(i.answers) o where not exists (select 1 from jsonb_array_elements(p_op->'answers') n where n->>'questionId' = o->>'questionId')
      union all select n from jsonb_array_elements(p_op->'answers') n where jsonb_typeof(n) = 'object' and n->'value' is not null and n->'value' <> 'null'::jsonb) s;
    v_ev := private.inspection_evaluate(v_def, v_merged, false);
    if jsonb_array_length(v_ev->'errors') > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = (v_ev->'errors')::text; end if;
    update hse.inspections set answers = v_merged, revision = revision + 1 where tenant_id = v_tenant and id = v_ins returning revision into v_rev;
    return jsonb_build_object('inspectionId', v_ins, 'revision', v_rev, 'hidden', v_ev->'dropped');
  elsif v_type = 'submit' then
    select * into t from hse.form_templates where tenant_id = v_tenant and id = i.template_id;
    if t.status in ('retired', 'archived') then raise exception 'template_version_retired_or_missing' using errcode = 'SY001'; end if;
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
    return jsonb_build_object('inspectionId', v_ins, 'revision', v_rev, 'dropped', v_ev->'dropped', 'score', v_ev->'score');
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
-- END EMBEDDED 061
reset role;
insert into core.sites(id,tenant_id,name,code) values ('e3000000-0000-0000-0000-0000000000a1','e1000000-0000-0000-0000-00000000000a','Site A','SA1');
grant execute on function extensions.d61() to authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t61.t', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"T61","ar":"س"}','Safety',extensions.d61())::text, true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_submit_for_approval(current_setting('t61.t')::uuid,1,'first version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((api.form_approve_publish(current_setting('t61.t')::uuid,1)), 1, 'S00 positive control: the template is published as version 1');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select count(*)::int from hse.form_versions where template_id=current_setting('t61.t')::uuid)), 1, 'S00b one published version exists');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is((private.form_condition_matches('{"operator": "equals", "value": "no"}'::jsonb,'"no"'::jsonb,'null')), true, 'E01 equals matches');
select extensions.is((private.form_condition_matches('{"operator": "not_equals", "value": "no"}'::jsonb,'"yes"'::jsonb,'null')), true, 'E02 not_equals matches');
select extensions.is((private.form_condition_matches('{"operator": "contains", "value": "a"}'::jsonb,'["a", "b"]'::jsonb,'null')), true, 'E03 contains on an array');
select extensions.is((private.form_condition_matches('{"operator": "contains", "value": "ell"}'::jsonb,'"hello"'::jsonb,'null')), true, 'E04 contains on a string');
select extensions.is((private.form_condition_matches('{"operator": "greater_than", "value": 2}'::jsonb,'10'::jsonb,'integer')), true, 'E05 greater_than is numeric (10 > 2)');
select extensions.is((private.form_condition_matches('{"operator": "greater_than", "value": "2"}'::jsonb,'"10:00"'::jsonb,'time')), false, 'E06a time compares as minutes: "2" is not a time so no match, not an error');
select extensions.is((private.form_condition_matches('{"operator": "greater_than", "value": "02:00"}'::jsonb,'"10:00"'::jsonb,'time')), true, 'E06b time compares as minutes (10:00 > 02:00)');
select extensions.is((private.form_condition_matches('{"operator": "greater_than", "value": "2026-01-02"}'::jsonb,'"2026-03-01"'::jsonb,'date')), true, 'E07 dates compare as dates');
select extensions.is((private.form_condition_matches('{"operator": "is_empty"}'::jsonb,'[]'::jsonb,'null')), true, 'E08 is_empty on an empty array');
select extensions.is((private.form_condition_matches('{"operator": "is_not_empty"}'::jsonb,'"x"'::jsonb,'null')), true, 'E09 is_not_empty');
select extensions.is((private.form_condition_matches('{"operator": "greater_than", "value": 5}'::jsonb,'"abc"'::jsonb,'integer')), false, 'E10 a non-numeric answer does not match and does not raise');
select extensions.is((private.form_condition_matches('{"operator": "less_than", "value": 5}'::jsonb,'3'::jsonb,'integer')), true, 'E11 less_than');
select extensions.is((private.form_condition_matches('{"operator": "equals", "value": "no"}'::jsonb,'"yes"'::jsonb,'null')), false, 'E12 negative control: equals does not match a different value');
select extensions.is(((private.inspection_evaluate('{"questions": [{"id": "x", "sectionId": "s1", "type": "integer", "title": {"en": "x", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "x", "value": 1.5}]'::jsonb,true)->'errors'->0->>'code')), 'answer_not_integer', 'V01 an integer question refuses 1.5');
select extensions.is(((private.inspection_evaluate('{"questions": [{"id": "x", "sectionId": "s1", "type": "date", "title": {"en": "x", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "x", "value": "2026-02-30"}]'::jsonb,true)->'errors'->0->>'code')), 'answer_type_invalid', 'V02 an impossible date is refused');
select extensions.is(((private.inspection_evaluate('{"questions": [{"id": "x", "sectionId": "s1", "type": "time", "title": {"en": "x", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "x", "value": "24:00"}]'::jsonb,true)->'errors'->0->>'code')), 'answer_type_invalid', 'V03 time 24:00 is refused');
select extensions.is(((private.inspection_evaluate('{"questions": [{"id": "x", "sectionId": "s1", "type": "multi_select", "title": {"en": "x", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "x", "value": ["yes", "yes"]}]'::jsonb,true)->'errors'->0->>'code')), 'answer_type_invalid', 'V04 duplicate choices in a multi select are refused');
select extensions.is(((private.inspection_evaluate('{"questions": [{"id": "x", "sectionId": "s1", "type": "gps", "title": {"en": "x", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "x", "value": {"lat": 91, "lon": 0}}]'::jsonb,true)->'errors'->0->>'code')), 'answer_type_invalid', 'V05 latitude 91 is refused');
select extensions.is(((private.inspection_evaluate('{"questions": [{"id": "x", "sectionId": "s1", "type": "attestation", "title": {"en": "x", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "x", "value": false}]'::jsonb,true)->'errors'->0->>'code')), 'answer_type_invalid', 'V06 an attestation must be true');
select extensions.is((jsonb_array_length(private.inspection_evaluate('{"questions": [{"id": "x", "sectionId": "s1", "type": "instruction", "title": {"en": "x", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[]'::jsonb,true)->'errors')), 0, 'V07 a required instruction question needs no answer');
select extensions.is((jsonb_array_length(private.inspection_evaluate('{"questions": [{"id": "x", "sectionId": "s1", "type": "integer", "title": {"en": "x", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "x", "value": 3}]'::jsonb,true)->'errors')), 0, 'V08 positive control: a valid integer has no errors');
select extensions.is(((private.inspection_evaluate('{"questions": [{"id": "x", "sectionId": "s1", "type": "short_text", "title": {"en": "x", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"maxLength": 3}}]}'::jsonb,'[{"questionId": "x", "value": "abcd"}]'::jsonb,true)->'errors'->0->>'code')), 'answer_too_long', 'V09 validation.maxLength is enforced');
select extensions.is(((private.inspection_evaluate('{"questions": [{"id": "x", "sectionId": "s1", "type": "integer", "title": {"en": "x", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}]}'::jsonb,'[{"questionId": "x", "value": -1}]'::jsonb,true)->'errors'->0->>'code')), 'answer_below_min', 'V10 below min');
select extensions.is(((private.inspection_evaluate('{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q4", "q5", "q6"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 2, "included": true}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q4", "sectionId": "s1", "type": "boolean", "title": {"en": "q4", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": true, "passValue": true}}, {"id": "q5", "sectionId": "s1", "type": "short_text", "title": {"en": "q5", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r3", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q5", "effect": "require"}], "scoring": {"weight": 1, "included": false}}, {"id": "q6", "sectionId": "s1", "type": "short_text", "title": {"en": "q6", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r4", "sourceQuestionId": "q1", "operator": "equals", "value": "yes", "targetQuestionId": "q6", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "q1", "value": "yes"}, {"questionId": "q3", "value": 1}, {"questionId": "q4", "value": true}]'::jsonb,true)->'score'->>'percent')), '100.00', 'SCO01 score: weight 2 x choice score 1 plus pass value 1 gives 100 percent');
select extensions.is(((private.inspection_evaluate('{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q4", "q5", "q6"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 2, "included": true}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q4", "sectionId": "s1", "type": "boolean", "title": {"en": "q4", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": true, "passValue": true}}, {"id": "q5", "sectionId": "s1", "type": "short_text", "title": {"en": "q5", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r3", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q5", "effect": "require"}], "scoring": {"weight": 1, "included": false}}, {"id": "q6", "sectionId": "s1", "type": "short_text", "title": {"en": "q6", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r4", "sourceQuestionId": "q1", "operator": "equals", "value": "yes", "targetQuestionId": "q6", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "q1", "value": "no"}, {"questionId": "q3", "value": 1}, {"questionId": "q4", "value": false}]'::jsonb,true)->'score'->>'earned')), '0', 'SCO02 score: nothing earned for the fail answers');
select extensions.is(((private.inspection_evaluate('{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q4", "q5", "q6"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 2, "included": true}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q4", "sectionId": "s1", "type": "boolean", "title": {"en": "q4", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": true, "passValue": true}}, {"id": "q5", "sectionId": "s1", "type": "short_text", "title": {"en": "q5", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r3", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q5", "effect": "require"}], "scoring": {"weight": 1, "included": false}}, {"id": "q6", "sectionId": "s1", "type": "short_text", "title": {"en": "q6", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r4", "sourceQuestionId": "q1", "operator": "equals", "value": "yes", "targetQuestionId": "q6", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "q1", "value": "no"}, {"questionId": "q3", "value": 1}]'::jsonb,true)->'score'->>'max')), '2', 'SCO03 an unanswered pass-value question is left out of the max (denominator answered)');
select extensions.is((jsonb_array_length(private.inspection_evaluate('{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q4", "q5", "q6"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 2, "included": true}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q4", "sectionId": "s1", "type": "boolean", "title": {"en": "q4", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": true, "passValue": true}}, {"id": "q5", "sectionId": "s1", "type": "short_text", "title": {"en": "q5", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r3", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q5", "effect": "require"}], "scoring": {"weight": 1, "included": false}}, {"id": "q6", "sectionId": "s1", "type": "short_text", "title": {"en": "q6", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r4", "sourceQuestionId": "q1", "operator": "equals", "value": "yes", "targetQuestionId": "q6", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "q1", "value": "yes"}, {"questionId": "q3", "value": 1}, {"questionId": "q2", "value": "zz"}, {"questionId": "q6", "value": "zz"}]'::jsonb,true)->'dropped')), 2, 'AV01 two hidden answers (one by a show rule, one by a hide rule) are both listed as dropped');
select extensions.is(((private.inspection_evaluate('{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q4", "q5", "q6"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 2, "included": true}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q4", "sectionId": "s1", "type": "boolean", "title": {"en": "q4", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": true, "passValue": true}}, {"id": "q5", "sectionId": "s1", "type": "short_text", "title": {"en": "q5", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r3", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q5", "effect": "require"}], "scoring": {"weight": 1, "included": false}}, {"id": "q6", "sectionId": "s1", "type": "short_text", "title": {"en": "q6", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r4", "sourceQuestionId": "q1", "operator": "equals", "value": "yes", "targetQuestionId": "q6", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "q1", "value": "yes"}, {"questionId": "q3", "value": 1}, {"questionId": "q6", "value": "zz"}]'::jsonb,true)->'dropped'->0->'ruleIds'->>0)), 'r4', 'AV02 the dropped list carries the id of the hide rule');
select extensions.is((jsonb_array_length(private.inspection_evaluate('{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q4", "q5", "q6"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 2, "included": true}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q4", "sectionId": "s1", "type": "boolean", "title": {"en": "q4", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": true, "passValue": true}}, {"id": "q5", "sectionId": "s1", "type": "short_text", "title": {"en": "q5", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r3", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q5", "effect": "require"}], "scoring": {"weight": 1, "included": false}}, {"id": "q6", "sectionId": "s1", "type": "short_text", "title": {"en": "q6", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r4", "sourceQuestionId": "q1", "operator": "equals", "value": "yes", "targetQuestionId": "q6", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "q1", "value": "yes"}, {"questionId": "q3", "value": 1}, {"questionId": "q2", "value": 5}]'::jsonb,true)->'errors')), 0, 'AV03 an invalid value on a hidden question is not an error (it is dropped)');
select extensions.is((jsonb_array_length(private.inspection_evaluate('{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q4", "q5", "q6"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 2, "included": true}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q4", "sectionId": "s1", "type": "boolean", "title": {"en": "q4", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": true, "passValue": true}}, {"id": "q5", "sectionId": "s1", "type": "short_text", "title": {"en": "q5", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r3", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q5", "effect": "require"}], "scoring": {"weight": 1, "included": false}}, {"id": "q6", "sectionId": "s1", "type": "short_text", "title": {"en": "q6", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r4", "sourceQuestionId": "q1", "operator": "equals", "value": "yes", "targetQuestionId": "q6", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "q1", "value": "no"}, {"questionId": "q3", "value": 1}, {"questionId": "q2", "value": 5}]'::jsonb,true)->'errors')), 1, 'AV04 negative control: the same invalid value on a visible question is an error');
select extensions.is((jsonb_array_length(private.inspection_evaluate('{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q4", "q5", "q6"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 2, "included": true}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q4", "sectionId": "s1", "type": "boolean", "title": {"en": "q4", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": true, "passValue": true}}, {"id": "q5", "sectionId": "s1", "type": "short_text", "title": {"en": "q5", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r3", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q5", "effect": "require"}], "scoring": {"weight": 1, "included": false}}, {"id": "q6", "sectionId": "s1", "type": "short_text", "title": {"en": "q6", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r4", "sourceQuestionId": "q1", "operator": "equals", "value": "yes", "targetQuestionId": "q6", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "q1", "value": "yes"}, {"questionId": "q3", "value": 9}]'::jsonb,true)->'errors')), 1, 'CL01 a require rule makes q5 required when q3 is above 8 (strict)');
select extensions.is((jsonb_array_length(private.inspection_evaluate('{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q4", "q5", "q6"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 2, "included": true}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q4", "sectionId": "s1", "type": "boolean", "title": {"en": "q4", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": true, "passValue": true}}, {"id": "q5", "sectionId": "s1", "type": "short_text", "title": {"en": "q5", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r3", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q5", "effect": "require"}], "scoring": {"weight": 1, "included": false}}, {"id": "q6", "sectionId": "s1", "type": "short_text", "title": {"en": "q6", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r4", "sourceQuestionId": "q1", "operator": "equals", "value": "yes", "targetQuestionId": "q6", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "q1", "value": "yes"}, {"questionId": "q3", "value": 2}]'::jsonb,true)->'errors')), 0, 'CL02 negative control: q5 is not required when q3 is 2');
select extensions.is((jsonb_array_length(private.inspection_evaluate('{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q4", "q5", "q6"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 2, "included": true}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q4", "sectionId": "s1", "type": "boolean", "title": {"en": "q4", "ar": "\u0633"}, "required": false, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": true, "passValue": true}}, {"id": "q5", "sectionId": "s1", "type": "short_text", "title": {"en": "q5", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r3", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q5", "effect": "require"}], "scoring": {"weight": 1, "included": false}}, {"id": "q6", "sectionId": "s1", "type": "short_text", "title": {"en": "q6", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r4", "sourceQuestionId": "q1", "operator": "equals", "value": "yes", "targetQuestionId": "q6", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}]}'::jsonb,'[{"questionId": "q1", "value": "yes"}, {"questionId": "q3", "value": 9}]'::jsonb,false)->'errors')), 0, 'CL03 a draft save does not require answers');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000001", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Insp"}]$j$)::jsonb)->'results'->0->>'status')), 'applied', 'S01 start is applied');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select form_version_id from hse.inspections where id='e4000000-0000-0000-0000-000000000001')), (select id from hse.form_versions where template_id=current_setting('t61.t')::uuid), 'S02 the inspection is pinned to the published version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000001", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Insp"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000001", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Insp"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000001", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Insp"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000001", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Insp"}]$j$)::jsonb);
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000001", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Insp"}]$j$)::jsonb)->'results'->0->>'status')), 'duplicate', 'S03a the fifth retry of the same start returns duplicate (OF-01)');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select count(*)::int from hse.inspections where id='e4000000-0000-0000-0000-000000000001')), 1, 'S03b five retries give one inspection');
select extensions.is(((select count(*)::int from hse.sync_operations where client_op_id='e5000000-0000-0000-0000-000000000001')), 1, 'S03c five retries give one sync row');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000001", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Other title"}]$j$)::jsonb)->'results'->0->>'status')), 'rejected', 'S04a the same op id with a different payload is rejected');
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000001", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Other title"}]$j$)::jsonb)->'results'->0->>'reason')), 'payload_mismatch', 'S04b the reason is payload_mismatch');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select title from hse.inspections where id='e4000000-0000-0000-0000-000000000001')), 'Insp', 'S04c the stored inspection is unchanged');
select extensions.is(((select count(*)::int from hse.sync_operations where client_op_id='e5000000-0000-0000-0000-000000000001')), 1, 'S04d the mismatch was not logged as a new operation');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000002", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q3", "value": 5}, {"questionId": "q2", "value": "x"}]}]$j$::jsonb)->'results'->0->>'status')), 'applied', 'S05 a valid answer batch is applied');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select revision from hse.inspections where id='e4000000-0000-0000-0000-000000000001')), 2, 'S05b revision moved to 2');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000003", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": [{"questionId": "q3", "value": 11}]}, {"clientOpId": "e5000000-0000-0000-0000-000000000004", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": [{"questionId": "q3", "value": 4}]}]$j$::jsonb)->'results'->0->>'status')), 'rejected', 'S06a an answer above max is rejected');
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000003", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": [{"questionId": "q3", "value": 11}]}, {"clientOpId": "e5000000-0000-0000-0000-000000000004", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": [{"questionId": "q3", "value": 4}]}]$j$::jsonb)->'results'->0->>'reason')), 'validation_failed', 'S06b reason validation_failed');
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000003", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": [{"questionId": "q3", "value": 11}]}, {"clientOpId": "e5000000-0000-0000-0000-000000000004", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": [{"questionId": "q3", "value": 4}]}]$j$::jsonb)->'results'->1->>'reason')), 'previous_op_rejected', 'S11a the next op on the same inspection is not applied after a rejection');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select revision from hse.inspections where id='e4000000-0000-0000-0000-000000000001')), 2, 'S06c nothing changed (revision still 2)');
select extensions.is(((select count(*)::int from hse.sync_operations where client_op_id='e5000000-0000-0000-0000-000000000004')), 0, 'S11b the skipped op is not logged, so it can be retried');
select extensions.is(((select count(*)::int from hse.sync_operations where client_op_id='e5000000-0000-0000-0000-000000000003')), 1, 'S06d the rejection is logged');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000003", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": [{"questionId": "q3", "value": 11}]}]$j$::jsonb)->'results'->0->>'duplicate')), 'true', 'S10 retrying a rejected op returns the stored rejection');
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000005", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": [{"questionId": "qX", "value": 1}]}]$j$::jsonb)->'results'->0->>'errors')::jsonb->0->>'code'), 'question_unknown', 'S07 an unknown question id is refused');
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000006", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": [{"questionId": "q3", "value": "abc"}]}]$j$::jsonb)->'results'->0->>'errors')::jsonb->0->>'code'), 'answer_type_invalid', 'S08 a wrong type is refused');
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000007", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": [{"questionId": "q1", "value": "maybe"}]}]$j$::jsonb)->'results'->0->>'errors')::jsonb->0->>'code'), 'answer_type_invalid', 'S09 a choice key that is not in the snapshot is refused');
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000008", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": [{"questionId": "q1", "value": "yes"}, {"questionId": "q4", "value": true}]}]$j$::jsonb)->'results'->0->>'status')), 'applied', 'S12a changing q1 to yes is applied');
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000009", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": [{"questionId": "q6", "value": "zz"}]}]$j$::jsonb)->'results'->0->>'status')||''), 'applied', 'S12b q6 (hidden by yes) is accepted as a raw answer');
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000010", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": [{"questionId": "q6", "value": "zy"}]}]$j$::jsonb)->'results'->0->>'hidden')::jsonb->1->'ruleIds'->>0), 'r4', 'S12c the save result lists hidden questions with their rule');
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000011", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001"}]$j$::jsonb)->'results'->0->>'status')), 'applied', 'S13a submit is applied');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||current_stage from hse.inspections where id='e4000000-0000-0000-0000-000000000001')), 'submitted/reviewer_1', 'S13b the inspection is submitted and enters reviewer_1');
select extensions.is(((select count(*)::int from jsonb_array_elements((select answers from hse.inspections where id='e4000000-0000-0000-0000-000000000001')) x where x->>'questionId' in ('q2','q6'))), 0, 'S13c hidden answers are not in the submission');
select extensions.is(((select jsonb_array_length(dropped) from hse.inspection_evaluations where inspection_id='e4000000-0000-0000-0000-000000000001')), 2, 'S13d the submit audit lists both dropped questions');
select extensions.is(((select dropped->0->'ruleIds'->>0 from hse.inspection_evaluations where inspection_id='e4000000-0000-0000-0000-000000000001')), 'r1', 'S13e the dropped list carries the rule that hid the question');
select extensions.is(((select (score->>'percent') from hse.inspection_evaluations where inspection_id='e4000000-0000-0000-0000-000000000001')), '100.00', 'S14 the stored score is 100 percent');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000012", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001"}]$j$::jsonb)->'results'->0->>'reason')), 'inspection_already_submitted', 'S15 a second submit with a new op id is refused');
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000013", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": [{"questionId": "q3", "value": 1}]}]$j$::jsonb)->'results'->0->>'reason')), 'inspection_already_submitted', 'S16 answers after submit are refused');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000020", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000002", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Insp"}]$j$)::jsonb);
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000021", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000002", "answers": [{"questionId": "q1", "value": "yes"}]}]$j$::jsonb)->'results'->0->>'status')), 'applied', 'S17a draft save without required answers is accepted');
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000022", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000002"}]$j$::jsonb)->'results'->0->>'reason')), 'validation_failed', 'S17b submit without a required answer is refused');
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000023", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000002"}]$j$::jsonb)->'results'->0->>'errors')::jsonb->0->>'code'), 'answer_required', 'S17c the error is answer_required');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000024", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000003", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Insp"}]$j$)::jsonb);
select api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000025", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000003", "answers": [{"questionId": "q1", "value": "yes"}, {"questionId": "q3", "value": 9}]}]$j$::jsonb);
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000026", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000003"}]$j$::jsonb)->'results'->0->>'errors')::jsonb->0->>'question_id'), 'q5', 'CL04 submit refuses a missing q5 when the require rule matches');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000030", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000004", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Insp"}]$j$)::jsonb);
select api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000031", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000004", "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q3", "value": 1}, {"questionId": "q2", "value": "x"}]}]$j$::jsonb);
select api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000032", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000004", "answers": [{"questionId": "q1", "value": "yes"}]}]$j$::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
insert into hse.findings(id,tenant_id,site_id,inspection_id,title,created_by,question_id) values ('e6000000-0000-0000-0000-000000000001','e1000000-0000-0000-0000-00000000000a','e3000000-0000-0000-0000-0000000000a1','e4000000-0000-0000-0000-000000000004','F1','e0000000-0000-0000-0000-000000000005','q2');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000033", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000004"}]$j$::jsonb)->'results'->0->>'errors')::jsonb->0->>'code'), 'finding_on_hidden_question', 'FP01 submit is refused while a finding sits on a hidden question and is not confirmed');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status from hse.inspections where id='e4000000-0000-0000-0000-000000000004')), 'draft', 'FP02 the refused submit left the inspection a draft');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000034", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000004", "confirmHiddenQuestionIds": ["q2"]}]$j$::jsonb)->'results'->0->>'status')), 'applied', 'FP03 submit with explicit confirmation is applied');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select count(*)::int from hse.findings where id='e6000000-0000-0000-0000-000000000001')), 1, 'FP04 the finding is still there after the hidden answer was dropped');
select extensions.is(((select confirmed_hidden_findings from hse.inspection_evaluations where inspection_id='e4000000-0000-0000-0000-000000000004')), array['q2'], 'FP05 the confirmation is stored with the evaluation');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000006',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000006',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000040", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": [{"questionId": "q3", "value": 1}]}]$j$::jsonb)->'results'->0->>'reason')), 'assignment_revoked', 'X01 a user of another company cannot touch the inspection');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000006',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000006',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000043", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000005", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Insp"}]$j$)::jsonb)->'results'->0->>'reason')), 'assignment_revoked', 'X01b a user who is not a member of the company cannot start an inspection in it');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000004',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000004',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000041", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000005", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Insp"}]$j$)::jsonb)->'results'->0->>'reason')), 'site_access_lost', 'X02 an employee without the create key cannot start');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000042", "op": "attach_evidence", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001"}]$j$::jsonb)->'results'->0->>'reason')), 'op_not_supported', 'X03 attach_evidence is not supported yet and is not logged');
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "nope", "op": "start"}]$j$::jsonb)->'results'->0->>'reason')), 'validation_failed', 'X04 a malformed op is rejected, not raised');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select count(*)::int from hse.sync_operations where client_op_id='e5000000-0000-0000-0000-000000000042')), 0, 'X05 the unsupported op left no row');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000004',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000004',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((select count(*)::int from hse.sync_operations where user_id<>'e0000000-0000-0000-0000-000000000004')), 0, 'X06 a user sees none of the other user sync rows');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$insert into hse.sync_operations(tenant_id,client_op_id,user_id,op_type,payload_hash,result) values ('e1000000-0000-0000-0000-00000000000a','e5000000-0000-0000-0000-000000000099','e0000000-0000-0000-0000-000000000005','start','x','{}')$$, '42501', null, 'X07 a user cannot write the sync log directly');
select extensions.throws_ok($$insert into hse.inspection_evaluations(tenant_id,inspection_id,revision) values ('e1000000-0000-0000-0000-00000000000a','e4000000-0000-0000-0000-000000000001',1)$$, '42501', null, 'X08 a user cannot write an evaluation directly');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000050", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "answers": []}]$j$::jsonb)$$, '42501', 'not_authenticated', 'X09 no signed-in user is refused');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000060", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000006", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Insp"}, {"clientOpId": "e5000000-0000-0000-0000-000000000061", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000007", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Insp"}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select 1;
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.form_return_to_draft(current_setting('t61.t')::uuid,1,'reason one')$$, 'T01 the template goes back to draft');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000062", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000006", "answers": [{"questionId": "q1", "value": "yes"}, {"questionId": "q3", "value": 1}]}]$j$::jsonb)->'results'->0->>'status')), 'applied', 'T02 an inspection started on version 1 keeps working while the template is a draft again');
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000063", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000006"}]$j$::jsonb)->'results'->0->>'status')), 'applied', 'T03 and it can be submitted');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_save_draft(current_setting('t61.t')::uuid,1,'{"en":"T61 v2","ar":"س"}','Safety',extensions.d61());
select api.form_submit_for_approval(current_setting('t61.t')::uuid,2,'second version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((api.form_approve_publish(current_setting('t61.t')::uuid,2)), 2, 'T04 version 2 is published');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select v.version from hse.inspections i join hse.form_versions v on v.id=i.form_version_id where i.id='e4000000-0000-0000-0000-000000000007')), 1, 'T05 an inspection started on v1 stays on v1 after v2 exists');
select extensions.is(((select private.form_hash(v.snapshot)=v.snapshot_hash from hse.form_versions v where v.template_id=current_setting('t61.t')::uuid and v.version=1)), true, 'T06 the v1 snapshot still matches its hash');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000064", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000008", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Insp"}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select v.version from hse.inspections i join hse.form_versions v on v.id=i.form_version_id where i.id='e4000000-0000-0000-0000-000000000008')), 2, 'T07 a new inspection pins the latest published version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.form_set_status(current_setting('t61.t')::uuid,2,'retired','done with it')$$, 'T08 the template is retired');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000065", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000007"}]$j$::jsonb)->'results'->0->>'reason')), 'template_version_retired_or_missing', 'T09 a started inspection cannot be submitted once its template is retired');
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000066", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000009", "templateId": "$j$||(current_setting('t61.t'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "Insp"}]$j$)::jsonb)->'results'->0->>'reason')), 'template_version_retired_or_missing', 'T10 a new inspection cannot start on a retired template');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000070", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000008", "expectedRevision": 99, "answers": [{"questionId": "q3", "value": 1}]}]$j$::jsonb)->'results'->0->>'reason')), 'revision_conflict', 'T11 a stale expected revision is refused');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000071", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000008", "expectedRevision": 1, "answers": [{"questionId": "q3", "value": 1}]}]$j$::jsonb)->'results'->0->>'status')), 'applied', 'T12 positive control: the right expected revision is accepted');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
-- BEGIN EMBEDDED 061 ROLLBACK
-- Rollback of 061. Drops the sync log and the stored evaluations (their data is lost); inspections and their answers stay.
drop function if exists api.inspection_sync(jsonb);
drop function if exists private.sync_apply_op(jsonb);
drop function if exists private.sync_save_evaluation(uuid, uuid, int, jsonb, text[], jsonb);
drop function if exists private.sync_finding_questions(uuid, uuid);
drop function if exists private.sync_log(uuid, uuid, text, uuid, text, jsonb);
drop table if exists hse.inspection_evaluations;
drop table if exists hse.sync_operations;
drop function if exists private.inspection_evaluate(jsonb, jsonb, boolean);
drop function if exists private.form_visibility(jsonb, jsonb);
drop function if exists private.form_condition_matches(jsonb, jsonb, text);
drop function if exists private.form_is_empty(jsonb);
-- END EMBEDDED 061 ROLLBACK
select extensions.is((to_regprocedure('api.inspection_sync(jsonb)') is null), true, 'R01 rollback drops the sync function');
select extensions.is((to_regclass('hse.sync_operations') is null), true, 'R02 rollback drops the sync log');
select extensions.is(((select count(*)::int from hse.inspections)=7), true, 'R03 rollback keeps the inspections');
select * from extensions.finish();
rollback;

-- 064 (HSE forms): RPC fixups, P0409 conflicts, lock timeout, form_status_unchanged, return reason, ISO-10, maxLength cap.
-- Embeds the rollback and the migration (checked by scripts/check_064_embed.sh). Needs 058 to 062 applied. Rolled back at the end.
begin;
select extensions.plan(30);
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
create function extensions.d62_3() returns jsonb language sql immutable as $f$ select $j${"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}], "reviewStages": 3}$j$::jsonb $f$;
create function extensions.d62_1() returns jsonb language sql immutable as $f$ select $j${"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}], "reviewStages": 1}$j$::jsonb $f$;
create function extensions.d62_0() returns jsonb language sql immutable as $f$ select $j${"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}], "reviewStages": 0}$j$::jsonb $f$;
create function extensions.d62_2() returns jsonb language sql immutable as $f$ select $j${"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}], "reviewStages": 2}$j$::jsonb $f$;
create function extensions.d62_L() returns jsonb language sql immutable as $f$ select $j${"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}]}$j$::jsonb $f$;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
-- BEGIN EMBEDDED 064 ROLLBACK
-- Rollback of 064. Restores the 058 to 062 definitions (revision conflicts go back to 40001).
CREATE OR REPLACE FUNCTION api.form_approve_publish(p_id uuid, p_expected_revision integer)
 RETURNS integer
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare t hse.form_templates; v_version int;
begin
  select * into t from hse.form_templates where id = p_id for update;
  if not found then
    if exists (select 1 from hse.form_templates where id = p_id) then raise exception 'form_not_permitted' using errcode = '42501'; end if;
    raise exception 'form_not_found' using errcode = '22023';
  end if;
  if t.revision <> p_expected_revision then raise exception 'form_revision_conflict' using errcode = '40001'; end if;
  insert into hse.form_versions(tenant_id, template_id, version, snapshot, published_by)
  values (t.tenant_id, t.id, 1, '{}'::jsonb, auth.uid()) returning version into v_version;
  return v_version;
end $function$;

CREATE OR REPLACE FUNCTION api.form_create_draft(p_tenant_id uuid, p_title jsonb, p_category text, p_definition jsonb, p_languages text[] DEFAULT ARRAY['en'::text, 'ar'::text])
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_id uuid := gen_random_uuid(); v_m uuid := private.current_membership_id(p_tenant_id);
begin
  if v_m is null then raise exception 'form_not_found' using errcode = '22023'; end if;
  insert into hse.form_templates(id, tenant_id, title, category, status, revision, definition, languages, owner_membership_id, created_by)
  values (v_id, p_tenant_id, p_title, p_category, 'draft', 1, p_definition, p_languages, v_m, auth.uid());
  return v_id;
end $function$;

CREATE OR REPLACE FUNCTION api.form_return_to_draft(p_id uuid, p_expected_revision integer, p_reason text)
 RETURNS void
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare t hse.form_templates;
begin
  select * into t from hse.form_templates where id = p_id for update;
  if not found then
    if exists (select 1 from hse.form_templates where id = p_id) then raise exception 'form_not_permitted' using errcode = '42501'; end if;
    raise exception 'form_not_found' using errcode = '22023';
  end if;
  if t.revision <> p_expected_revision then raise exception 'form_revision_conflict' using errcode = '40001'; end if;
  update hse.form_templates set status = 'draft', return_reason = p_reason where id = p_id;
end $function$;

CREATE OR REPLACE FUNCTION api.form_save_draft(p_id uuid, p_expected_revision integer, p_title jsonb, p_category text, p_definition jsonb, p_languages text[] DEFAULT ARRAY['en'::text, 'ar'::text])
 RETURNS integer
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare t hse.form_templates; v_rev int;
begin
  select * into t from hse.form_templates where id = p_id for update;
  if not found then
    if exists (select 1 from hse.form_templates where id = p_id) then raise exception 'form_not_permitted' using errcode = '42501'; end if;
    raise exception 'form_not_found' using errcode = '22023';
  end if;
  if t.revision <> p_expected_revision then raise exception 'form_revision_conflict' using errcode = '40001'; end if;
  if t.status = 'in_approval' then raise exception 'form_locked_in_approval' using errcode = '23514'; end if;
  update hse.form_templates set title = p_title, category = p_category, definition = p_definition, languages = p_languages, status = 'draft'
   where id = p_id returning revision into v_rev;
  return v_rev;
end $function$;

CREATE OR REPLACE FUNCTION api.form_set_status(p_id uuid, p_expected_revision integer, p_status text, p_reason text DEFAULT NULL::text)
 RETURNS void
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare t hse.form_templates;
begin
  if p_status not in ('retired','archived','draft') then raise exception 'form_status_transition_not_allowed' using errcode = '23514'; end if;
  select * into t from hse.form_templates where id = p_id for update;
  if not found then
    if exists (select 1 from hse.form_templates where id = p_id) then raise exception 'form_not_permitted' using errcode = '42501'; end if;
    raise exception 'form_not_found' using errcode = '22023';
  end if;
  if t.revision <> p_expected_revision then raise exception 'form_revision_conflict' using errcode = '40001'; end if;
  perform set_config('sentriq.form_reason', coalesce(nullif(btrim(p_reason), ''), ''), true);
  update hse.form_templates set status = p_status where id = p_id;
end $function$;

CREATE OR REPLACE FUNCTION api.form_submit_for_approval(p_id uuid, p_expected_revision integer, p_change_note text)
 RETURNS void
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare t hse.form_templates;
begin
  select * into t from hse.form_templates where id = p_id for update;
  if not found then
    if exists (select 1 from hse.form_templates where id = p_id) then raise exception 'form_not_permitted' using errcode = '42501'; end if;
    raise exception 'form_not_found' using errcode = '22023';
  end if;
  if t.revision <> p_expected_revision then raise exception 'form_revision_conflict' using errcode = '40001'; end if;
  update hse.form_templates set status = 'in_approval', change_note = p_change_note where id = p_id;
end $function$;

CREATE OR REPLACE FUNCTION api.form_validate(p_tenant_id uuid, p_title jsonb, p_languages text[], p_definition jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SET search_path TO ''
AS $function$
begin
  if not private.can_access_hse(p_tenant_id, 'hse.forms.read') then raise exception 'form_not_permitted' using errcode = '42501'; end if;
  return private.validate_form_definition(p_title, p_languages, p_definition);
end $function$;

create or replace function private.validate_form_definition(p_title jsonb, p_languages text[], p_definition jsonb) returns jsonb
language plpgsql security invoker set search_path = '' as $f$
declare v_errs jsonb := private.validate_form_definition_base(p_title, p_languages, p_definition); v jsonb := p_definition->'reviewStages';
begin
  if v is not null and v <> 'null'::jsonb and not (jsonb_typeof(v) = 'number' and (v #>> '{}') in ('0', '1', '2', '3')) then
    v_errs := v_errs || jsonb_build_array(private.form_err('review_stages_invalid'));
  end if;
  return v_errs;
end $f$;
grant execute on function private.form_reason_len(text) to authenticated;
drop function if exists private.form_lock(uuid, integer);
drop function if exists private.form_reason_enough(text);
-- END EMBEDDED 064 ROLLBACK
reset role;
-- BEGIN EMBEDDED 064
-- 064: form RPC fixups. Stable non-retryable code P0409 for form_revision_conflict (40001 made clients retry in a loop),
-- lock_timeout 3s with form_locked_try_again (55P03), form_status_unchanged (23514) for same-status calls (also the second of two
-- simultaneous submits), a reason of 5+ characters for every return to draft (from in_approval or published; stamped in the audit event),
-- the same answer from api.form_validate and api.form_create_draft for a tenant the caller does not belong to (ISO-10),
-- and a 20000 cap on text maxLength in the form validator.

-- lock and revision check shared by the RPCs (security invoker: row level security applies to the caller)
-- The 060 test script re-applies 060 and so re-revokes private.form_reason_len. api.form_return_to_draft is invoker code, so it calls this
-- small definer wrapper instead and does not depend on that grant.
create or replace function private.form_reason_enough(p_text text) returns boolean language sql immutable security definer set search_path = '' as $f$
  select private.form_reason_len(p_text) >= 5 $f$;
revoke all on function private.form_reason_enough(text) from public, anon;
grant execute on function private.form_reason_enough(text) to authenticated;

create or replace function private.form_lock(p_id uuid, p_expected_revision integer) returns hse.form_templates
language plpgsql set search_path = '' as $f$
declare t hse.form_templates;
begin
  begin
    select * into t from hse.form_templates where id = p_id for update;
  exception when lock_not_available then
    raise exception 'form_locked_try_again' using errcode = '55P03';
  end;
  if not found then
    if exists (select 1 from hse.form_templates where id = p_id) then raise exception 'form_not_permitted' using errcode = '42501'; end if;
    raise exception 'form_not_found' using errcode = '22023';
  end if;
  if t.revision <> p_expected_revision then raise exception 'form_revision_conflict' using errcode = 'P0409'; end if;
  return t;
end $f$;
revoke all on function private.form_lock(uuid, integer) from public, anon;
grant execute on function private.form_lock(uuid, integer) to authenticated;

create or replace function api.form_save_draft(p_id uuid, p_expected_revision integer, p_title jsonb, p_category text, p_definition jsonb, p_languages text[] default array['en','ar']) returns integer
language plpgsql set search_path = '' set lock_timeout = '3s' as $f$
declare t hse.form_templates; v_rev int;
begin
  t := private.form_lock(p_id, p_expected_revision);
  if t.status = 'in_approval' then raise exception 'form_locked_in_approval' using errcode = '23514'; end if;
  update hse.form_templates set title = p_title, category = p_category, definition = p_definition, languages = p_languages, status = 'draft'
   where id = p_id returning revision into v_rev;
  return v_rev;
end $f$;

create or replace function api.form_submit_for_approval(p_id uuid, p_expected_revision integer, p_change_note text) returns void
language plpgsql set search_path = '' set lock_timeout = '3s' as $f$
declare t hse.form_templates;
begin
  t := private.form_lock(p_id, p_expected_revision);
  if t.status = 'in_approval' then raise exception 'form_status_unchanged' using errcode = '23514'; end if;
  update hse.form_templates set status = 'in_approval', change_note = p_change_note where id = p_id;
end $f$;

create or replace function api.form_return_to_draft(p_id uuid, p_expected_revision integer, p_reason text) returns void
language plpgsql set search_path = '' set lock_timeout = '3s' as $f$
declare t hse.form_templates;
begin
  t := private.form_lock(p_id, p_expected_revision);
  if t.status = 'draft' then raise exception 'form_status_unchanged' using errcode = '23514'; end if;
  if not private.form_reason_enough(p_reason) then raise exception 'form_return_reason_required' using errcode = '23514'; end if;
  perform set_config('sentriq.form_reason', btrim(p_reason), true);
  update hse.form_templates set status = 'draft', return_reason = p_reason where id = p_id;
end $f$;

create or replace function api.form_approve_publish(p_id uuid, p_expected_revision integer) returns integer
language plpgsql set search_path = '' set lock_timeout = '3s' as $f$
declare t hse.form_templates; v_version int;
begin
  t := private.form_lock(p_id, p_expected_revision);
  if t.status = 'published' then raise exception 'form_status_unchanged' using errcode = '23514'; end if;
  insert into hse.form_versions(tenant_id, template_id, version, snapshot, published_by)
  values (t.tenant_id, t.id, 1, '{}'::jsonb, auth.uid()) returning version into v_version;
  return v_version;
end $f$;

create or replace function api.form_set_status(p_id uuid, p_expected_revision integer, p_status text, p_reason text default null) returns void
language plpgsql set search_path = '' set lock_timeout = '3s' as $f$
declare t hse.form_templates;
begin
  if p_status not in ('retired','archived','draft') then raise exception 'form_status_transition_not_allowed' using errcode = '23514'; end if;
  t := private.form_lock(p_id, p_expected_revision);
  if t.status = p_status then raise exception 'form_status_unchanged' using errcode = '23514'; end if;
  perform set_config('sentriq.form_reason', coalesce(nullif(btrim(p_reason), ''), ''), true);
  update hse.form_templates set status = p_status where id = p_id;
end $f$;

-- ISO-10: a caller with no membership in the tenant gets the same answer as create_draft
create or replace function api.form_validate(p_tenant_id uuid, p_title jsonb, p_languages text[], p_definition jsonb) returns jsonb
language plpgsql stable set search_path = '' as $f$
begin
  if private.current_membership_id(p_tenant_id) is null then raise exception 'form_not_found' using errcode = '22023'; end if;
  if not private.can_access_hse(p_tenant_id, 'hse.forms.read') then raise exception 'form_not_permitted' using errcode = '42501'; end if;
  return private.validate_form_definition(p_title, p_languages, p_definition);
end $f$;

-- validator: text maxLength above 20000 is refused (the sync caps stored text at 20000)
create or replace function private.validate_form_definition(p_title jsonb, p_languages text[], p_definition jsonb) returns jsonb
language plpgsql security invoker set search_path = '' as $f$
declare v_errs jsonb := private.validate_form_definition_base(p_title, p_languages, p_definition); v jsonb := p_definition->'reviewStages'; q jsonb;
begin
  if v is not null and v <> 'null'::jsonb and not (jsonb_typeof(v) = 'number' and (v #>> '{}') in ('0', '1', '2', '3')) then
    v_errs := v_errs || jsonb_build_array(private.form_err('review_stages_invalid'));
  end if;
  if jsonb_typeof(p_definition->'questions') = 'array' then
    for q in select * from jsonb_array_elements(p_definition->'questions') loop
      if jsonb_typeof(q) = 'object' and q->>'type' in ('short_text', 'long_text') and private.form_num(q->'config'->>'maxLength') > 20000 then
        v_errs := v_errs || jsonb_build_array(private.form_err('text_length_too_large', q->>'id'));
      end if;
    end loop;
  end if;
  return v_errs;
end $f$;
-- END EMBEDDED 064
reset role;
insert into core.sites(id,tenant_id,name,code) values ('e3000000-0000-0000-0000-0000000000a1','e1000000-0000-0000-0000-00000000000a','Site A','SA1');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t64.t3', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"T3","ar":"س"}','Safety',extensions.d62_3())::text, true);
select api.form_submit_for_approval(current_setting('t64.t3')::uuid,1,'first version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_approve_publish(current_setting('t64.t3')::uuid,1);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t64.t1', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"T1","ar":"س"}','Safety',extensions.d62_1())::text, true);
select api.form_submit_for_approval(current_setting('t64.t1')::uuid,1,'first version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_approve_publish(current_setting('t64.t1')::uuid,1);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t64.t0', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"T0","ar":"س"}','Safety',extensions.d62_0())::text, true);
select api.form_submit_for_approval(current_setting('t64.t0')::uuid,1,'first version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_approve_publish(current_setting('t64.t0')::uuid,1);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t64.t2', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"T2","ar":"س"}','Safety',extensions.d62_2())::text, true);
select api.form_submit_for_approval(current_setting('t64.t2')::uuid,1,'first version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_approve_publish(current_setting('t64.t2')::uuid,1);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t64.tl', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"TL","ar":"س"}','Safety',extensions.d62_L())::text, true);
select api.form_submit_for_approval(current_setting('t64.tl')::uuid,1,'first version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_approve_publish(current_setting('t64.tl')::uuid,1);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t64.d1', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"N","ar":"س"}','Safety',extensions.d62_3())::text, true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_save_draft(current_setting('t64.d1')::uuid,9,'{"en":"N","ar":"س"}','Safety',extensions.d62_3())$$, 'P0409', 'form_revision_conflict', 'C1 save_draft stale revision is P0409');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_submit_for_approval(current_setting('t64.d1')::uuid,9,'a change note')$$, 'P0409', 'form_revision_conflict', 'C2 submit stale revision is P0409');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_return_to_draft(current_setting('t64.d1')::uuid,9,'reason ok')$$, 'P0409', 'form_revision_conflict', 'C3 return_to_draft stale revision is P0409');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_approve_publish(current_setting('t64.d1')::uuid,9)$$, 'P0409', 'form_revision_conflict', 'C4 approve stale revision is P0409');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_set_status(current_setting('t64.d1')::uuid,9,'archived','reason ok')$$, 'P0409', 'form_revision_conflict', 'C5 set_status stale revision is P0409');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.form_save_draft(current_setting('t64.d1')::uuid,1,'{"en":"N2","ar":"س"}','Safety',extensions.d62_3())$$, 'C6 positive control: save_draft with the right revision works');
select extensions.throws_ok($$select api.form_return_to_draft(current_setting('t64.d1')::uuid,2,'reason ok')$$, '23514', 'form_status_unchanged', 'U1 return_to_draft on a draft is form_status_unchanged');
select extensions.lives_ok($$select api.form_submit_for_approval(current_setting('t64.d1')::uuid,2,'first submit')$$, 'U2 positive control: first submit works');
select extensions.throws_ok($$select api.form_submit_for_approval(current_setting('t64.d1')::uuid,2,'second submit')$$, '23514', 'form_status_unchanged', 'U3 a second submit (the loser of two simultaneous submits) is form_status_unchanged');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.form_approve_publish(current_setting('t64.d1')::uuid,2)$$, 'U4 positive control: approve works');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_approve_publish(current_setting('t64.d1')::uuid,2)$$, '23514', 'form_status_unchanged', 'U5 a second approve is form_status_unchanged');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.form_set_status(current_setting('t64.d1')::uuid,2,'retired','reason ok')$$, 'U6 positive control: retire works');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_set_status(current_setting('t64.d1')::uuid,2,'retired','reason ok')$$, '23514', 'form_status_unchanged', 'U7 retire of a retired form is form_status_unchanged');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t64.d2', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"N","ar":"س"}','Safety',extensions.d62_3())::text, true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_submit_for_approval(current_setting('t64.d2')::uuid,1,'note ok');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_approve_publish(current_setting('t64.d2')::uuid,1);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_return_to_draft(current_setting('t64.d2')::uuid,1,null)$$, '23514', 'form_return_reason_required', 'P1 published to draft without a reason is refused');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_return_to_draft(current_setting('t64.d2')::uuid,1,'abcd')$$, '23514', 'form_return_reason_required', 'P2 a 4 character reason is refused');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.form_return_to_draft(current_setting('t64.d2')::uuid,1,'abcde')$$, 'P3 a 5 character reason works');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select summary->>'reason' from audit.events where record_id=current_setting('t64.d2')::uuid and action_key='hse.form_templates.status.draft' order by created_at desc limit 1)), 'abcde', 'P4 the audit event carries the reason');
select extensions.is(((select status from hse.form_templates where id=current_setting('t64.d2')::uuid)), 'draft', 'P5 the form is a draft again');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000007',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_validate('e1000000-0000-0000-0000-00000000000a','{"en":"B","ar":"س"}'::jsonb,array['en','ar'],extensions.d62_3())$$, '22023', 'form_not_found', 'I1 validate for a tenant the caller does not belong to');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000007',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"B","ar":"س"}','Safety',extensions.d62_3())$$, '22023', 'form_not_found', 'I2 create_draft for the same tenant gives the same answer');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000007',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_validate('e1000000-0000-0000-0000-0000000000ff','{"en":"B","ar":"س"}'::jsonb,array['en','ar'],extensions.d62_3())$$, '22023', 'form_not_found', 'I3 validate for a tenant that does not exist gives the same answer');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.form_validate('e1000000-0000-0000-0000-00000000000a','{"en":"B","ar":"س"}'::jsonb,array['en','ar'],extensions.d62_3())$$, 'I4 positive control: a member can validate');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is((private.validate_form_definition('{"en":"B","ar":"س"}'::jsonb,array['en','ar'],'{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8", "q9"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}, {"id": "q9", "type": "short_text", "label": {"en": "L", "ar": "\u0644"}, "required": false, "config": {"maxLength": 20001, "minLength": 0}}], "reviewStages": 3}'::jsonb)::text like '%text_length_too_large%'), true, 'L1 maxLength 20001 is refused');
select extensions.is((private.validate_form_definition('{"en":"B","ar":"س"}'::jsonb,array['en','ar'],'{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8", "q9"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}, {"id": "q9", "type": "short_text", "label": {"en": "L", "ar": "\u0644"}, "required": false, "config": {"maxLength": 20000, "minLength": 0}}], "reviewStages": 3}'::jsonb)::text like '%text_length_too_large%'), false, 'L2 maxLength 20000 is accepted');
select extensions.is(((select proconfig::text from pg_proc where oid='api.form_save_draft(uuid,integer,jsonb,text,jsonb,text[])'::regprocedure) like '%lock_timeout=3s%'), true, 'K1 save_draft sets lock_timeout 3s');
select extensions.is(((select count(*)::int from pg_proc where pronamespace='api'::regnamespace and proname in ('form_submit_for_approval','form_return_to_draft','form_approve_publish','form_set_status','form_save_draft') and proconfig::text like '%lock_timeout=3s%')), 5, 'K2 all five locking RPCs set lock_timeout 3s');
select extensions.is(((select count(*)::int from pg_trigger where tgrelid='audit.events'::regclass and not tgisinternal and tgname not in ('audit_events_immutable','tenant_id_immutable','z_contract_tenant_immutable','audit_actor_default'))), 0, 'A1 audit.events has only immutability triggers: a direct insert needs no separate writer');
select extensions.is(((select count(*)::int from information_schema.columns where table_schema='audit' and table_name='events' and column_name ~* 'hash|prev')), 0, 'A2 audit.events has no hash or chain column');
-- BEGIN EMBEDDED 064 ROLLBACK
-- Rollback of 064. Restores the 058 to 062 definitions (revision conflicts go back to 40001).
CREATE OR REPLACE FUNCTION api.form_approve_publish(p_id uuid, p_expected_revision integer)
 RETURNS integer
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare t hse.form_templates; v_version int;
begin
  select * into t from hse.form_templates where id = p_id for update;
  if not found then
    if exists (select 1 from hse.form_templates where id = p_id) then raise exception 'form_not_permitted' using errcode = '42501'; end if;
    raise exception 'form_not_found' using errcode = '22023';
  end if;
  if t.revision <> p_expected_revision then raise exception 'form_revision_conflict' using errcode = '40001'; end if;
  insert into hse.form_versions(tenant_id, template_id, version, snapshot, published_by)
  values (t.tenant_id, t.id, 1, '{}'::jsonb, auth.uid()) returning version into v_version;
  return v_version;
end $function$;

CREATE OR REPLACE FUNCTION api.form_create_draft(p_tenant_id uuid, p_title jsonb, p_category text, p_definition jsonb, p_languages text[] DEFAULT ARRAY['en'::text, 'ar'::text])
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_id uuid := gen_random_uuid(); v_m uuid := private.current_membership_id(p_tenant_id);
begin
  if v_m is null then raise exception 'form_not_found' using errcode = '22023'; end if;
  insert into hse.form_templates(id, tenant_id, title, category, status, revision, definition, languages, owner_membership_id, created_by)
  values (v_id, p_tenant_id, p_title, p_category, 'draft', 1, p_definition, p_languages, v_m, auth.uid());
  return v_id;
end $function$;

CREATE OR REPLACE FUNCTION api.form_return_to_draft(p_id uuid, p_expected_revision integer, p_reason text)
 RETURNS void
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare t hse.form_templates;
begin
  select * into t from hse.form_templates where id = p_id for update;
  if not found then
    if exists (select 1 from hse.form_templates where id = p_id) then raise exception 'form_not_permitted' using errcode = '42501'; end if;
    raise exception 'form_not_found' using errcode = '22023';
  end if;
  if t.revision <> p_expected_revision then raise exception 'form_revision_conflict' using errcode = '40001'; end if;
  update hse.form_templates set status = 'draft', return_reason = p_reason where id = p_id;
end $function$;

CREATE OR REPLACE FUNCTION api.form_save_draft(p_id uuid, p_expected_revision integer, p_title jsonb, p_category text, p_definition jsonb, p_languages text[] DEFAULT ARRAY['en'::text, 'ar'::text])
 RETURNS integer
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare t hse.form_templates; v_rev int;
begin
  select * into t from hse.form_templates where id = p_id for update;
  if not found then
    if exists (select 1 from hse.form_templates where id = p_id) then raise exception 'form_not_permitted' using errcode = '42501'; end if;
    raise exception 'form_not_found' using errcode = '22023';
  end if;
  if t.revision <> p_expected_revision then raise exception 'form_revision_conflict' using errcode = '40001'; end if;
  if t.status = 'in_approval' then raise exception 'form_locked_in_approval' using errcode = '23514'; end if;
  update hse.form_templates set title = p_title, category = p_category, definition = p_definition, languages = p_languages, status = 'draft'
   where id = p_id returning revision into v_rev;
  return v_rev;
end $function$;

CREATE OR REPLACE FUNCTION api.form_set_status(p_id uuid, p_expected_revision integer, p_status text, p_reason text DEFAULT NULL::text)
 RETURNS void
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare t hse.form_templates;
begin
  if p_status not in ('retired','archived','draft') then raise exception 'form_status_transition_not_allowed' using errcode = '23514'; end if;
  select * into t from hse.form_templates where id = p_id for update;
  if not found then
    if exists (select 1 from hse.form_templates where id = p_id) then raise exception 'form_not_permitted' using errcode = '42501'; end if;
    raise exception 'form_not_found' using errcode = '22023';
  end if;
  if t.revision <> p_expected_revision then raise exception 'form_revision_conflict' using errcode = '40001'; end if;
  perform set_config('sentriq.form_reason', coalesce(nullif(btrim(p_reason), ''), ''), true);
  update hse.form_templates set status = p_status where id = p_id;
end $function$;

CREATE OR REPLACE FUNCTION api.form_submit_for_approval(p_id uuid, p_expected_revision integer, p_change_note text)
 RETURNS void
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare t hse.form_templates;
begin
  select * into t from hse.form_templates where id = p_id for update;
  if not found then
    if exists (select 1 from hse.form_templates where id = p_id) then raise exception 'form_not_permitted' using errcode = '42501'; end if;
    raise exception 'form_not_found' using errcode = '22023';
  end if;
  if t.revision <> p_expected_revision then raise exception 'form_revision_conflict' using errcode = '40001'; end if;
  update hse.form_templates set status = 'in_approval', change_note = p_change_note where id = p_id;
end $function$;

CREATE OR REPLACE FUNCTION api.form_validate(p_tenant_id uuid, p_title jsonb, p_languages text[], p_definition jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SET search_path TO ''
AS $function$
begin
  if not private.can_access_hse(p_tenant_id, 'hse.forms.read') then raise exception 'form_not_permitted' using errcode = '42501'; end if;
  return private.validate_form_definition(p_title, p_languages, p_definition);
end $function$;

create or replace function private.validate_form_definition(p_title jsonb, p_languages text[], p_definition jsonb) returns jsonb
language plpgsql security invoker set search_path = '' as $f$
declare v_errs jsonb := private.validate_form_definition_base(p_title, p_languages, p_definition); v jsonb := p_definition->'reviewStages';
begin
  if v is not null and v <> 'null'::jsonb and not (jsonb_typeof(v) = 'number' and (v #>> '{}') in ('0', '1', '2', '3')) then
    v_errs := v_errs || jsonb_build_array(private.form_err('review_stages_invalid'));
  end if;
  return v_errs;
end $f$;
grant execute on function private.form_reason_len(text) to authenticated;
drop function if exists private.form_lock(uuid, integer);
drop function if exists private.form_reason_enough(text);
-- END EMBEDDED 064 ROLLBACK
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t64.d3', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"N","ar":"س"}','Safety',extensions.d62_3())::text, true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.form_save_draft(current_setting('t64.d3')::uuid,9,'{"en":"N","ar":"س"}','Safety',extensions.d62_3())$$, '40001', 'form_revision_conflict', 'R1 rollback: revision conflicts are 40001 again');
select extensions.is((to_regprocedure('private.form_lock(uuid,integer)') is null), true, 'R2 rollback drops form_lock');
select * from extensions.finish();
rollback;

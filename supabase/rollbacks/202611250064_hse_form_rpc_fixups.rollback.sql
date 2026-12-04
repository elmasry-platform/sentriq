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

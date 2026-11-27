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

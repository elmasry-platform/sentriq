-- 202612040001 hse_form_published_edit_in_place. Editing a published form replaces the served content in place.
-- Staging rule (owner): revision/canary ceremony is for production only; on staging an edit replaces the existing
-- version in place. api.form_save_draft on a published template now keeps status published, bumps revision, and writes
-- one new hse.form_versions row that carries the new snapshot. No submit/approve round trip and no second person are
-- needed for that edit path; api.form_submit_for_approval, api.form_approve_publish and api.form_return_to_draft are
-- unchanged and keep working for anyone who wants them. A retired template now refuses save (form_status_transition_not_allowed):
-- before this, an edit silently moved it to draft, which is the move 077 removed from api.form_set_status.
--
-- Replaces three functions: private.guard_form_template_write, private.guard_form_version_insert and api.form_save_draft.
-- The two guards are relaxed only inside the in-place path, through the transaction-local flag sentriq.form_inplace that
-- api.form_save_draft sets (the same pattern as the existing sentriq.form_reason). A direct table update of
-- hse.form_templates still cannot change published content, so the database stays the decider.
-- No table, column, index, policy, IAM, grant or permission change.
-- Rollback: 202612040001_hse_form_published_edit_in_place.rollback.sql (puts the three functions back; forms already
-- edited in place stay published with their version rows, nothing is lost).

CREATE OR REPLACE FUNCTION private.guard_form_template_write()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_uid uuid := private.form_session_user(); v_content boolean; v_errs jsonb; v_ok boolean; v_inplace boolean;
begin
  if v_uid is null then return new; end if;
  if tg_op = 'INSERT' then
    if new.status <> 'draft' then raise exception 'form_insert_must_be_draft' using errcode = '23514'; end if;
    new.revision := 1; new.last_edited_by := v_uid; new.submitted_by := null; new.submitted_at := null; new.return_reason := null;
    return new;
  end if;
  v_ok := case old.status
    when 'draft' then new.status in ('draft','in_approval','archived')
    when 'in_approval' then new.status in ('in_approval','draft','published')
    when 'published' then new.status in ('published','draft','retired','archived')
    when 'retired' then new.status in ('retired','published','archived')
    when 'archived' then new.status in ('archived','draft')
    else false end;
  if not v_ok then raise exception 'form_status_transition_not_allowed' using errcode = '23514', detail = old.status || ' to ' || new.status; end if;
  if old.status = 'published' and new.status in ('retired','archived') and not private.can_access_hse(new.tenant_id, 'hse.forms.retire', null, true) then
    raise exception 'form_retire_not_permitted' using errcode = '42501'; end if;
  if old.status = 'retired' and new.status = 'published' then
    if not private.can_access_hse(new.tenant_id, 'hse.forms.retire', null, true) then raise exception 'form_unretire_not_permitted' using errcode = '42501'; end if;
    -- same version: the template must still equal its latest approved version (nothing changed since it was published)
    if not exists (select 1 from hse.form_versions v where v.tenant_id = new.tenant_id and v.template_id = new.id and v.approved_at is not null
                    and v.version = (select max(x.version) from hse.form_versions x where x.template_id = new.id)
                    and v.snapshot_hash = private.form_hash(private.form_snapshot(new.id))) then
      raise exception 'form_unretire_version_mismatch' using errcode = '23514'; end if;
  end if;
  if old.status <> new.status and new.status in ('retired','archived') and private.form_reason_len(current_setting('sentriq.form_reason', true)) < 5 then
    raise exception 'form_reason_required' using errcode = '23514'; end if;
  v_content := row(new.title, new.category, new.definition, new.languages) is distinct from row(old.title, old.category, old.definition, old.languages);
  -- in place: a published template edited through api.form_save_draft keeps its status and its content is replaced
  v_inplace := v_content and old.status = 'published' and new.status = 'published'
               and coalesce(current_setting('sentriq.form_inplace', true), '') = 'on';
  if v_content and old.status = 'in_approval' then raise exception 'form_locked_in_approval' using errcode = '23514'; end if;
  if v_content and new.status <> 'draft' and not v_inplace then raise exception 'form_content_change_requires_draft' using errcode = '23514'; end if;
  new.revision := case when v_content then old.revision + 1 else old.revision end;
  new.last_edited_by := case when v_content then v_uid else old.last_edited_by end;
  new.submitted_by := old.submitted_by; new.submitted_at := old.submitted_at;
  if old.status = 'draft' and new.status = 'in_approval' then
    if private.form_reason_len(new.change_note) < 5 then raise exception 'form_change_note_required' using errcode = '22023'; end if;
    v_errs := private.validate_form_definition(new.title, new.languages, new.definition);
    if jsonb_array_length(v_errs) > 0 then raise exception 'form_validation_failed' using errcode = '22023', detail = v_errs::text; end if;
    new.submitted_by := v_uid; new.submitted_at := now(); new.return_reason := null;
  elsif old.status = 'in_approval' and new.status = 'draft' then
    if private.form_reason_len(new.return_reason) < 5 then raise exception 'form_return_reason_required' using errcode = '23514'; end if;
    new.submitted_by := null; new.submitted_at := null;
  elsif old.status = 'in_approval' and new.status = 'published' then
    if not exists (select 1 from hse.form_versions v where v.template_id = new.id and v.approved_at = now() and v.approved_by = v_uid) then
      raise exception 'form_publish_requires_approval' using errcode = '42501'; end if;
  end if;
  return new;
end $function$;

CREATE OR REPLACE FUNCTION private.guard_form_version_insert()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_uid uuid := private.form_session_user(); t hse.form_templates; v_errs jsonb;
begin
  if v_uid is null then
    new.snapshot_hash := coalesce(new.snapshot_hash, private.form_hash(new.snapshot));
    return new;
  end if;
  select * into t from hse.form_templates where id = new.template_id and tenant_id = new.tenant_id for update;
  if not found then raise exception 'form_not_found' using errcode = '22023'; end if;
  -- in place: the edit is the publish, so there is no approval to record and no second person to require
  if coalesce(current_setting('sentriq.form_inplace', true), '') = 'on' then
    if t.status <> 'published' then raise exception 'form_not_in_approval' using errcode = '22023'; end if;
    v_errs := private.validate_form_definition(t.title, t.languages, t.definition);
    if jsonb_array_length(v_errs) > 0 then raise exception 'form_validation_failed' using errcode = '22023', detail = v_errs::text; end if;
    new.version := coalesce((select max(v.version) from hse.form_versions v where v.template_id = t.id), 0) + 1;
    new.snapshot := private.form_snapshot(t.id);
    new.snapshot_hash := private.form_hash(new.snapshot);
    new.change_note := null; new.submitted_by := null;
    new.approved_by := null; new.approved_at := null;
    new.published_by := v_uid; new.published_at := now();
    return new;
  end if;
  if t.status <> 'in_approval' then raise exception 'form_not_in_approval' using errcode = '22023'; end if;
  if not private.can_access_hse(t.tenant_id, 'hse.forms.approve', null, true) then raise exception 'form_approve_not_permitted' using errcode = '42501'; end if;
  if v_uid = t.submitted_by or v_uid = t.last_edited_by or v_uid = t.created_by then raise exception 'form_approver_must_differ_from_author' using errcode = '42501', hint = 'Another person must approve this template. Ask the company to add a second approver (a member with the forms approve key).'; end if;
  v_errs := private.validate_form_definition(t.title, t.languages, t.definition);
  if jsonb_array_length(v_errs) > 0 then raise exception 'form_validation_failed' using errcode = '22023', detail = v_errs::text; end if;
  new.version := coalesce((select max(v.version) from hse.form_versions v where v.template_id = t.id), 0) + 1;
  new.snapshot := private.form_snapshot(t.id);
  new.snapshot_hash := private.form_hash(new.snapshot);
  new.change_note := t.change_note; new.submitted_by := t.submitted_by;
  new.approved_by := v_uid; new.approved_at := now(); new.published_by := v_uid;
  return new;
end $function$;

CREATE OR REPLACE FUNCTION api.form_save_draft(p_id uuid, p_expected_revision integer, p_title jsonb, p_category text, p_definition jsonb, p_languages text[] DEFAULT ARRAY['en'::text, 'ar'::text])
 RETURNS integer
 LANGUAGE plpgsql
 SET search_path TO ''
 SET lock_timeout TO '3s'
AS $function$
declare t hse.form_templates; v_rev int; v_errs jsonb;
begin
  t := private.form_lock(p_id, p_expected_revision);
  if t.status = 'in_approval' then raise exception 'form_locked_in_approval' using errcode = '23514'; end if;
  if t.status = 'retired' then raise exception 'form_status_transition_not_allowed' using errcode = '23514', detail = 'retired to draft'; end if;
  if t.status = 'published' then
    v_errs := private.validate_form_definition(p_title, p_languages, p_definition);
    if jsonb_array_length(v_errs) > 0 then raise exception 'form_validation_failed' using errcode = '22023', detail = v_errs::text; end if;
    perform set_config('sentriq.form_inplace', 'on', true);
    update hse.form_templates set title = p_title, category = p_category, definition = p_definition, languages = p_languages, status = 'published'
     where id = p_id returning revision into v_rev;
    if v_rev is distinct from t.revision then
      insert into hse.form_versions(tenant_id, template_id, version, snapshot, published_by)
      values (t.tenant_id, t.id, 1, '{}'::jsonb, auth.uid());
    end if;
    perform set_config('sentriq.form_inplace', '', true);
    return v_rev;
  end if;
  update hse.form_templates set title = p_title, category = p_category, definition = p_definition, languages = p_languages, status = 'draft'
   where id = p_id returning revision into v_rev;
  return v_rev;
end $function$;

revoke all on function private.guard_form_template_write() from public, anon, authenticated;
revoke all on function private.guard_form_version_insert() from public, anon, authenticated;
revoke all on function api.form_save_draft(uuid, integer, jsonb, text, jsonb, text[]) from public, anon, service_role;
grant execute on function api.form_save_draft(uuid, integer, jsonb, text, jsonb, text[]) to authenticated;

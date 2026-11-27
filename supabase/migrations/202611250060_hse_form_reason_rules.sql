-- 060 (HSE): reason rules for form status changes. One minimum length (5 characters) for every reason.
-- Any move into retired or archived needs a reason of at least 5 characters (recorded in the audit event through
-- api.form_set_status p_reason). Return reason and change note also need 5 characters.
-- The reason is used once: the audit trigger clears the transaction-local reason after writing the event, so a
-- later direct update in the same transaction cannot reuse it.
-- New migration on top of 059 (059 is not edited). Roll back with supabase/rollbacks/202611250060_hse_form_reason_rules.rollback.sql.

create or replace function private.guard_form_template_write() returns trigger language plpgsql security definer set search_path = '' as $f$
declare v_uid uuid := private.form_session_user(); v_content boolean; v_errs jsonb; v_ok boolean;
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
    when 'retired' then new.status in ('retired','draft','archived')
    when 'archived' then new.status in ('archived','draft')
    else false end;
  if not v_ok then raise exception 'form_status_transition_not_allowed' using errcode = '23514', detail = old.status || ' to ' || new.status; end if;
  if old.status = 'published' and new.status in ('retired','archived') and not private.can_access_hse(new.tenant_id, 'hse.forms.retire', null, true) then
    raise exception 'form_retire_not_permitted' using errcode = '42501'; end if;
  if old.status <> new.status and new.status in ('retired','archived') and length(btrim(coalesce(current_setting('sentriq.form_reason', true), ''))) < 5 then
    raise exception 'form_reason_required' using errcode = '23514'; end if;
  v_content := row(new.title, new.category, new.definition, new.languages) is distinct from row(old.title, old.category, old.definition, old.languages);
  if v_content and old.status = 'in_approval' then raise exception 'form_locked_in_approval' using errcode = '23514'; end if;
  if v_content and new.status <> 'draft' then raise exception 'form_content_change_requires_draft' using errcode = '23514'; end if;
  new.revision := case when v_content then old.revision + 1 else old.revision end;
  new.last_edited_by := case when v_content then v_uid else old.last_edited_by end;
  new.submitted_by := old.submitted_by; new.submitted_at := old.submitted_at;
  if old.status = 'draft' and new.status = 'in_approval' then
    if length(btrim(coalesce(new.change_note, ''))) < 5 then raise exception 'form_change_note_required' using errcode = '22023'; end if;
    v_errs := private.validate_form_definition(new.title, new.languages, new.definition);
    if jsonb_array_length(v_errs) > 0 then raise exception 'form_validation_failed' using errcode = '22023', detail = v_errs::text; end if;
    new.submitted_by := v_uid; new.submitted_at := now(); new.return_reason := null;
  elsif old.status = 'in_approval' and new.status = 'draft' then
    if length(btrim(coalesce(new.return_reason, ''))) < 5 then raise exception 'form_return_reason_required' using errcode = '23514'; end if;
    new.submitted_by := null; new.submitted_at := null;
  elsif old.status = 'in_approval' and new.status = 'published' then
    if not exists (select 1 from hse.form_versions v where v.template_id = new.id and v.approved_at = now() and v.approved_by = v_uid) then
      raise exception 'form_publish_requires_approval' using errcode = '42501'; end if;
  end if;
  return new;
end $f$;
revoke all on function private.guard_form_template_write() from public, anon, authenticated;

create or replace function private.audit_form_status() returns trigger language plpgsql security definer set search_path = '' as $f$
declare v_reason text; v_approver uuid; v_version int;
begin
  if new.status is not distinct from old.status then return null; end if;
  v_reason := coalesce(
    case when old.status = 'in_approval' and new.status = 'draft' then new.return_reason end,
    case when old.status = 'draft' and new.status = 'in_approval' then new.change_note end,
    nullif(current_setting('sentriq.form_reason', true), ''));
  if old.status = 'in_approval' and new.status = 'published' then
    select v.approved_by, v.version into v_approver, v_version from hse.form_versions v where v.template_id = new.id order by v.version desc limit 1;
  end if;
  insert into audit.events(tenant_id, actor_user_id, actor_membership_id, scope_kind, action_key, record_type, record_id, summary)
  values (new.tenant_id, auth.uid(), private.current_membership_id(new.tenant_id), 'tenant',
    'hse.form_templates.status.' || new.status, 'hse.form_templates', new.id,
    jsonb_build_object('from', old.status, 'to', new.status, 'revision', new.revision, 'reason', v_reason,
      'approver', v_approver, 'version', v_version, 'submitted_by', new.submitted_by));
  perform set_config('sentriq.form_reason', '', true);
  return null;
end $f$;
revoke all on function private.audit_form_status() from public, anon, authenticated;

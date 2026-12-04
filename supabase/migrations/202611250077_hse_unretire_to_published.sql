-- 077 (HSE M01, DRAFT, DE): un-retire. A retired template can go back to Published, on the SAME version row (no new version, nothing re-approved), and the move is written to the audit history.
-- Replaces three functions (guard_form_template_write, api.form_set_status, audit_form_status). The old retired -> draft move is removed (it is replaced by retired -> published). Retired -> archived stays.
-- Rules: needs hse.forms.retire (write) like retiring; the template must still equal its latest approved version (hash check), else form_unretire_version_mismatch (23514); no permission: form_unretire_not_permitted (42501).
-- A reason is optional here (it is recorded when given). No iam change. Rollback: 202611250077_hse_unretire_to_published.rollback.sql (puts the old three functions back; templates already published stay published).

CREATE OR REPLACE FUNCTION private.guard_form_template_write()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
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
  if v_content and old.status = 'in_approval' then raise exception 'form_locked_in_approval' using errcode = '23514'; end if;
  if v_content and new.status <> 'draft' then raise exception 'form_content_change_requires_draft' using errcode = '23514'; end if;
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

CREATE OR REPLACE FUNCTION api.form_set_status(p_id uuid, p_expected_revision integer, p_status text, p_reason text DEFAULT NULL::text)
 RETURNS void
 LANGUAGE plpgsql
 SET search_path TO ''
 SET lock_timeout TO '3s'
AS $function$
declare t hse.form_templates;
begin
  if p_status not in ('retired','archived','draft','published') then raise exception 'form_status_transition_not_allowed' using errcode = '23514'; end if;
  t := private.form_lock(p_id, p_expected_revision);
  if t.status = p_status then raise exception 'form_status_unchanged' using errcode = '23514'; end if;
  if p_status = 'published' and t.status <> 'retired' then raise exception 'form_status_transition_not_allowed' using errcode = '23514'; end if;
  perform set_config('sentriq.form_reason', coalesce(nullif(btrim(p_reason), ''), ''), true);
  update hse.form_templates set status = p_status where id = p_id;
end $function$;

CREATE OR REPLACE FUNCTION private.audit_form_status()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_reason text; v_approver uuid; v_version int;
begin
  if new.status is not distinct from old.status then return null; end if;
  v_reason := coalesce(
    case when old.status = 'in_approval' and new.status = 'draft' then new.return_reason end,
    case when old.status = 'draft' and new.status = 'in_approval' then new.change_note end,
    nullif(current_setting('sentriq.form_reason', true), ''));
  if old.status in ('in_approval', 'retired') and new.status = 'published' then
    select v.approved_by, v.version into v_approver, v_version from hse.form_versions v where v.template_id = new.id order by v.version desc limit 1;
  end if;
  insert into audit.events(tenant_id, actor_user_id, actor_membership_id, scope_kind, action_key, record_type, record_id, summary)
  values (new.tenant_id, auth.uid(), private.current_membership_id(new.tenant_id), 'tenant',
    'hse.form_templates.status.' || new.status, 'hse.form_templates', new.id,
    jsonb_build_object('from', old.status, 'to', new.status, 'revision', new.revision, 'reason', v_reason,
      'approver', v_approver, 'version', v_version, 'submitted_by', new.submitted_by)
      || case when old.status = 'retired' and new.status = 'published' then jsonb_build_object('event', 'unretired') else '{}'::jsonb end);
  perform set_config('sentriq.form_reason', '', true);
  return null;
end $function$;

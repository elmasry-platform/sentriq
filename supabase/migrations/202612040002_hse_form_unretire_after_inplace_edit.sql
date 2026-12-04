-- 202612040002 hse_form_unretire_after_inplace_edit. A template that was edited in place can be un-retired again.
-- 202612040001 replaced the served content of a published template in place and wrote the new version row with
-- published_by/published_at and no approved_at. private.guard_form_template_write still required the newest version to
-- carry approved_at, so any form edited in place could never be un-retired (form_unretire_version_mismatch).
--
-- Replaces one function: private.guard_form_template_write. The un-retire check now compares the template's live
-- snapshot hash with the newest version row, whichever path wrote it (approved publish or in-place edit). An un-retire
-- whose content drifted from that newest version is still refused. Nothing else in the function changes, and the hash
-- comparison is the same private.form_hash(private.form_snapshot(new.id)) as before.
-- No table, column, index, policy, IAM, grant or permission change.
-- Rollback: 202612040002_hse_form_unretire_after_inplace_edit.rollback.sql (restores the approved_at requirement).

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
    -- same version: the template must still equal its newest version, from an approved publish or an in-place edit
    if not exists (select 1 from hse.form_versions v where v.tenant_id = new.tenant_id and v.template_id = new.id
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

revoke all on function private.guard_form_template_write() from public, anon, authenticated;

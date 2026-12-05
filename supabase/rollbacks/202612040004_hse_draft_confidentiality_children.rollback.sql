-- Rollback for 202612040004_hse_draft_confidentiality_children.sql. Restores the state after 202612040003 (Draft policies on inspections/findings/evidence only) and the exact previous function bodies.
-- Re-opens: Draft evidence download/usage, action- and follow-up-linked Draft evidence, Actions/updates/follow-ups of Drafts, sync_finding_questions. Run BEFORE the 202612040003 rollback.
-- Also remove 'private.action_draft_readable(uuid, uuid)' and 'private.evidence_draft_readable(uuid, text, uuid, uuid, uuid)' from scripts/security_catalog_checks.ps1.
drop policy if exists follow_ups_draft_confidentiality on hse.follow_ups;
drop policy if exists action_updates_draft_confidentiality on hse.action_updates;
drop policy if exists corrective_actions_draft_confidentiality on hse.corrective_actions;
drop policy if exists evidence_files_draft_confidentiality on hse.evidence_files;
create policy evidence_files_draft_confidentiality on hse.evidence_files as restrictive for select to authenticated
  using (private.draft_inspection_readable(tenant_id, inspection_id));
drop function if exists private.evidence_draft_readable(uuid, text, uuid, uuid, uuid);
drop function if exists private.action_draft_readable(uuid, uuid);
-- previous bodies (as of 202612040003)
CREATE OR REPLACE FUNCTION api.evidence_get_download(p_tenant_id uuid, p_evidence_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare e hse.evidence_files;
begin
  if auth.uid() is null then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  select * into e from hse.evidence_files where id = p_evidence_id and tenant_id = p_tenant_id;
  if e.id is null or not (private.can_access_hse(e.tenant_id, 'hse.evidence.read', e.site_id, false, e.linked_record_type, e.linked_record_id)
      or private.can_access_hse(e.tenant_id, 'hse.evidence.upload', e.site_id, false, e.linked_record_type, e.linked_record_id)
      or private.evidence_review_visible(e.tenant_id, e.site_id, e.inspection_id, e.status, e.scan_state, e.superseded_by)) then
    raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  if e.status <> 'confirmed' or e.scan_state = 'infected' or (e.scan_state = 'not_scanned' and not private.evidence_allow_unscanned()) then
    raise exception 'evidence_not_available' using errcode = '22023'; end if;
  insert into audit.events(tenant_id, actor_user_id, scope_kind, action_key, record_type, record_id, summary)
  values (e.tenant_id, auth.uid(), 'tenant', 'hse.evidence.download_requested', 'hse.evidence_files', e.id, jsonb_build_object('storage_key', e.storage_key));
  return jsonb_build_object('evidenceId', e.id, 'storageKey', e.storage_key, 'fileName', e.file_name, 'mimeType', e.mime_type, 'sizeBytes', e.size_bytes,
    'sha256', e.sha256, 'supersededBy', e.superseded_by, 'expiresInSeconds', 600, 'disposition', 'attachment');
end $function$;

CREATE OR REPLACE FUNCTION api.evidence_usage(p_tenant_id uuid, p_linked_type text, p_linked_id uuid, p_supersedes uuid DEFAULT NULL::uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_site uuid; v_ins uuid; v_cnt int := 0; v_bytes bigint := 0;
begin
  if auth.uid() is null then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  v_site := case p_linked_type
    when 'inspection' then (select i.site_id from hse.inspections i where i.tenant_id = p_tenant_id and i.id = p_linked_id)
    when 'finding' then (select f.site_id from hse.findings f where f.tenant_id = p_tenant_id and f.id = p_linked_id)
    when 'action' then (select a.site_id from hse.corrective_actions a where a.tenant_id = p_tenant_id and a.id = p_linked_id)
    when 'follow_up' then (select a.site_id from hse.follow_ups f join hse.corrective_actions a on a.tenant_id = f.tenant_id and a.id = f.action_id where f.tenant_id = p_tenant_id and f.id = p_linked_id) end;
  if v_site is null or not private.can_access_hse(p_tenant_id, 'hse.evidence.upload', v_site, true, p_linked_type, p_linked_id) then
    raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  v_ins := case p_linked_type
    when 'inspection' then p_linked_id
    when 'finding' then (select f.inspection_id from hse.findings f where f.tenant_id = p_tenant_id and f.id = p_linked_id)
    when 'action' then (select a.inspection_id from hse.corrective_actions a where a.tenant_id = p_tenant_id and a.id = p_linked_id)
    when 'follow_up' then (select a.inspection_id from hse.follow_ups fu join hse.corrective_actions a on a.tenant_id = fu.tenant_id and a.id = fu.action_id where fu.tenant_id = p_tenant_id and fu.id = p_linked_id) end;
  if v_ins is null then
    return jsonb_build_object('inspectionId', null, 'count', 0, 'bytes', 0, 'maxFiles', null, 'maxBytes', null);
  end if;
  select count(*), coalesce(sum(e.size_bytes), 0) into v_cnt, v_bytes from hse.evidence_files e
   where e.tenant_id = p_tenant_id and e.quota_inspection_id = v_ins and e.superseded_by is null
     and not (e.id is not distinct from p_supersedes and e.status = 'confirmed' and e.linked_record_type = p_linked_type and e.linked_record_id = p_linked_id)
     and (e.status = 'confirmed' or (e.status = 'pending' and e.last_upload_activity_at > now() - private.evidence_pending_ttl()));
  return jsonb_build_object('inspectionId', v_ins, 'count', v_cnt, 'bytes', v_bytes,
    'maxFiles', private.evidence_max_files(), 'maxBytes', private.evidence_inspection_max_bytes());
end $function$;

CREATE OR REPLACE FUNCTION private.sync_finding_questions(p_tenant uuid, p_inspection uuid)
 RETURNS text[]
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
  select coalesce(array_agg(distinct f.question_id), '{}') from hse.findings f
   where f.tenant_id = p_tenant and f.inspection_id = p_inspection and f.question_id is not null
     and auth.uid() is not null and private.current_membership_id(p_tenant) is not null
$function$;

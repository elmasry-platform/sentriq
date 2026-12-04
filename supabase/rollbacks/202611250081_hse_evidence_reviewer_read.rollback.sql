-- Rollback of 081: old download body, old view, drop policy and helper.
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
      or private.can_access_hse(e.tenant_id, 'hse.evidence.upload', e.site_id, false, e.linked_record_type, e.linked_record_id)) then
    raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  if e.status <> 'confirmed' or e.scan_state = 'infected' or (e.scan_state = 'not_scanned' and not private.evidence_allow_unscanned()) then
    raise exception 'evidence_not_available' using errcode = '22023'; end if;
  insert into audit.events(tenant_id, actor_user_id, scope_kind, action_key, record_type, record_id, summary)
  values (e.tenant_id, auth.uid(), 'tenant', 'hse.evidence.download_requested', 'hse.evidence_files', e.id, jsonb_build_object('storage_key', e.storage_key));
  return jsonb_build_object('evidenceId', e.id, 'storageKey', e.storage_key, 'fileName', e.file_name, 'mimeType', e.mime_type, 'sizeBytes', e.size_bytes,
    'sha256', e.sha256, 'supersededBy', e.superseded_by, 'expiresInSeconds', 600, 'disposition', 'attachment');
end $function$;
drop policy if exists evidence_read_reviewer on hse.evidence_files;
create or replace view api.v_evidence with (security_invoker = true) as
SELECT id,
    tenant_id AS "workspaceId",
    site_id AS "siteId",
    file_name AS "fileName",
    mime_type AS "mimeType",
    size_bytes AS "sizeBytes",
    status,
    linked_record_type AS "linkedRecordType",
    linked_record_id AS "linkedRecordId",
    uploaded_by AS "uploadedBy",
    created_at AS "createdAt",
    storage_key AS "storageKey"
   FROM hse.evidence_files;
drop function if exists private.evidence_review_visible(uuid, uuid, uuid, text, text, uuid);

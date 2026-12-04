-- 081 (HSE M05/M04, DRAFT, DE): a reviewer can see and download CONFIRMED, non-infected evidence of an inspection he may review at his site and stage. Nothing else.
-- Why: evidence_read needs hse.evidence.read or .upload, which a reviewer does not hold, so api.v_evidence returned 0 rows for him (measured with 080). No iam.roles or role_permissions change.
-- Scope: helper private.evidence_review_visible (definer, search_path '', auth.uid() stays the caller): true only when the evidence is confirmed, not infected, scanned (or unscanned allowed by the existing switch), NOT superseded,
-- belongs to an inspection of the same company and site that is submitted, in review, returned or approved (never a draft or cancelled one), and the caller holds the review key for that inspection (generic or the current stage key, same task-scope call as 079). Used in two places: a new SELECT policy
-- on hse.evidence_files, and api.evidence_get_download (one extra OR branch; the status/infected/unscanned refusals stay as they were). No upload, confirm or discard right is added.
-- api.v_evidence now blanks storageKey for a caller who holds neither hse.evidence.read nor .upload at that site (a reviewer gets file name, type, size, status but no storage path). Same columns, same order. The file itself is reached only through
-- api.evidence_get_download (short-lived signed link made by the app, storage stays private).
-- A reviewer sees the evidence only while the inspection is at a stage whose key he holds (or if he holds the generic review key): after he approves his stage and it moves on, he no longer sees it. Intended: the stage key decides, same as reading the inspection.
-- Rollback: 202611250081_hse_evidence_reviewer_read.rollback.sql (old download body, old view, drops policy and helper).
create or replace function private.evidence_review_visible(p_tenant_id uuid, p_site_id uuid, p_inspection_id uuid, p_status text, p_scan_state text, p_superseded_by uuid)
returns boolean language sql stable security definer set search_path = '' as $f$
  select p_inspection_id is not null and p_status = 'confirmed' and p_scan_state <> 'infected'
     and (p_scan_state <> 'not_scanned' or private.evidence_allow_unscanned()) and p_superseded_by is null
     and exists (select 1 from hse.inspections i
          where i.tenant_id = p_tenant_id and i.id = p_inspection_id and i.site_id = p_site_id
            and i.status in ('submitted', 'in_review', 'returned', 'approved')
            and (private.can_access_hse(i.tenant_id, 'hse.inspections.review', i.site_id, false, 'review', i.id)
              or private.can_access_hse(i.tenant_id, 'hse.inspections.review.' || i.current_stage, i.site_id, false, 'review', i.id)))
$f$;
revoke all on function private.evidence_review_visible(uuid, uuid, uuid, text, text, uuid) from public, anon;
grant execute on function private.evidence_review_visible(uuid, uuid, uuid, text, text, uuid) to authenticated;
drop policy if exists evidence_read_reviewer on hse.evidence_files;
create policy evidence_read_reviewer on hse.evidence_files for select to authenticated
  using (private.evidence_review_visible(tenant_id, site_id, inspection_id, status, scan_state, superseded_by));
create or replace view api.v_evidence with (security_invoker = true) as
 select id, tenant_id as "workspaceId", site_id as "siteId", file_name as "fileName", mime_type as "mimeType", size_bytes as "sizeBytes", status,
        linked_record_type as "linkedRecordType", linked_record_id as "linkedRecordId", uploaded_by as "uploadedBy", created_at as "createdAt",
        case when private.can_access_hse(tenant_id, 'hse.evidence.read', site_id, false, linked_record_type, linked_record_id)
               or private.can_access_hse(tenant_id, 'hse.evidence.upload', site_id, false, linked_record_type, linked_record_id) then storage_key end as "storageKey"
   from hse.evidence_files;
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

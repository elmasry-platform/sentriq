-- 083 DRAFT (not applied anywhere; could instead be folded into 068, see the report). Read-only function for the Backend content check:
-- the uploader asks for the object name, file name, declared type, size and status of their own evidence row. No write, no audit row.
-- One answer (evidence_not_found) for no row, another uploader's row, another tenant and a reader: no id oracle. The status is returned as is;
-- the Backend refuses anything that is not pending. The object name goes only to the uploader (the intake answer already gave it to them).
create or replace function api.evidence_get_pending(p_tenant_id uuid, p_evidence_id uuid) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare e hse.evidence_files;
begin
  if auth.uid() is null then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  select * into e from hse.evidence_files x where x.id = p_evidence_id and x.tenant_id = p_tenant_id and x.uploaded_by = auth.uid();
  if e.id is null then raise exception 'evidence_not_found' using errcode = '22023'; end if;
  -- the uploader must still hold the upload permission on that site and record (same check as confirm)
  if not private.can_access_hse(e.tenant_id, 'hse.evidence.upload', e.site_id, true, e.linked_record_type, e.linked_record_id) then
    raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  return jsonb_build_object('storageKey', e.storage_key, 'fileName', e.file_name, 'mimeType', e.mime_type, 'sizeBytes', e.size_bytes, 'status', e.status);
end $f$;
revoke all on function api.evidence_get_pending(uuid, uuid) from public, anon, service_role;
grant execute on function api.evidence_get_pending(uuid, uuid) to authenticated;

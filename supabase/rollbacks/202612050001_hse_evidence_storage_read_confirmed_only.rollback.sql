-- Rollback for 202612050001_hse_evidence_storage_read_confirmed_only.sql. Restores the 084 policy.
-- RE-OPENS: an uploader can read, and create a signed URL for, their own pending object before the scan worker has looked at it.
drop policy if exists sentriq_evidence_read on storage.objects;
create policy sentriq_evidence_read on storage.objects for select to authenticated using (
  bucket_id='sentriq-hse-evidence' and exists (
    select 1 from hse.evidence_files e where e.storage_key=storage.objects.name
      and e.tenant_id=private.path_uuid(split_part(storage.objects.name,'/',1))
      and e.site_id=private.path_uuid(split_part(storage.objects.name,'/',2))
      and (e.status='confirmed' or (e.status='pending' and e.uploaded_by=auth.uid()))
      and (private.can_access_hse(e.tenant_id,'hse.evidence.read',e.site_id,false,e.linked_record_type,e.linked_record_id)
        or private.can_access_hse(e.tenant_id,'hse.evidence.upload',e.site_id,false,e.linked_record_type,e.linked_record_id))));

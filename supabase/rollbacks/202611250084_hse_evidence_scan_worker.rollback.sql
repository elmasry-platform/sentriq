-- Rollback 084: restores api.evidence_confirm from 068 (run the confirm function block of 068 again), drops the worker path.
-- confirm as in 068 (copied from the 068 file)
create or replace function api.evidence_confirm(p_tenant_id uuid, p_evidence_id uuid, p_sha256 text) returns void
language plpgsql security definer set search_path = '' as $f$
declare e hse.evidence_files; o record; v_rows int;
begin
  if auth.uid() is null then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  select * into e from hse.evidence_files where id = p_evidence_id and tenant_id = p_tenant_id for update;
  if e.id is null or e.uploaded_by is distinct from auth.uid()
     or not private.can_access_hse(e.tenant_id, 'hse.evidence.upload', e.site_id, true, e.linked_record_type, e.linked_record_id) then
    raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  if e.status <> 'pending' then raise exception 'evidence_not_pending' using errcode = '22023'; end if;
  if p_sha256 is null or p_sha256 !~ '^[0-9a-f]{64}$' then raise exception 'evidence_hash_invalid' using errcode = '22023'; end if;
  if e.created_at <= now() - private.evidence_pending_ttl() then raise exception 'evidence_pending_expired' using errcode = '22023'; end if;
  if e.scan_state = 'infected' then raise exception 'evidence_infected' using errcode = '22023'; end if;
  if e.scan_state = 'not_scanned' and not private.evidence_allow_unscanned() then raise exception 'evidence_scan_required' using errcode = '22023'; end if;
  -- the hash and the detected type come from the scanner path; the uploader only repeats the hash
  if e.scan_state = 'clean' then
    if p_sha256 is distinct from e.scan_sha256 then raise exception 'evidence_hash_mismatch' using errcode = '22023'; end if;
    if e.scan_detected_mime is distinct from e.mime_type then raise exception 'evidence_content_mismatch' using errcode = '22023'; end if;
  end if;
  select * into o from storage.objects where bucket_id = 'sentriq-hse-evidence' and name = e.storage_key;
  if o.id is null then raise exception 'evidence_object_missing' using errcode = '22023'; end if;
  if coalesce(o.owner_id, o.owner::text) is distinct from auth.uid()::text or (o.metadata ->> 'size') is distinct from e.size_bytes::text
     or lower(btrim(split_part(coalesce(o.metadata ->> 'mimetype', ''), ';', 1))) is distinct from e.mime_type then
    raise exception 'evidence_object_mismatch' using errcode = '22023'; end if;
  update hse.evidence_files set status = 'confirmed', sha256 = p_sha256, detected_mime = e.scan_detected_mime, confirmed_at = now() where id = e.id and status = 'pending';
  get diagnostics v_rows = row_count;
  if v_rows <> 1 then raise exception 'evidence_not_pending' using errcode = '22023'; end if;
  if e.supersedes is not null then
    update hse.evidence_files set superseded_by = e.id where id = e.supersedes and tenant_id = e.tenant_id and superseded_by is null and status = 'confirmed';
    get diagnostics v_rows = row_count;
    if v_rows <> 1 then raise exception 'evidence_supersede_invalid' using errcode = '22023'; end if;
  end if;
  insert into audit.events(tenant_id, actor_user_id, scope_kind, action_key, record_type, record_id, summary)
  values (e.tenant_id, auth.uid(), 'tenant', 'hse.evidence.confirmed', 'hse.evidence_files', e.id,
          jsonb_build_object('storage_key', e.storage_key, 'sha256', p_sha256, 'scan_state', e.scan_state, 'supersedes', e.supersedes));
end $f$;
drop index if exists hse.evidence_files_storage_key_uidx;
grant execute on function api.evidence_report_scan(uuid, uuid, text, text, text) to service_role;
grant execute on function api.evidence_cleanup_expired() to service_role;
drop trigger if exists z_evidence_confirmed_path_guard on hse.evidence_files;
drop function if exists private.guard_evidence_confirmed_path();
drop function if exists api.evidence_get_status(uuid, uuid);
drop function if exists api.evidence_worker_report_scan(uuid, uuid, text, text, bigint, text, uuid, text);
drop function if exists api.evidence_worker_pending_scans(integer);
drop table if exists hse.evidence_scan_results;
drop function if exists private.guard_scan_results_append_only();
revoke usage on schema api from sentriq_evidence_worker;
-- restore the 001 read policy on storage.objects
drop policy if exists sentriq_evidence_read on storage.objects;
create policy sentriq_evidence_read on storage.objects for select to authenticated using (
  bucket_id='sentriq-hse-evidence' and exists (
    select 1 from hse.evidence_files e where e.storage_key=storage.objects.name
      and e.tenant_id=private.path_uuid(split_part(storage.objects.name,'/',1))
      and e.site_id=private.path_uuid(split_part(storage.objects.name,'/',2))
      and (e.status='confirmed' or e.uploaded_by=auth.uid())
      and (private.can_access_hse(e.tenant_id,'hse.evidence.read',e.site_id,false,e.linked_record_type,e.linked_record_id)
        or private.can_access_hse(e.tenant_id,'hse.evidence.upload',e.site_id,false,e.linked_record_type,e.linked_record_id))));
drop role if exists sentriq_evidence_worker;

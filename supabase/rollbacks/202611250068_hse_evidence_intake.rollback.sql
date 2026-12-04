-- Rollback of 068. Restores the 046 api.confirm_evidence (no hash, no scan check) and the 056 bucket limits, drops the new functions, triggers and columns.
-- Data loss: scan_sha256, scan_detected_mime, inspection_id, client_request_id, sha256, original_sha256, detected_mime, scan_state, confirmed_at, supersedes, superseded_by and original_name values are deleted.
-- Evidence rows that were rejected because a scan said infected stay rejected.
drop trigger if exists a_evidence_intake_rules on hse.evidence_files;
drop trigger if exists evidence_final_guard on hse.evidence_files;
drop function if exists private.evidence_intake_rules();
drop function if exists private.guard_evidence_final();
drop function if exists api.evidence_create_intent(uuid, text, uuid, text, text, bigint, text, uuid, uuid);
drop function if exists api.evidence_confirm(uuid, uuid, text);
drop function if exists api.evidence_discard(uuid, uuid);
drop function if exists api.evidence_report_scan(uuid, uuid, text, text, text);
drop function if exists api.evidence_usage(uuid, text, uuid, uuid);
drop function if exists api.evidence_cleanup_expired();
drop function if exists private.evidence_pending_ttl();
drop index if exists hse.evidence_client_request_uidx;
drop index if exists hse.evidence_inspection_idx;
drop function if exists api.evidence_get_download(uuid, uuid);
drop function if exists private.evidence_clean_name(text);
drop function if exists private.evidence_ext_class(text);
drop function if exists private.evidence_is_archive(text);
drop function if exists private.evidence_is_blocked(text);
drop function if exists private.evidence_photo_max_bytes();
drop function if exists private.evidence_file_max_bytes();
drop function if exists private.evidence_inspection_max_bytes();
drop function if exists private.evidence_max_files();
drop function if exists private.evidence_allow_unscanned();
alter table hse.evidence_files drop constraint if exists evidence_scan_state_check;
alter table hse.evidence_files drop constraint if exists evidence_sha256_check;
alter table hse.evidence_files drop constraint if exists evidence_original_sha256_check;
alter table hse.evidence_files drop constraint if exists evidence_scan_sha256_check;
alter table hse.evidence_files drop column if exists original_name, drop column if exists sha256, drop column if exists original_sha256, drop column if exists detected_mime,
  drop column if exists scan_state, drop column if exists confirmed_at, drop column if exists supersedes, drop column if exists superseded_by, drop column if exists scan_sha256, drop column if exists scan_detected_mime, drop column if exists inspection_id, drop column if exists client_request_id;
create or replace function api.confirm_evidence(p_tenant_id uuid, p_evidence_id uuid) returns void
language plpgsql security definer set search_path = '' as $$
declare e hse.evidence_files%rowtype; v_rows integer; o record;
begin
  if auth.uid() is null then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  -- Lock the row so two concurrent confirmations run one after the other.
  select * into e from hse.evidence_files where id = p_evidence_id and tenant_id = p_tenant_id for update;
  if e.id is null
     or e.uploaded_by is distinct from auth.uid()
     or not private.can_access_hse(e.tenant_id, 'hse.evidence.upload', e.site_id, true, e.linked_record_type, e.linked_record_id) then
    raise exception 'insufficient_privilege' using errcode = '42501';
  end if;
  if e.status <> 'pending' then
    raise exception 'evidence is not pending' using errcode = '22023';
  end if;
  select * into o from storage.objects where bucket_id = 'sentriq-hse-evidence' and name = e.storage_key;
  if o.id is null then
    raise exception 'evidence object is not stored' using errcode = '22023';
  end if;
  -- The stored object must be the one this user uploaded and match what the row declares.
  -- owner_id (text) is the current Supabase column, owner (uuid) the older one. The mime type is compared as a base type
  -- (charset suffix ignored). application/octet-stream is accepted because storage reports it when the client set no type;
  -- that case is weaker, so the size and owner checks carry the weight there.
  if coalesce(o.owner_id, o.owner::text) is distinct from auth.uid()::text
     or (o.metadata ->> 'size') is distinct from e.size_bytes::text
     or lower(btrim(split_part(coalesce(o.metadata ->> 'mimetype', ''), ';', 1)))
          not in (lower(btrim(split_part(e.mime_type, ';', 1))), 'application/octet-stream') then
    raise exception 'evidence object does not match the record' using errcode = '22023';
  end if;
  update hse.evidence_files set status = 'confirmed' where id = e.id and status = 'pending';
  get diagnostics v_rows = row_count;
  if v_rows <> 1 then
    raise exception 'evidence is not pending' using errcode = '22023';
  end if;
  insert into audit.events(tenant_id, actor_user_id, scope_kind, action_key, record_type, record_id, summary)
  values (e.tenant_id, auth.uid(), 'tenant', 'hse.evidence.confirmed', 'hse.evidence_files', e.id,
          jsonb_build_object('storage_key', e.storage_key));
end $$;
revoke all on function api.confirm_evidence(uuid, uuid) from public, anon, service_role;
grant execute on function api.confirm_evidence(uuid, uuid) to authenticated;
do $b$ begin
  if exists (select 1 from information_schema.columns where table_schema = 'storage' and table_name = 'buckets' and column_name = 'allowed_mime_types') then
    update storage.buckets set file_size_limit = 10485760, allowed_mime_types = array['image/jpeg','image/png','image/webp','application/pdf'] where id = 'sentriq-hse-evidence';
  end if;
end $b$;

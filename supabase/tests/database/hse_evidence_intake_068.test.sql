-- 068 (HSE M05): evidence intake rules, scan state, hashes, immutability, supersede, download gate.
-- Embeds the rollback and the migration (checked by scripts/check_068_embed.sh). Needs 062 to 067 applied. Rolled back at the end.
begin;
-- Undo the 202612040003 policy first: it reads evidence_files.inspection_id, which this pre-068 state drops (it is a policy only, no data; transaction-local).
drop policy if exists evidence_files_draft_confidentiality on hse.evidence_files;
-- Undo 202612050001 (P2-01) first: its policy reads hse.evidence_files.scan_state, so it blocks the scan_state column drop below. Same statement as its rollback file.
drop policy if exists sentriq_evidence_read on storage.objects;
create policy sentriq_evidence_read on storage.objects for select to authenticated using (
  bucket_id='sentriq-hse-evidence' and exists (
    select 1 from hse.evidence_files e where e.storage_key=storage.objects.name
      and e.tenant_id=private.path_uuid(split_part(storage.objects.name,'/',1))
      and e.site_id=private.path_uuid(split_part(storage.objects.name,'/',2))
      and (e.status='confirmed' or (e.status='pending' and e.uploaded_by=auth.uid()))
      and (private.can_access_hse(e.tenant_id,'hse.evidence.read',e.site_id,false,e.linked_record_type,e.linked_record_id)
        or private.can_access_hse(e.tenant_id,'hse.evidence.upload',e.site_id,false,e.linked_record_type,e.linked_record_id))));
-- Undo the 084 and 085 objects first (this test embeds the 068 state). Same statements as the 084 and 085 rollback files, without the role drop.
drop function if exists api.evidence_worker_cleanup_done(uuid[]);
drop function if exists api.evidence_worker_quarantine_done(uuid[]);
drop function if exists api.evidence_worker_quarantine(integer);
drop function if exists private.evidence_infected_deletable(hse.evidence_files);
drop function if exists private.evidence_quarantine_due(hse.evidence_files);
drop function if exists private.evidence_is_infected(hse.evidence_files);
drop function if exists private.evidence_quarantine_bucket();
drop function if exists private.evidence_infected_retention();
drop function if exists api.evidence_worker_cleanup(boolean, integer);
drop function if exists private.evidence_object_deletable(hse.evidence_files);
drop table if exists hse.evidence_cleanup_log;
drop function if exists private.evidence_rejected_retention();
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
drop function if exists api.evidence_worker_report_scan(uuid, uuid, text, text, bigint, text, uuid, text);
drop function if exists api.evidence_worker_pending_scans(integer);
drop table if exists hse.evidence_scan_results;
drop function if exists private.guard_scan_results_append_only();
select extensions.plan(303);
grant usage on schema extensions to anon, authenticated, service_role;
-- Local stub storage has only owner; real Supabase has metadata. Harmless no-op on real Supabase.
-- Local stub only: real Supabase storage already has metadata and owner_id (and its tables are not owned by postgres).
do $$ begin
  if not exists (select 1 from information_schema.columns where table_schema='storage' and table_name='objects' and column_name='metadata') then
    execute 'alter table storage.objects add column metadata jsonb'; end if;
  if not exists (select 1 from information_schema.columns where table_schema='storage' and table_name='objects' and column_name='owner_id') then
    execute 'alter table storage.objects add column owner_id text'; end if;
end $$;
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
insert into auth.users(id,aud,role,email,encrypted_password,email_confirmed_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at) values
 ('00000000-0000-0000-0000-0000000009c1','authenticated','authenticated','ev-owner@example.test','',now(),'{}','{}',now(),now()),
 ('00000000-0000-0000-0000-0000000009c2','authenticated','authenticated','ev-up-a@example.test','',now(),'{}','{}',now(),now()),
 ('00000000-0000-0000-0000-0000000009c3','authenticated','authenticated','ev-read-a@example.test','',now(),'{}','{}',now(),now()),
 ('00000000-0000-0000-0000-0000000009c5','authenticated','authenticated','ev-up2-a@example.test','',now(),'{}','{}',now(),now()),
 ('00000000-0000-0000-0000-0000000009c4','authenticated','authenticated','ev-up-b@example.test','',now(),'{}','{}',now(),now());
select private.bootstrap_platform_owner('00000000-0000-0000-0000-0000000009c1');
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c1',true);
select set_config('request.jwt.claim.role','authenticated',true);
insert into core.tenants(id,name,created_by) values ('9a000000-0000-0000-0000-00000000000a','Evidence A','00000000-0000-0000-0000-0000000009c1'),('9b000000-0000-0000-0000-00000000000b','Evidence B','00000000-0000-0000-0000-0000000009c1');
insert into iam.memberships(id,tenant_id,user_id,member_role,status,email) values
 ('92000000-0000-0000-0000-000000000001','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009c2','employee','active','ev-up-a@example.test'),
 ('92000000-0000-0000-0000-000000000002','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009c3','employee','active','ev-read-a@example.test'),
 ('92000000-0000-0000-0000-000000000004','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009c5','employee','active','ev-up2-a@example.test'),
 ('92000000-0000-0000-0000-000000000003','9b000000-0000-0000-0000-00000000000b','00000000-0000-0000-0000-0000000009c4','employee','active','ev-up-b@example.test');
insert into core.tenant_entitlements(tenant_id,module_key,status,changed_by) select x,'hse','active','00000000-0000-0000-0000-0000000009c1' from (values ('9a000000-0000-0000-0000-00000000000a'::uuid),('9b000000-0000-0000-0000-00000000000b'::uuid)) v(x);
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment,source_kind,legacy_entitlement_id)
 select e.tenant_id,e.module_key,e.created_at,'infinity'::timestamptz,e.changed_by,'Synthetic evidence fixture','complimentary','legacy_backfill',e.id
 from core.tenant_entitlements e where e.tenant_id in ('9a000000-0000-0000-0000-00000000000a','9b000000-0000-0000-0000-00000000000b') and e.module_key='hse';
insert into core.sites(id,tenant_id,name,code) values ('93000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','Ev Site A','EA'),('93000000-0000-0000-0000-0000000000b1','9b000000-0000-0000-0000-00000000000b','Ev Site B','EB');
insert into iam.site_access(tenant_id,membership_id,site_id,granted_by) values
 ('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-000000000004','93000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000009c1'),
 ('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-000000000001','93000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000009c1'),('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-000000000002','93000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000009c1'),('9b000000-0000-0000-0000-00000000000b','92000000-0000-0000-0000-000000000003','93000000-0000-0000-0000-0000000000b1','00000000-0000-0000-0000-0000000009c1');
insert into iam.roles(tenant_id,role_key,label,role_family,created_by) values
 ('9a000000-0000-0000-0000-00000000000a','ev_uploader','Evidence Uploader','employee','00000000-0000-0000-0000-0000000009c1'),('9a000000-0000-0000-0000-00000000000a','ev_reader','Evidence Reader','employee','00000000-0000-0000-0000-0000000009c1'),('9b000000-0000-0000-0000-00000000000b','ev_uploader','Evidence Uploader','employee','00000000-0000-0000-0000-0000000009c1');
insert into iam.role_permissions(role_id,permission_key,scope_kind,can_read,can_write)
 select r.id,p.k,'tenant',true,p.w from iam.roles r join (values ('ev_uploader','hse.evidence.upload',true),('ev_reader','hse.evidence.read',false)) p(rk,k,w) on p.rk=r.role_key
 where r.tenant_id in ('9a000000-0000-0000-0000-00000000000a','9b000000-0000-0000-0000-00000000000b');
insert into iam.role_versions(tenant_id,role_id,version_no,role_family,status,created_by,published_at)
 select tenant_id,id,1,role_family,'published','00000000-0000-0000-0000-0000000009c1',now() from iam.roles where role_key in ('ev_uploader','ev_reader') and tenant_id in ('9a000000-0000-0000-0000-00000000000a','9b000000-0000-0000-0000-00000000000b');
alter table iam.role_version_permissions disable trigger role_version_permission_immutable;
insert into iam.role_version_permissions(role_version_id,permission_key,scope_kind,can_read,can_write)
 select rv.id,rp.permission_key,rp.scope_kind,rp.can_read,rp.can_write from iam.role_versions rv join iam.role_permissions rp on rp.role_id=rv.role_id join iam.roles r on r.id=rv.role_id
 where r.role_key in ('ev_uploader','ev_reader') and r.tenant_id in ('9a000000-0000-0000-0000-00000000000a','9b000000-0000-0000-0000-00000000000b');
alter table iam.role_version_permissions enable trigger role_version_permission_immutable;
insert into iam.membership_roles(tenant_id,membership_id,role_id,role_version_id,granted_by)
 select r.tenant_id,m.id,r.id,rv.id,'00000000-0000-0000-0000-0000000009c1' from iam.roles r join iam.role_versions rv on rv.role_id=r.id and rv.version_no=1
 join iam.memberships m on m.tenant_id=r.tenant_id
 where (r.role_key='ev_uploader' and m.user_id in ('00000000-0000-0000-0000-0000000009c5','00000000-0000-0000-0000-0000000009c2','00000000-0000-0000-0000-0000000009c4')) or (r.role_key='ev_reader' and m.user_id='00000000-0000-0000-0000-0000000009c3');
-- A finding in tenant A so evidence has a record to link to (fixture bypasses workflow triggers).
set local session_replication_role = replica;
insert into hse.form_templates(id,tenant_id,title,category,status,revision,definition,owner_membership_id,created_by) values('94000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','{"en":"T"}','t','published',1,'{}','92000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000009c1');
insert into hse.form_versions(id,tenant_id,template_id,version,snapshot,published_by) values('95000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','94000000-0000-0000-0000-0000000000a1',1,'{}','00000000-0000-0000-0000-0000000009c1');
insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,status,current_stage,submitted_at) values('96000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','95000000-0000-0000-0000-0000000000a1','Ev insp','92000000-0000-0000-0000-000000000001','submitted','reviewer_1',now());
insert into hse.findings(id,tenant_id,site_id,inspection_id,title,created_by) values('97000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','96000000-0000-0000-0000-0000000000a1','Ev finding','00000000-0000-0000-0000-0000000009c1');
insert into storage.buckets(id,name,public) values ('sentriq-hse-evidence','sentriq-hse-evidence',false) on conflict do nothing;
-- Local stub storage only: real Supabase storage already has these columns, and its tables are not owned by the database user the suite connects as, so each add is guarded by existence (the same pattern as the 085 test).
do $$ begin
  if not exists (select 1 from information_schema.columns where table_schema='storage' and table_name='buckets' and column_name='file_size_limit') then
    execute 'alter table storage.buckets add column file_size_limit bigint'; end if;
  if not exists (select 1 from information_schema.columns where table_schema='storage' and table_name='buckets' and column_name='allowed_mime_types') then
    execute 'alter table storage.buckets add column allowed_mime_types text[]'; end if;
  if not exists (select 1 from information_schema.columns where table_schema='storage' and table_name='objects' and column_name='metadata') then
    execute 'alter table storage.objects add column metadata jsonb'; end if;
  if not exists (select 1 from information_schema.columns where table_schema='storage' and table_name='objects' and column_name='owner_id') then
    execute 'alter table storage.objects add column owner_id text'; end if;
end $$;
update storage.buckets set file_size_limit=10485760, allowed_mime_types=array['image/jpeg','image/png','image/webp','application/pdf'] where id='sentriq-hse-evidence';
grant execute on all functions in schema extensions to anon, authenticated, service_role;
-- undo 081 first (it depends on scan_state, status and superseded_by)
-- Rollback of 082: drop the storage read policy for the reviewer (it uses the 081 helper).
drop policy if exists sentriq_evidence_read_reviewer on storage.objects;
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
drop trigger if exists b_evidence_stamp_times on hse.evidence_files; -- 090 trigger depends on scan_state
-- BEGIN EMBEDDED 068 ROLLBACK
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
-- END EMBEDDED 068 ROLLBACK
reset role;
set local session_replication_role = replica;
insert into hse.evidence_files(id,tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,uploaded_by,status) values('98000000-0000-0000-0000-000000000001','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','inspection','96000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/old0.pdf','old0.pdf','application/pdf',10,'00000000-0000-0000-0000-0000000009c2','confirmed');
insert into hse.evidence_files(id,tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,uploaded_by,status) values('98000000-0000-0000-0000-000000000002','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','finding','97000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/old1.pdf','old1.pdf','application/pdf',10,'00000000-0000-0000-0000-0000000009c2','confirmed');
set local session_replication_role = origin;
drop trigger if exists b_evidence_stamp_times on hse.evidence_files; -- 090 trigger depends on scan_state
-- BEGIN EMBEDDED 068
-- 068 (HSE M05): evidence intake rules, scan state, hash fields, immutability, supersede, download gate.
-- Decision 6 (relayed by Main): photo 10 MB, file 25 MB, 100 MB per inspection (1 MB = 1,048,576 bytes), no video, signed links 10 minutes,
-- client compression keeps the original hash, virus scan, executables blocked. File count per inspection (20) is a default pending Mohamed.
-- What the database does: normalise the name, allowlist by extension and mime, block active and executable types and archives,
-- check size per file and per inspection (files and bytes, pending and confirmed count, superseded and rejected do not), keep scan state and hashes,
-- make confirmed evidence final, and gate downloads. All rules live in a BEFORE INSERT trigger, so a direct table insert cannot skip them.
-- What it cannot do: read file bytes. The Backend computes sha256 and sniffs the content, then calls api.evidence_confirm; the database checks the
-- claim against the declared type and size but cannot prove the hash. The scan result comes from the scanner path (service_role only).
-- OPEN POINT for Mohamed: confirming a file that was never scanned (not_scanned) is refused. One switch, private.evidence_allow_unscanned(), default false.
-- BREAKING: api.confirm_evidence(uuid, uuid) from 046 no longer confirms (it had no hash and no scan check). Use api.evidence_confirm.
-- REVIEW 160 changes: the scanner path reports the sha256 and the detected type (confirm must give the same sha256; the uploader's own
-- sniff is not used); pending uploads older than 24 hours stop counting and are rejected by api.evidence_cleanup_expired(); the inspection id is kept
-- on the evidence row, so a removed finding does not free space; the allowlist is the brief (photos jpg jpeg png, files pdf only; other image types are closed for now by the owner);
-- api.evidence_create_intent takes an optional client request id, so a retry returns the same pending row.
-- The executable list is the DE list (no REVIEW 110 text reached me); every extension not on the allowlist is refused anyway.
-- Roll back with supabase/rollbacks/202611250068_hse_evidence_intake.rollback.sql (drops the new columns: hash and scan data is lost).

alter table hse.evidence_files
  add column if not exists original_name text,
  add column if not exists sha256 text,
  add column if not exists original_sha256 text,
  add column if not exists detected_mime text,
  add column if not exists scan_state text not null default 'not_scanned',
  add column if not exists confirmed_at timestamptz,
  add column if not exists supersedes uuid,
  add column if not exists superseded_by uuid,
  add column if not exists scan_sha256 text,
  add column if not exists scan_detected_mime text,
  add column if not exists inspection_id uuid,
  add column if not exists client_request_id uuid;
update hse.evidence_files e set inspection_id = case e.linked_record_type
    when 'inspection' then e.linked_record_id
    when 'finding' then (select f.inspection_id from hse.findings f where f.tenant_id = e.tenant_id and f.id = e.linked_record_id) end
 where e.inspection_id is null and e.linked_record_type in ('inspection', 'finding');
alter table hse.evidence_files drop constraint if exists evidence_scan_sha256_check;
alter table hse.evidence_files add constraint evidence_scan_sha256_check check (scan_sha256 is null or scan_sha256 ~ '^[0-9a-f]{64}$');
create unique index if not exists evidence_client_request_uidx on hse.evidence_files (tenant_id, uploaded_by, client_request_id) where client_request_id is not null;
create index if not exists evidence_inspection_idx on hse.evidence_files (tenant_id, inspection_id) where inspection_id is not null;
alter table hse.evidence_files drop constraint if exists evidence_scan_state_check;
alter table hse.evidence_files add constraint evidence_scan_state_check check (scan_state in ('clean', 'infected', 'not_scanned'));
alter table hse.evidence_files drop constraint if exists evidence_sha256_check;
alter table hse.evidence_files add constraint evidence_sha256_check check (sha256 is null or sha256 ~ '^[0-9a-f]{64}$');
alter table hse.evidence_files drop constraint if exists evidence_original_sha256_check;
alter table hse.evidence_files add constraint evidence_original_sha256_check check (original_sha256 is null or original_sha256 ~ '^[0-9a-f]{64}$');

-- One place for every limit and switch. Changing one needs a new migration.
create or replace function private.evidence_photo_max_bytes() returns bigint language sql immutable set search_path = '' as $f$ select 10485760::bigint $f$;
create or replace function private.evidence_file_max_bytes() returns bigint language sql immutable set search_path = '' as $f$ select 26214400::bigint $f$;
create or replace function private.evidence_inspection_max_bytes() returns bigint language sql immutable set search_path = '' as $f$ select 104857600::bigint $f$;
create or replace function private.evidence_max_files() returns integer language sql immutable set search_path = '' as $f$ select 20 $f$;
create or replace function private.evidence_pending_ttl() returns interval language sql immutable set search_path = '' as $f$ select interval '24 hours' $f$;
create or replace function private.evidence_allow_unscanned() returns boolean language sql immutable set search_path = '' as $f$ select false $f$;

-- Name clean-up: last path part, control and zero-width characters out, ::$DATA and trailing dots and spaces out, Windows-illegal characters to _.
create or replace function private.evidence_clean_name(p_name text) returns text language plpgsql immutable set search_path = '' as $f$
declare n text := p_name; i int;
begin
  if n is null then return null; end if;
  n := regexp_replace(n, '^.*[/\\]', '');
  n := regexp_replace(n, '[\u0001-\u001f\u007f-\u009f\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]', '', 'g');
  n := regexp_replace(n, '[\u00a0\u2000-\u200a\u202f\u205f\u3000]', ' ', 'g');
  for i in 1..3 loop
    n := regexp_replace(n, '[. ]+$', '');
    n := regexp_replace(n, '::\$[A-Za-z_]*$', '', 'i');
  end loop;
  n := regexp_replace(n, '[:*?"<>|]', '_', 'g');
  return btrim(n);
end $f$;

-- Extension class: photo or file, with the one mime type that goes with it. Null when not on the allowlist.
create or replace function private.evidence_ext_class(p_ext text) returns text[] language sql immutable set search_path = '' as $f$
  select case lower(p_ext)
    when 'jpg' then array['photo', 'image/jpeg'] when 'jpeg' then array['photo', 'image/jpeg'] when 'png' then array['photo', 'image/png']
    when 'pdf' then array['file', 'application/pdf']
  end $f$;

create or replace function private.evidence_is_archive(p_ext text) returns boolean language sql immutable set search_path = '' as $f$
  select lower(p_ext) in ('zip', 'rar', '7z', 'tar', 'gz', 'tgz', 'bz2', 'xz', 'cab', 'z', 'lz', 'lzma', 'zst', 'iso', 'img', 'dmg') $f$;

create or replace function private.evidence_is_blocked(p_ext text) returns boolean language sql immutable set search_path = '' as $f$
  select lower(p_ext) in ('svg', 'svgz', 'html', 'htm', 'xhtml', 'shtml', 'xml', 'xsl', 'xslt', 'mht', 'mhtml', 'js', 'mjs', 'cjs', 'jse', 'vbs', 'vbe', 'wsf', 'wsh', 'hta',
    'exe', 'dll', 'sys', 'msi', 'msp', 'mst', 'bat', 'cmd', 'com', 'scr', 'pif', 'cpl', 'gadget', 'ps1', 'psm1', 'ps1xml', 'psc1', 'sh', 'bash', 'zsh', 'csh', 'ksh',
    'jar', 'war', 'ear', 'apk', 'ipa', 'app', 'pkg', 'deb', 'rpm', 'lnk', 'url', 'reg', 'inf', 'scf', 'swf', 'jsp', 'php', 'asp', 'aspx', 'cgi', 'py', 'pyc', 'pl', 'rb',
    'docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'potm', 'ppsm', 'sldm', 'xlam', 'ppam', 'xll', 'wll', 'one', 'chm', 'hlp', 'vb', 'vbscript', 'wasm', 'bin', 'run', 'elf', 'so', 'dylib') $f$;

-- The intake rules. Definer so it can count other rows. Raises 22023 with a stable message.
create or replace function private.evidence_intake_rules() returns trigger language plpgsql security definer set search_path = '' as $f$
declare
  v_name text; v_parts text[]; v_ext text; v_cls text[]; v_mime text; v_i int; v_ins uuid; v_cnt int; v_bytes bigint; o hse.evidence_files;
begin
  new.original_name := left(new.file_name, 255);
  v_name := private.evidence_clean_name(new.file_name);
  if v_name is null or char_length(v_name) < 1 or char_length(v_name) > 150 then raise exception 'evidence_name_invalid' using errcode = '22023'; end if;
  v_parts := string_to_array(lower(v_name), '.');
  if v_parts[1] = '' then raise exception 'evidence_name_invalid' using errcode = '22023'; end if;
  if array_length(v_parts, 1) < 2 then raise exception 'evidence_type_not_allowed' using errcode = '22023'; end if;
  for v_i in 2..array_length(v_parts, 1) loop
    if private.evidence_is_blocked(v_parts[v_i]) then raise exception 'evidence_type_blocked' using errcode = '22023'; end if;
    if private.evidence_is_archive(v_parts[v_i]) then raise exception 'evidence_archive_refused' using errcode = '22023'; end if;
  end loop;
  v_ext := v_parts[array_length(v_parts, 1)];
  v_cls := private.evidence_ext_class(v_ext);
  if v_cls is null then raise exception 'evidence_type_not_allowed' using errcode = '22023'; end if;
  v_mime := lower(btrim(split_part(new.mime_type, ';', 1)));
  if v_mime is distinct from v_cls[2] then raise exception 'evidence_mime_mismatch' using errcode = '22023'; end if;
  if new.size_bytes is null or new.size_bytes <= 0 then raise exception 'evidence_size_invalid' using errcode = '22023'; end if;
  if v_cls[1] = 'photo' and new.size_bytes > private.evidence_photo_max_bytes() then raise exception 'evidence_photo_too_large' using errcode = '22023'; end if;
  if v_cls[1] = 'file' and new.size_bytes > private.evidence_file_max_bytes() then raise exception 'evidence_file_too_large' using errcode = '22023'; end if;
  new.file_name := v_name;
  new.mime_type := v_mime;
  -- a new row starts with no report data, whoever inserts it
  new.sha256 := null; new.detected_mime := null; new.scan_state := 'not_scanned'; new.confirmed_at := null; new.superseded_by := null; new.scan_sha256 := null; new.scan_detected_mime := null;
  if new.supersedes is not null then
    select * into o from hse.evidence_files x where x.id = new.supersedes and x.tenant_id = new.tenant_id for update;
    if o.id is null or o.status <> 'confirmed' or o.superseded_by is not null or o.linked_record_type <> new.linked_record_type or o.linked_record_id <> new.linked_record_id then
      raise exception 'evidence_supersede_invalid' using errcode = '22023'; end if;
  end if;
  -- limits per inspection: evidence on the inspection and on its findings
  v_ins := case new.linked_record_type
    when 'inspection' then new.linked_record_id
    when 'finding' then (select f.inspection_id from hse.findings f where f.tenant_id = new.tenant_id and f.id = new.linked_record_id) end;
  -- always set here (null for an action or follow-up), so a caller cannot put a row on another inspection's quota
  new.inspection_id := v_ins;
  if v_ins is not null then
    -- The inspection row is share-locked (FOR KEY SHARE): a delete of the inspection (a schedule cancel) waits for this insert and then sees the evidence,
    -- and an insert after such a delete finds no row. Evidence has no foreign key to the inspection, so this lock is the only protection.
    perform 1 from hse.inspections ins where ins.tenant_id = new.tenant_id and ins.id = v_ins for key share;
    if not found then raise exception 'evidence_target_missing' using errcode = '22023'; end if;
    perform pg_advisory_xact_lock(hashtextextended('evidence:' || v_ins::text, 0));
    select count(*), coalesce(sum(e.size_bytes), 0) into v_cnt, v_bytes from hse.evidence_files e
     where e.tenant_id = new.tenant_id and e.inspection_id = v_ins and e.superseded_by is null and e.id is distinct from new.supersedes
       and (e.status = 'confirmed' or (e.status = 'pending' and e.created_at > now() - private.evidence_pending_ttl()));
    if v_cnt + 1 > private.evidence_max_files() then raise exception 'evidence_inspection_full' using errcode = '22023'; end if;
    if v_bytes + new.size_bytes > private.evidence_inspection_max_bytes() then raise exception 'evidence_inspection_bytes_exceeded' using errcode = '22023'; end if;
  end if;
  return new;
end $f$;
revoke all on function private.evidence_intake_rules() from public, anon, authenticated;
drop trigger if exists a_evidence_intake_rules on hse.evidence_files;
create trigger a_evidence_intake_rules before insert on hse.evidence_files for each row execute function private.evidence_intake_rules();

-- Confirmed evidence is final for API roles. Report fields change only through the RPCs (they run as the function owner).
create or replace function private.guard_evidence_final() returns trigger language plpgsql set search_path = '' as $f$
begin
  if current_user in ('authenticated', 'anon') and old.status <> 'pending' then raise exception 'evidence_is_final' using errcode = '42501'; end if;
  if current_user in ('authenticated', 'anon') and (new.sha256 is distinct from old.sha256 or new.original_sha256 is distinct from old.original_sha256
     or new.detected_mime is distinct from old.detected_mime or new.scan_state is distinct from old.scan_state or new.confirmed_at is distinct from old.confirmed_at
     or new.supersedes is distinct from old.supersedes or new.superseded_by is distinct from old.superseded_by or new.original_name is distinct from old.original_name
     or new.scan_sha256 is distinct from old.scan_sha256 or new.scan_detected_mime is distinct from old.scan_detected_mime
     or new.inspection_id is distinct from old.inspection_id or new.client_request_id is distinct from old.client_request_id) then
    raise exception 'evidence_report_fields_are_set_by_the_service' using errcode = '42501'; end if;
  return new;
end $f$;
revoke all on function private.guard_evidence_final() from public, anon, authenticated;
drop trigger if exists evidence_final_guard on hse.evidence_files;
create trigger evidence_final_guard before update on hse.evidence_files for each row execute function private.guard_evidence_final();

-- Creates the pending record and the storage key. Direct inserts are still possible and get the same rules from the trigger.
create or replace function api.evidence_create_intent(p_tenant_id uuid, p_linked_type text, p_linked_id uuid, p_file_name text, p_mime_type text, p_size_bytes bigint,
  p_original_sha256 text default null, p_supersedes uuid default null, p_client_request_id uuid default null) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare v_site uuid; v_id uuid := gen_random_uuid(); v_key text; e hse.evidence_files; v_mime text; v_try int;
begin
  if auth.uid() is null then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  v_site := case p_linked_type
    when 'inspection' then (select i.site_id from hse.inspections i where i.tenant_id = p_tenant_id and i.id = p_linked_id)
    when 'finding' then (select f.site_id from hse.findings f where f.tenant_id = p_tenant_id and f.id = p_linked_id)
    when 'action' then (select a.site_id from hse.corrective_actions a where a.tenant_id = p_tenant_id and a.id = p_linked_id)
    when 'follow_up' then (select a.site_id from hse.follow_ups f join hse.corrective_actions a on a.tenant_id = f.tenant_id and a.id = f.action_id where f.tenant_id = p_tenant_id and f.id = p_linked_id) end;
  -- one answer for an unknown record, a record of another tenant, and a missing permission
  if v_site is null or not private.can_access_hse(p_tenant_id, 'hse.evidence.upload', v_site, true, p_linked_type, p_linked_id) then
    raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  if p_original_sha256 is not null and p_original_sha256 !~ '^[0-9a-f]{64}$' then raise exception 'evidence_hash_invalid' using errcode = '22023'; end if;
  v_key := p_tenant_id::text || '/' || v_site::text || '/' || v_id::text || '_' ||
    regexp_replace(coalesce(nullif(private.evidence_clean_name(p_file_name), ''), 'file'), '[^A-Za-z0-9._-]', '_', 'g');
  -- a retry with the same client request id returns the same record (checked after the permission check, before the limits)
  v_mime := lower(btrim(split_part(coalesce(p_mime_type, ''), ';', 1)));
  for v_try in 1..2 loop
    if p_client_request_id is not null then
      select * into e from hse.evidence_files x where x.tenant_id = p_tenant_id and x.uploaded_by = auth.uid() and x.client_request_id = p_client_request_id;
      if e.id is not null then
        if e.linked_record_type <> p_linked_type or e.linked_record_id <> p_linked_id or e.original_name is distinct from left(p_file_name, 255)
           or e.mime_type is distinct from v_mime or e.size_bytes is distinct from p_size_bytes
           or e.original_sha256 is distinct from p_original_sha256 or e.supersedes is distinct from p_supersedes then
          raise exception 'evidence_request_id_reused' using errcode = '22023'; end if;
        return jsonb_build_object('evidenceId', e.id, 'storageKey', e.storage_key, 'fileName', e.file_name, 'mimeType', e.mime_type, 'status', e.status);
      end if;
    end if;
    begin
      insert into hse.evidence_files(id, tenant_id, site_id, linked_record_type, linked_record_id, storage_key, file_name, mime_type, size_bytes, status, uploaded_by, original_sha256, supersedes, client_request_id)
      values (v_id, p_tenant_id, v_site, p_linked_type, p_linked_id, v_key, p_file_name, p_mime_type, p_size_bytes, 'pending', auth.uid(), p_original_sha256, p_supersedes, p_client_request_id)
      returning * into e;
      return jsonb_build_object('evidenceId', e.id, 'storageKey', e.storage_key, 'fileName', e.file_name, 'mimeType', e.mime_type, 'status', e.status);
    exception when unique_violation then
      if p_client_request_id is null or v_try = 2 then raise; end if;
    end;
  end loop;
  raise exception 'evidence_request_id_reused' using errcode = '22023';
end $f$;
revoke all on function api.evidence_create_intent(uuid, text, uuid, text, text, bigint, text, uuid, uuid) from public, anon, service_role;
grant execute on function api.evidence_create_intent(uuid, text, uuid, text, text, bigint, text, uuid, uuid) to authenticated;

-- Confirms after the service stored, hashed, sniffed and scanned the object. Same object checks as 046, plus type, hash and scan rules.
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
revoke all on function api.evidence_confirm(uuid, uuid, text) from public, anon, service_role;
grant execute on function api.evidence_confirm(uuid, uuid, text) to authenticated;

-- The old confirm had no hash and no scan check. It stays as a stub that refuses, so nothing can confirm around the new rules.
create or replace function api.confirm_evidence(p_tenant_id uuid, p_evidence_id uuid) returns void
language plpgsql security definer set search_path = '' as $f$
begin raise exception 'evidence_confirm_moved_to_evidence_confirm' using errcode = '22023'; end $f$;
revoke all on function api.confirm_evidence(uuid, uuid) from public, anon, service_role;
grant execute on function api.confirm_evidence(uuid, uuid) to authenticated;

-- Uploader gives up a pending upload. Final evidence cannot be discarded.
create or replace function api.evidence_discard(p_tenant_id uuid, p_evidence_id uuid) returns void
language plpgsql security definer set search_path = '' as $f$
declare e hse.evidence_files;
begin
  if auth.uid() is null then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  select * into e from hse.evidence_files where id = p_evidence_id and tenant_id = p_tenant_id for update;
  if e.id is null or e.uploaded_by is distinct from auth.uid() then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  if e.status <> 'pending' then raise exception 'evidence_not_pending' using errcode = '22023'; end if;
  update hse.evidence_files set status = 'rejected' where id = e.id;
  insert into audit.events(tenant_id, actor_user_id, scope_kind, action_key, record_type, record_id, summary)
  values (e.tenant_id, auth.uid(), 'tenant', 'hse.evidence.discarded', 'hse.evidence_files', e.id, jsonb_build_object('storage_key', e.storage_key));
end $f$;
revoke all on function api.evidence_discard(uuid, uuid) from public, anon, service_role;
grant execute on function api.evidence_discard(uuid, uuid) to authenticated;

-- Scanner path only (service_role). The scanner gives the sha256 and the detected type of the stored bytes (needed for clean).
-- infected rejects the record, also after confirmation. A second clean report must carry the same hash.
create or replace function api.evidence_report_scan(p_tenant_id uuid, p_evidence_id uuid, p_scan_state text, p_sha256 text default null, p_detected_mime text default null) returns void
language plpgsql security definer set search_path = '' as $f$
declare e hse.evidence_files; v_mime text := nullif(lower(btrim(split_part(coalesce(p_detected_mime, ''), ';', 1))), '');
begin
  if p_scan_state not in ('clean', 'infected') then raise exception 'evidence_scan_state_invalid' using errcode = '22023'; end if;
  if p_sha256 is not null and p_sha256 !~ '^[0-9a-f]{64}$' then raise exception 'evidence_hash_invalid' using errcode = '22023'; end if;
  if p_scan_state = 'clean' and p_sha256 is null then raise exception 'evidence_hash_invalid' using errcode = '22023'; end if;
  if p_scan_state = 'clean' and v_mime is null then raise exception 'evidence_detected_mime_invalid' using errcode = '22023'; end if;
  select * into e from hse.evidence_files where id = p_evidence_id and tenant_id = p_tenant_id for update;
  if e.id is null then raise exception 'evidence_not_found' using errcode = '22023'; end if;
  if e.status = 'rejected' then raise exception 'evidence_not_pending' using errcode = '22023'; end if;
  if e.scan_state = 'infected' then return; end if;
  if e.scan_state = 'clean' and p_scan_state = 'clean' and (p_sha256 is distinct from e.scan_sha256 or v_mime is distinct from e.scan_detected_mime) then
    raise exception 'evidence_hash_mismatch' using errcode = '22023'; end if;
  update hse.evidence_files set scan_state = p_scan_state, scan_sha256 = coalesce(p_sha256, scan_sha256), scan_detected_mime = coalesce(v_mime, scan_detected_mime),
    status = case when p_scan_state = 'infected' then 'rejected' else status end where id = e.id;
  insert into audit.events(tenant_id, actor_user_id, scope_kind, action_key, record_type, record_id, summary)
  values (e.tenant_id, auth.uid(), 'tenant', 'hse.evidence.scan_reported', 'hse.evidence_files', e.id, jsonb_build_object('scan_state', p_scan_state, 'was_status', e.status, 'sha256', p_sha256));
end $f$;
revoke all on function api.evidence_report_scan(uuid, uuid, text, text, text) from public, anon, authenticated;
grant execute on function api.evidence_report_scan(uuid, uuid, text, text, text) to service_role;

-- Read-only usage for Backend, called as the signed-in user (no service key). Same permission check as the intake (hse.evidence.upload on the site of the
-- target); one answer for an unknown target, another tenant and a missing permission. Same predicate as the intake trigger: the inspection plus its findings,
-- not superseded, confirmed or pending within the TTL. p_supersedes (optional) names the confirmed file a new upload would replace on this same target;
-- it is left out of count and bytes, as the trigger does. Any other id (unknown, pending, another target, already superseded) changes nothing.
-- A target with no inspection (action, follow-up) has no limit: inspectionId is null and the limits are null. Returns counts only.
create or replace function api.evidence_usage(p_tenant_id uuid, p_linked_type text, p_linked_id uuid, p_supersedes uuid default null) returns jsonb
language plpgsql security definer set search_path = '' as $f$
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
    when 'finding' then (select f.inspection_id from hse.findings f where f.tenant_id = p_tenant_id and f.id = p_linked_id) end;
  if v_ins is null then
    return jsonb_build_object('inspectionId', null, 'count', 0, 'bytes', 0, 'maxFiles', null, 'maxBytes', null);
  end if;
  select count(*), coalesce(sum(e.size_bytes), 0) into v_cnt, v_bytes from hse.evidence_files e
   where e.tenant_id = p_tenant_id and e.inspection_id = v_ins and e.superseded_by is null
     and not (e.id is not distinct from p_supersedes and e.status = 'confirmed' and e.linked_record_type = p_linked_type and e.linked_record_id = p_linked_id)
     and (e.status = 'confirmed' or (e.status = 'pending' and e.created_at > now() - private.evidence_pending_ttl()));
  return jsonb_build_object('inspectionId', v_ins, 'count', v_cnt, 'bytes', v_bytes,
    'maxFiles', private.evidence_max_files(), 'maxBytes', private.evidence_inspection_max_bytes());
end $f$;
revoke all on function api.evidence_usage(uuid, text, uuid, uuid) from public, anon, service_role;
grant execute on function api.evidence_usage(uuid, text, uuid, uuid) to authenticated;

-- Cleanup (service_role, run by a Backend job): pending uploads older than the limit are rejected. The storage keys are returned
-- so the job can delete the objects (the database does not delete bucket objects: open point).
create or replace function api.evidence_cleanup_expired() returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare r record; v_keys text[] := '{}';
begin
  for r in select e.id, e.tenant_id, e.storage_key from hse.evidence_files e
            where e.status = 'pending' and e.created_at <= now() - private.evidence_pending_ttl() order by e.created_at for update loop
    update hse.evidence_files set status = 'rejected' where id = r.id;
    v_keys := v_keys || r.storage_key;
    insert into audit.events(tenant_id, actor_user_id, scope_kind, action_key, record_type, record_id, summary)
    values (r.tenant_id, null, 'tenant', 'hse.evidence.expired', 'hse.evidence_files', r.id, jsonb_build_object('storage_key', r.storage_key));
  end loop;
  return jsonb_build_object('rejected', coalesce(array_length(v_keys, 1), 0), 'storageKeys', to_jsonb(v_keys));
end $f$;
revoke all on function api.evidence_cleanup_expired() from public, anon, authenticated;
grant execute on function api.evidence_cleanup_expired() to service_role;

-- Download gate. The database checks and records the request; the Backend signs the link for expiresInSeconds.
create or replace function api.evidence_get_download(p_tenant_id uuid, p_evidence_id uuid) returns jsonb
language plpgsql security definer set search_path = '' as $f$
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
end $f$;
revoke all on function api.evidence_get_download(uuid, uuid) from public, anon, service_role;
grant execute on function api.evidence_get_download(uuid, uuid) to authenticated;

-- Bucket settings: largest allowed file 25 MB, allowlisted types only (jpg, png, pdf; no other image type, no octet-stream, no svg, no archives, no video). Guarded for the local stub.
do $b$ begin
  if exists (select 1 from information_schema.columns where table_schema = 'storage' and table_name = 'buckets' and column_name = 'allowed_mime_types') then
    update storage.buckets set file_size_limit = 26214400,
      allowed_mime_types = array['image/jpeg', 'image/png', 'application/pdf'] where id = 'sentriq-hse-evidence';
  end if;
end $b$;
-- END EMBEDDED 068
reset role;
set local session_replication_role = replica;
create temp table _i as select * from hse.inspections where id='96000000-0000-0000-0000-0000000000a1';
update _i set id='96000000-0000-0000-0000-0000000000b1'; insert into hse.inspections select * from _i;
update _i set id='96000000-0000-0000-0000-0000000000c1'; insert into hse.inspections select * from _i;
update _i set id='96000000-0000-0000-0000-0000000000d1'; insert into hse.inspections select * from _i;
update _i set id='96000000-0000-0000-0000-0000000000e1'; insert into hse.inspections select * from _i;
update _i set id='96000000-0000-0000-0000-0000000000f1'; insert into hse.inspections select * from _i;
update _i set id='96000000-0000-0000-0000-0000000000a2'; insert into hse.inspections select * from _i;
update _i set id='96000000-0000-0000-0000-0000000000a3'; insert into hse.inspections select * from _i;
update _i set id='96000000-0000-0000-0000-0000000000a4'; insert into hse.inspections select * from _i;
update _i set id='96000000-0000-0000-0000-0000000000a5'; insert into hse.inspections select * from _i;
update _i set id='96000000-0000-0000-0000-0000000000a6'; insert into hse.inspections select * from _i;
create temp table _f as select * from hse.findings where id='97000000-0000-0000-0000-0000000000a1';
update _f set id='97000000-0000-0000-0000-0000000000e1', inspection_id='96000000-0000-0000-0000-0000000000e1'; insert into hse.findings select * from _f;
update _f set id='97000000-0000-0000-0000-0000000000f1', inspection_id='96000000-0000-0000-0000-0000000000f1'; insert into hse.findings select * from _f;
update _f set id='97000000-0000-0000-0000-0000000000a6', inspection_id='96000000-0000-0000-0000-0000000000a6'; insert into hse.findings select * from _f;
set local session_replication_role = origin;
grant select on _i, _f to public;
select extensions.is(((select file_size_limit from storage.buckets where id='sentriq-hse-evidence')),26214400::bigint,'B1 bucket file size limit is 25 MB');
select extensions.ok(((select allowed_mime_types @> array['image/jpeg','image/png','application/pdf'] and not allowed_mime_types && array['image/svg+xml','application/octet-stream','application/zip','video/mp4','image/webp','text/plain','text/csv'] from storage.buckets where id='sentriq-hse-evidence')),'B2 bucket allows jpg, png and pdf, and no heic, heif, svg, octet-stream, zip, video, webp, text or csv');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.n1',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1',('  ../..\evil/r' || chr(8203) || 'eport.pdf. . '),'application/pdf',100))->>'evidenceId'),true)$$,'setup n1: the intent is accepted');
reset role;
select extensions.is(((select file_name from hse.evidence_files where id=current_setting('t.n1', true)::uuid)),'report.pdf','N1 path, zero-width character, trailing dots and spaces are removed');
select extensions.is(((select status||'/'||scan_state from hse.evidence_files where id=current_setting('t.n1', true)::uuid)),'pending/not_scanned','N2 a new record is pending and not scanned');
select extensions.ok(((select storage_key ~ '^9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/[0-9a-f-]{36}_report\.pdf$' from hse.evidence_files where id=current_setting('t.n1', true)::uuid)),'N3 storage key is tenant/site/id_name');
select extensions.ok(((select storage_key ~ '^[^/]+/[^/]+/[^/]+$' from hse.evidence_files where id=current_setting('t.n1', true)::uuid)),'N3b the key of a hostile name (slashes, backslash) is still three parts, the shape the 082 storage policy requires');
select extensions.ok(((select original_name like '%evil%' from hse.evidence_files where id=current_setting('t.n1', true)::uuid)),'N4 the raw name is kept as original_name');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.n2',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','a.pdf::$DATA','application/pdf',100))->>'evidenceId'),true)$$,'setup n2: the intent is accepted');
reset role;
select extensions.is(((select file_name from hse.evidence_files where id=current_setting('t.n2', true)::uuid)),'a.pdf','N5 the ::$DATA stream suffix is removed');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.n3',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1',('a' || chr(7) || 'b' || chr(0 + 127) || '.png'),'image/png',100))->>'evidenceId'),true)$$,'setup n3: the intent is accepted');
reset role;
select extensions.is(((select file_name from hse.evidence_files where id=current_setting('t.n3', true)::uuid)),'ab.png','N6 control characters are removed');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.n4',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','q:r*s.pdf','application/pdf',1))->>'evidenceId'),true)$$,'setup n4: the intent is accepted');
reset role;
select extensions.is(((select file_name from hse.evidence_files where id=current_setting('t.n4', true)::uuid)),'q_r_s.pdf','N7 Windows illegal characters become _');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.n5',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','Photo.JPG','image/jpeg; charset=binary',1))->>'evidenceId'),true)$$,'setup n5: the intent is accepted');
reset role;
select extensions.is(((select file_name||'/'||mime_type from hse.evidence_files where id=current_setting('t.n5', true)::uuid)),'Photo.JPG/image/jpeg','N8 upper case extension and a mime parameter are accepted, mime stored as base type');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.svg','application/pdf',100) $$,'22023','evidence_type_blocked','T1 svg is blocked');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.html','application/pdf',100) $$,'22023','evidence_type_blocked','T2 html is blocked');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.exe','application/pdf',100) $$,'22023','evidence_type_blocked','T3 exe is blocked');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.pdf.exe','application/pdf',100) $$,'22023','evidence_type_blocked','T4 double extension ending in exe is blocked');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.exe.pdf','application/pdf',100) $$,'22023','evidence_type_blocked','T5 a blocked extension in the middle is blocked');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.docm','application/pdf',100) $$,'22023','evidence_type_blocked','T6 macro documents are blocked');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.js','application/pdf',100) $$,'22023','evidence_type_blocked','T7 js is blocked');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.ps1','application/pdf',100) $$,'22023','evidence_type_blocked','T8 powershell is blocked');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.zip','application/pdf',100) $$,'22023','evidence_archive_refused','T9 zip is refused as an archive');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.tar.gz','application/pdf',100) $$,'22023','evidence_archive_refused','T10 tar.gz is refused as an archive');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.7z','application/pdf',100) $$,'22023','evidence_archive_refused','T11 7z is refused as an archive');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.mp4','application/pdf',100) $$,'22023','evidence_type_not_allowed','T12 video is not allowed');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.doc','application/pdf',100) $$,'22023','evidence_type_not_allowed','T13 old doc format is not on the allowlist');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','noext','application/pdf',100) $$,'22023','evidence_type_not_allowed','T14 a name without extension is not allowed');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','.pdf','application/pdf',100) $$,'22023','evidence_name_invalid','T15 a name with no base is invalid');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','   ','application/pdf',100) $$,'22023','evidence_name_invalid','T16 an empty name is invalid');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.pdf::$DATA.exe','application/pdf',100) $$,'22023','evidence_type_blocked','T17 an exe behind a stream suffix is still blocked');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1',(repeat('a',147) || '.pdf'),'application/pdf',100) $$,'22023','evidence_name_invalid','T18 a name over 150 characters is invalid');
select extensions.lives_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1',(repeat('a',146) || '.pdf'),'application/pdf',100) $$,'T19 positive control: a name of exactly 150 characters is accepted');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.png','application/pdf',100) $$,'22023','evidence_mime_mismatch','T20 mime must match the extension');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.png','image/svg+xml',100) $$,'22023','evidence_mime_mismatch','T21 svg mime under a png name is refused');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.png','image/png',0) $$,'22023','evidence_size_invalid','T22 size 0 is refused');
select extensions.lives_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000c1','big.png','image/png',10485760) $$,'S1 a photo of exactly 10 MB (10,485,760 bytes) is accepted');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000c1','big2.png','image/png',10485761) $$,'22023','evidence_photo_too_large','S2 a photo of 10 MB + 1 byte is refused');
select extensions.lives_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000c1','big.pdf','application/pdf',26214400) $$,'S3 a file of exactly 25 MB is accepted');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000c1','big2.pdf','application/pdf',26214401) $$,'22023','evidence_file_too_large','S4 a file of 25 MB + 1 byte is refused');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000c1','a.heic','image/heic',100) $$,'22023','evidence_type_not_allowed','S5 a .heic file is refused even with mime image/heic (HEIC is closed)');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000c1','a2.heic','image/heif',100) $$,'22023','evidence_type_not_allowed','S5b a .heic name with mime image/heif is refused (no heif, no heic)');
reset role;
select extensions.is((select allowed_mime_types from storage.buckets where id='sentriq-hse-evidence'),array['image/jpeg','image/png','application/pdf'],'S5c bucket allowed types: jpeg, png, pdf only (no heic, no heif, no webp)');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000c1','A3.HEIC','image/heic',100) $$,'22023','evidence_type_not_allowed','S5d an upper case .HEIC name is refused the same way');
reset role;
select extensions.is((select private.evidence_ext_class('heic')),null::text[],'S5e the extension list has no heic entry');
select extensions.is((select private.evidence_ext_class('heif')),null::text[],'S5f the extension list has no heif entry');
select extensions.is((select count(*)::int from unnest(array['jpg','jpeg','png','pdf']) x where private.evidence_ext_class(x) is not null),4,'S5g control: jpg, jpeg, png and pdf are still on the list');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000c1','a3.png','image/heif',100) $$,'22023','evidence_mime_mismatch','S5h a .png name with mime image/heif is refused (the mime must equal the type of the extension)');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.d1',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1','d1.pdf','application/pdf',26214400))->>'evidenceId'),true)$$,'setup d1: the intent is accepted');
select extensions.lives_ok($$select set_config('t.d2',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1','d2.pdf','application/pdf',26214400))->>'evidenceId'),true)$$,'setup d2: the intent is accepted');
select extensions.lives_ok($$select set_config('t.d3',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1','d3.pdf','application/pdf',26214400))->>'evidenceId'),true)$$,'setup d3: the intent is accepted');
select extensions.lives_ok($$select set_config('t.d4',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1','d4.pdf','application/pdf',26214400))->>'evidenceId'),true)$$,'setup d4: the intent is accepted');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1','d5.pdf','application/pdf',1) $$,'22023','evidence_inspection_bytes_exceeded','Q1 100 MB (104,857,600 bytes) reached: one more byte is refused');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1','d5.pdf','application/pdf',26214400) $$,'22023','evidence_inspection_bytes_exceeded','Q1b 4 x 25 MB passed above; a 5th full 25 MB file is refused');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1'))->>'count'),'4','U1 usage on the 4 x 25 MB inspection: 4 files');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1'))->>'bytes'),'104857600','U2 usage: 104857600 bytes (4 x 25 MB)');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1'))->>'maxBytes'),'104857600','U3 usage: maxBytes is 104857600');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1'))->>'maxFiles'),'20','U4 usage: maxFiles is 20');
select set_config('t.ub',((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1'))->>'bytes'),true);
reset role;
select extensions.is(current_setting('t.ub')::bigint,(select sum(size_bytes)::bigint from hse.evidence_files where inspection_id='96000000-0000-0000-0000-0000000000d1' and superseded_by is null and (status='confirmed' or (status='pending' and created_at > now() - private.evidence_pending_ttl()))),'U5 usage bytes equal the trigger predicate counted by hand');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-00000000dead') $$,'42501','insufficient_privilege','U8 usage: an unknown inspection gives the same 42501 as a missing permission');
select extensions.throws_ok($$ select api.evidence_usage('9b000000-0000-0000-0000-00000000000b','inspection','96000000-0000-0000-0000-0000000000d1') $$,'42501','insufficient_privilege','U9 usage: another tenant id gives 42501');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c3',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1') $$,'42501','insufficient_privilege','U10 usage: a reader without hse.evidence.upload gets 42501');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c4',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1') $$,'42501','insufficient_privilege','U11 usage: an uploader of another tenant gets 42501');
reset role; set local role anon;
select extensions.throws_ok($$ select api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1') $$,'42501','permission denied for function evidence_usage','U12 usage: anon is refused');
reset role; set local role service_role;
select extensions.throws_ok($$ select api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1') $$,'42501','permission denied for function evidence_usage','U13 usage: service_role has no grant (the call is for the signed-in user)');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$ select api.evidence_discard('9a000000-0000-0000-0000-00000000000a',current_setting('t.d4', true)::uuid) $$,'setup step 1: call accepted');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1'))->>'count'),'3','U20 usage: a discarded file does not count (4 files minus 1)');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1'))->>'bytes'),'78643200','U21 usage: bytes drop to 3 x 25 MB after the discard');
select extensions.lives_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1','d5.pdf','application/pdf',26214400) $$,'Q2 a discarded upload no longer counts: the space is free again');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1','d6.pdf','application/pdf',1) $$,'22023','evidence_inspection_bytes_exceeded','Q3 and it is full again');
select extensions.lives_ok($$ select count(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000e1','e'||g||'.pdf','application/pdf',1)) from generate_series(1,19) g $$,'setup: 19 small files on one inspection are accepted');
select extensions.lives_ok($$select set_config('t.ef',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000e1','ef.pdf','application/pdf',1))->>'evidenceId'),true)$$,'setup ef: the intent is accepted');
select extensions.is(((select count(*) from hse.evidence_files where inspection_id='96000000-0000-0000-0000-0000000000e1' and status <> 'discarded')),20::bigint,'Q4a 20 files are on the inspection (19 small files + the finding file); the 21st follows');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000e1','e21.pdf','application/pdf',1) $$,'22023','evidence_inspection_full','Q4 the 21st file on an inspection is refused (20 files, finding files count)');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000e1','e22.pdf','application/pdf',1) $$,'22023','evidence_inspection_full','Q5 a finding file counts against its inspection too');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000e1'))->>'count'),'20','U14 usage on the 20-file inspection: count 20 (19 small + the finding file), the cap');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000e1'))->>'count'),'20','U15 usage through a finding of that inspection gives the same count 20');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000e1'))->>'inspectionId'),'96000000-0000-0000-0000-0000000000e1','U16 usage through a finding resolves to its inspection');
reset role;
update hse.evidence_files set status='confirmed', confirmed_at=now() where id=current_setting('t.ef', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000e1',current_setting('t.ef', true)::uuid))->>'count'),'19','S13 a confirmed finding file named for its own finding target is left out (20 to 19)');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000e1',current_setting('t.ef', true)::uuid))->>'count'),'20','S14 the same file named for the inspection target changes nothing (another target, the trigger refuses it too)');
reset role;
update hse.evidence_files set status='pending', confirmed_at=null where id=current_setting('t.ef', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$ select api.evidence_discard('9a000000-0000-0000-0000-00000000000a',current_setting('t.ef', true)::uuid) $$,'setup step 2: call accepted');
select extensions.lives_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000e1','e23.pdf','application/pdf',1) $$,'Q6 a discarded file frees one place');
select extensions.throws_ok($$ insert into hse.evidence_files(tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,uploaded_by) values('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','finding','97000000-0000-0000-0000-0000000000f1','9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/direct-bad.svg','direct-bad.svg','image/svg+xml',10,'00000000-0000-0000-0000-0000000009c2') $$,'22023','evidence_type_blocked','D1 a direct table insert gets the same rules (svg refused)');
select extensions.lives_ok($$ insert into hse.evidence_files(tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,uploaded_by,sha256,scan_state,detected_mime,confirmed_at) values('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','finding','97000000-0000-0000-0000-0000000000f1','9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/direct-ok.png','direct-ok.png','image/png',10,'00000000-0000-0000-0000-0000000009c2','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','clean','image/png',now()) $$,'D2 a direct insert of a valid file works');
reset role;
select extensions.is(((select scan_state||'/'||coalesce(sha256,'null')||'/'||coalesce(detected_mime,'null')||'/'||(confirmed_at is null)::text from hse.evidence_files where storage_key='9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/direct-ok.png')),'not_scanned/null/null/true','D3 report fields given by the caller on insert are reset');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c3',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','p.png','image/png',10) $$,'42501','insufficient_privilege','P1 a reader without upload permission cannot create an intent');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c4',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','p.png','image/png',10) $$,'42501','insufficient_privilege','P2 a tenant B user cannot create an intent on tenant A');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000ff','p.png','image/png',10) $$,'42501','insufficient_privilege','P3 an unknown record gives the same answer as a missing permission');
reset role; set local role anon;
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','p.png','image/png',10) $$,'42501','permission denied for function evidence_create_intent','P4 anon has no EXECUTE');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.c1',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','c1.png','image/png',10))->>'evidenceId'),true)$$,'setup c1: the intent is accepted');
reset role;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.c1', true)::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa') $$,'22023','evidence_scan_required','C1 not scanned: confirm is refused (default switch)');
reset role;
reset role; set local role service_role;
select extensions.lives_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.c1', true)::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','image/png') $$,'C2 the scanner path reports clean with the sha256 and the detected type');
reset role;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.c1', true)::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa') $$,'22023','evidence_object_missing','C3 clean but the object is not stored: refused');
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.c1', true)::uuid,'abc') $$,'22023','evidence_hash_invalid','C4 a short hash is refused');
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.c1', true)::uuid,upper('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')) $$,'22023','evidence_hash_invalid','C5 an upper case hash is refused');
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.c1', true)::uuid,null) $$,'22023','evidence_hash_invalid','C6 no hash is refused');
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.c1', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'22023','evidence_hash_mismatch','C7 the uploader repeats a different hash than the scanner reported: refused');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.cm',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','cm.png','image/png',10))->>'evidenceId'),true)$$,'setup cm: the intent is accepted');
reset role;
reset role; set local role service_role;
select extensions.lives_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.cm', true)::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','application/pdf') $$,'C8a the scanner reports clean but detects a pdf in a png upload');
reset role;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.cm', true)::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa') $$,'22023','evidence_content_mismatch','C8 the scanner detected another type than the declared one: refused');
reset role;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', mime_type) from hse.evidence_files where id=current_setting('t.c1', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c3',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.c1', true)::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa') $$,'42501','insufficient_privilege','C9 a reader cannot confirm');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c4',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.c1', true)::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa') $$,'42501','insufficient_privilege','R06 C10 an uploader of another tenant cannot confirm this file (old R06)');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c5',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.c1', true)::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa') $$,'42501','insufficient_privilege','C11 another uploader (not the uploader of this file) cannot confirm');
reset role; set local role anon;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.c1', true)::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa') $$,'42501','permission denied for function evidence_confirm','C12 anon has no EXECUTE');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.c1', true)::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa') $$,'C13 positive control: the uploader confirms a clean, stored, matching file');
reset role;
select extensions.is(((select status||'/'||sha256||'/'||detected_mime||'/'||(confirmed_at is not null)::text from hse.evidence_files where id=current_setting('t.c1', true)::uuid)),'confirmed/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/image/png/true','C14 confirmed with hash, detected type and time');
select extensions.is(((select count(*)::int from audit.events where action_key='hse.evidence.confirmed' and record_id=current_setting('t.c1', true)::uuid and summary->>'sha256'='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')),1,'C15 one audit event with the hash');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.c1', true)::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa') $$,'22023','evidence_not_pending','C16 confirming twice is refused');
select extensions.throws_ok($$ select api.confirm_evidence('9a000000-0000-0000-0000-00000000000a',current_setting('t.c1', true)::uuid) $$,'22023','evidence_confirm_moved_to_evidence_confirm','C17 the 046 confirm is closed (it had no hash and no scan check)');
reset role;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.mo',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','m-owner.png','image/png',10))->>'evidenceId'),true)$$,'setup mo: the intent is accepted');
reset role;
update hse.evidence_files set scan_state='clean', scan_sha256='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', scan_detected_mime=mime_type where id=current_setting('t.mo', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.ms',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','m-size.png','image/png',10))->>'evidenceId'),true)$$,'setup ms: the intent is accepted');
reset role;
update hse.evidence_files set scan_state='clean', scan_sha256='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', scan_detected_mime=mime_type where id=current_setting('t.ms', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.mm',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','m-mime.png','image/png',10))->>'evidenceId'),true)$$,'setup mm: the intent is accepted');
reset role;
update hse.evidence_files set scan_state='clean', scan_sha256='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', scan_detected_mime=mime_type where id=current_setting('t.mm', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.mc',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','m-charset.png','image/png',10))->>'evidenceId'),true)$$,'setup mc: the intent is accepted');
reset role;
update hse.evidence_files set scan_state='clean', scan_sha256='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', scan_detected_mime=mime_type where id=current_setting('t.mc', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.mt',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','m-octet.png','image/png',10))->>'evidenceId'),true)$$,'setup mt: the intent is accepted');
reset role;
update hse.evidence_files set scan_state='clean', scan_sha256='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', scan_detected_mime=mime_type where id=current_setting('t.mt', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.mi',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','m-ownerid.png','image/png',10))->>'evidenceId'),true)$$,'setup mi: the intent is accepted');
reset role;
update hse.evidence_files set scan_state='clean', scan_sha256='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', scan_detected_mime=mime_type where id=current_setting('t.mi', true)::uuid;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, '00000000-0000-0000-0000-0000000009c3', jsonb_build_object('size', size_bytes, 'mimetype', mime_type) from hse.evidence_files where id=current_setting('t.mo', true)::uuid;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', 999, 'mimetype', mime_type) from hse.evidence_files where id=current_setting('t.ms', true)::uuid;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', 'image/jpeg') from hse.evidence_files where id=current_setting('t.mm', true)::uuid;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', 'Image/PNG; charset=binary') from hse.evidence_files where id=current_setting('t.mc', true)::uuid;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', 'application/octet-stream') from hse.evidence_files where id=current_setting('t.mt', true)::uuid;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, '00000000-0000-0000-0000-0000000009c3', jsonb_build_object('size', size_bytes, 'mimetype', mime_type) from hse.evidence_files where id=current_setting('t.mi', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.mo', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'22023','evidence_object_mismatch','O1 object owned by someone else is refused');
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.ms', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'22023','evidence_object_mismatch','O2 object size differs from the record: refused');
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.mm', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'22023','evidence_object_mismatch','O3 object mime type differs from the record: refused');
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.mt', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'22023','evidence_object_mismatch','O4 octet-stream objects are refused now (046 accepted them)');
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.mi', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'22023','evidence_object_mismatch','O5 owner_id of another user is refused');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.q1',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','q-5mb-big.pdf','application/pdf',5242880))->>'evidenceId'),true)$$,'setup q1: a 5 MB intent is accepted');
select extensions.lives_ok($$select set_config('t.q2',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','q-5mb-ok.pdf','application/pdf',5242880))->>'evidenceId'),true)$$,'setup q2: a second 5 MB intent is accepted');
reset role;
update hse.evidence_files set scan_state='clean', scan_sha256='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', scan_detected_mime=mime_type where id in (current_setting('t.q1', true)::uuid, current_setting('t.q2', true)::uuid);
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', 26214400, 'mimetype', mime_type) from hse.evidence_files where id=current_setting('t.q1', true)::uuid;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', mime_type) from hse.evidence_files where id=current_setting('t.q2', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.q1', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'22023','evidence_object_mismatch','OB1 a 25 MB object against a 5 MB intent is refused at confirm');
select extensions.lives_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.q2', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'OB2 positive control: a 5 MB object that matches its 5 MB intent is confirmed');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.hh1',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','h1.png','image/png',10))->>'evidenceId'),true)$$,'setup hh1: the intent is accepted');
reset role; set local role service_role;
select extensions.lives_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.hh1', true)::uuid,'clean','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','image/png') $$,'setup hh1: the scanner reports image/png');
reset role;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', 'image/png') from hse.evidence_files where id=current_setting('t.hh1', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.hh1', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'H1 positive control: a .png row, scanner image/png, object image/png: confirm passes');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.hh2',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','h2.png','image/png',10))->>'evidenceId'),true)$$,'setup hh2: the intent is accepted');
reset role; set local role service_role;
select extensions.lives_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.hh2', true)::uuid,'clean','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','image/jpeg') $$,'setup hh2: the scanner reports image/jpeg');
reset role;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', 'image/png') from hse.evidence_files where id=current_setting('t.hh2', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.hh2', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'22023','evidence_content_mismatch','H2 a .png row: the scanner reports image/jpeg: confirm is refused');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.hh3',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','h3.png','image/png',10))->>'evidenceId'),true)$$,'setup hh3: the intent is accepted');
reset role; set local role service_role;
select extensions.lives_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.hh3', true)::uuid,'clean','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','image/png') $$,'setup hh3: the scanner reports image/png');
reset role;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', 'image/heif') from hse.evidence_files where id=current_setting('t.hh3', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.hh3', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'22023','evidence_object_mismatch','H3 a .png row: a Storage object typed image/heif is refused');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.hh4',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','h4.png','image/png',10))->>'evidenceId'),true)$$,'setup hh4: the intent is accepted');
reset role; set local role service_role;
select extensions.lives_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.hh4', true)::uuid,'clean','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','image/png') $$,'setup hh4: the scanner reports image/png');
reset role;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', 'image/heif') from hse.evidence_files where id=current_setting('t.hh4', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.hh4', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'22023','evidence_object_mismatch','H4 a .png row: a Storage object typed image/heif is refused');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.hh5',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','h5.png','image/png',10))->>'evidenceId'),true)$$,'setup hh5: the intent is accepted');
reset role; set local role service_role;
select extensions.lives_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.hh5', true)::uuid,'clean','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','image/heif') $$,'setup hh5: the scanner reports image/heif');
reset role;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', 'image/png') from hse.evidence_files where id=current_setting('t.hh5', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.hh5', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'22023','evidence_content_mismatch','H5 a .png row: the scanner reports image/heif: confirm is refused');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.hh6',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','h6.png','image/png',10))->>'evidenceId'),true)$$,'setup hh6: the intent is accepted');
reset role; set local role service_role;
select extensions.lives_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.hh6', true)::uuid,'clean','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','image/png') $$,'setup hh6: the scanner reports image/png');
reset role;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', 'image/jpeg') from hse.evidence_files where id=current_setting('t.hh6', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.hh6', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'22023','evidence_object_mismatch','H6 a .png row: a Storage object typed image/jpeg is refused');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.hh7',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','h7.pdf','application/pdf',10))->>'evidenceId'),true)$$,'setup hh7: the intent is accepted');
reset role; set local role service_role;
select extensions.lives_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.hh7', true)::uuid,'clean','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','image/heif') $$,'setup hh7: the scanner reports image/heif');
reset role;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', 'application/pdf') from hse.evidence_files where id=current_setting('t.hh7', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.hh7', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'22023','evidence_content_mismatch','H7 a .pdf row: the scanner reports image/heif: confirm is refused');
select extensions.is((select detected_mime from hse.evidence_files where id=current_setting('t.hh1', true)::uuid),'image/png','H8 the stored detected type of the confirmed .png row is image/png');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.hh9',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','h9.png','image/png',10))->>'evidenceId'),true)$$,'setup hh9: the intent is accepted');
reset role; set local role service_role;
select extensions.lives_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.hh9', true)::uuid,'clean','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','image/heif') $$,'setup hh9: the scanner reports image/heif');
reset role;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', 'image/png') from hse.evidence_files where id=current_setting('t.hh9', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.hh9', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'22023','evidence_content_mismatch','H9 a .png row: the scanner reports image/heif: confirm is refused');
reset role;
update hse.evidence_files set status='confirmed', confirmed_at=now() where id=current_setting('t.d1', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1'))->>'count'),'4','S1 setup check: one of the 4 files on the full inspection is now confirmed, count 4');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1'))->>'bytes'),'104857600','S2 setup check: the inspection is at 100 MB');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1','repl.pdf','application/pdf',26214400) $$,'22023','evidence_inspection_bytes_exceeded','S3 negative control: a new 25 MB file at 100 MB is refused when it replaces nothing');
select extensions.lives_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1','repl.pdf','application/pdf',26214400,null,current_setting('t.d1', true)::uuid) $$,'S4 a 25 MB replacement of the confirmed 25 MB file at 100 MB is accepted (the old file is left out)');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1',current_setting('t.d1', true)::uuid))->>'count'),'4','S5 usage with p_supersedes = the replaced file: 4 files (the old file left out, the replacement counted)');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1',current_setting('t.d1', true)::uuid))->>'bytes'),'104857600','S6 usage with p_supersedes: 100 MB, the same view the trigger had');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1'))->>'count'),'5','S7 usage without p_supersedes (3-arg call): 5 files, the old file still counts');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1','96000000-0000-0000-0000-00000000beef'::uuid))->>'count'),'5','S8 an unknown id changes nothing');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1',current_setting('t.d2', true)::uuid))->>'count'),'5','S9 a pending file of the same inspection (not confirmed) changes nothing');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1',current_setting('t.hh1', true)::uuid))->>'count'),'5','S10 a confirmed file of another inspection changes nothing');
reset role;
update hse.evidence_files set status='confirmed', confirmed_at=now(), superseded_by=current_setting('t.d1', true)::uuid where id=current_setting('t.d2', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1',current_setting('t.d2', true)::uuid))->>'count'),((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1'))->>'count'),'S11 an already superseded file: p_supersedes changes nothing');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000d1'))->>'count'),'4','S12 control: that superseded file is not in the count of 4 (5 rows minus it)');
select extensions.lives_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.mc', true)::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb') $$,'O6 mime with different case and a charset suffix is accepted as the same base type');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.s1',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a2','s1.png','image/png',10))->>'evidenceId'),true)$$,'setup s1: the intent is accepted');
select extensions.lives_ok($$select set_config('t.s2',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a2','s2.png','image/png',10))->>'evidenceId'),true)$$,'setup s2: the intent is accepted');
select extensions.lives_ok($$select set_config('t.s3',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a2','s3.png','image/png',10))->>'evidenceId'),true)$$,'setup s3: the intent is accepted');
reset role;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.s1', true)::uuid,'clean') $$,'42501','permission denied for function evidence_report_scan','X1 an API user cannot report a scan result');
reset role; set local role anon;
select extensions.throws_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.s1', true)::uuid,'clean') $$,'42501','permission denied for function evidence_report_scan','X2 anon cannot report a scan result');
reset role; set local role service_role;
select extensions.throws_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.s1', true)::uuid,'maybe') $$,'22023','evidence_scan_state_invalid','X3 only clean or infected can be reported');
select extensions.throws_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a','96000000-0000-0000-0000-0000000000ff','clean','cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc','image/png') $$,'22023','evidence_not_found','X4 an unknown evidence id is refused');
select extensions.lives_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.s1', true)::uuid,'infected') $$,'X5 the scanner reports infected');
reset role;
select extensions.is(((select status||'/'||scan_state from hse.evidence_files where id=current_setting('t.s1', true)::uuid)),'rejected/infected','X6 infected rejects the record');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.s1', true)::uuid,'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc') $$,'22023','evidence_not_pending','X7 an infected file cannot be confirmed');
reset role;
reset role; set local role service_role;
select extensions.throws_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.s1', true)::uuid,'clean','cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc','image/png') $$,'22023','evidence_not_pending','X8 a rejected record cannot be reported clean');
select extensions.lives_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.s2', true)::uuid,'clean','dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd','image/png') $$,'setup step 3: call accepted');
reset role;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', mime_type) from hse.evidence_files where id=current_setting('t.s2', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.s2', true)::uuid,'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd') $$,'setup step 4: call accepted');
reset role;
reset role; set local role service_role;
select extensions.lives_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.s2', true)::uuid,'infected') $$,'X9 a confirmed file can be reported infected later');
reset role;
select extensions.is(((select status||'/'||scan_state from hse.evidence_files where id=current_setting('t.s2', true)::uuid)),'rejected/infected','X10 and is then rejected');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.x11',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a2','x11.png','image/png',10))->>'evidenceId'),true)$$,'setup x11: the intent is accepted');
reset role;
update hse.evidence_files set scan_state='infected' where id=current_setting('t.x11', true)::uuid;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', mime_type) from hse.evidence_files where id=current_setting('t.x11', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.x11', true)::uuid,'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc') $$,'22023','evidence_infected','X11 a pending record that carries an infected flag cannot be confirmed');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select set_config('t.fin',(select id::text from hse.evidence_files where id=current_setting('t.mc', true)::uuid),true);
select extensions.throws_ok($$ update hse.evidence_files set created_at=now() where id=current_setting('t.mc', true)::uuid $$,'42501','evidence_is_final','F1 a confirmed record cannot be updated by the uploader');
select extensions.throws_ok($$ update hse.evidence_files set scan_state='clean' where id=current_setting('t.s3', true)::uuid $$,'42501','evidence_report_fields_are_set_by_the_service','F2 the uploader cannot set the scan state');
select extensions.throws_ok($$ update hse.evidence_files set sha256='eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee' where id=current_setting('t.s3', true)::uuid $$,'42501','evidence_report_fields_are_set_by_the_service','F3 the uploader cannot set the hash');
select extensions.throws_ok($$ update hse.evidence_files set superseded_by=current_setting('t.mc', true)::uuid where id=current_setting('t.s3', true)::uuid $$,'42501','evidence_report_fields_are_set_by_the_service','F4 the uploader cannot set superseded_by');
select extensions.lives_ok($$ select api.evidence_discard('9a000000-0000-0000-0000-00000000000a',current_setting('t.s3', true)::uuid) $$,'G1 the uploader discards a pending upload');
select extensions.throws_ok($$ select api.evidence_discard('9a000000-0000-0000-0000-00000000000a',current_setting('t.s3', true)::uuid) $$,'22023','evidence_not_pending','G2 a discarded upload cannot be discarded again');
select extensions.throws_ok($$ select api.evidence_discard('9a000000-0000-0000-0000-00000000000a',current_setting('t.mc', true)::uuid) $$,'22023','evidence_not_pending','G3 a confirmed record cannot be discarded');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c5',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_discard('9a000000-0000-0000-0000-00000000000a',current_setting('t.mo', true)::uuid) $$,'42501','insufficient_privilege','G4 another user cannot discard it');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c3',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.dl',(api.evidence_get_download('9a000000-0000-0000-0000-00000000000a',current_setting('t.c1', true)::uuid))::text,true)$$,'W0 the reader gets the download rules of a confirmed, clean file');
select extensions.is((current_setting('t.dl', true)::jsonb->>'expiresInSeconds'),'600','W1 download link lifetime is 10 minutes (600 seconds)');
select extensions.is((current_setting('t.dl', true)::jsonb->>'disposition'),'attachment','W2 files are served as attachment');
select extensions.is((current_setting('t.dl', true)::jsonb->>'sha256'),'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','W3 the stored hash is returned');
reset role;
select extensions.is(((select count(*)::int from audit.events where action_key='hse.evidence.download_requested' and record_id=current_setting('t.c1', true)::uuid)),1,'W4 each download request is audited');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c3',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_get_download('9a000000-0000-0000-0000-00000000000a',current_setting('t.mo', true)::uuid) $$,'22023','evidence_not_available','W5 a pending file cannot be downloaded');
select extensions.throws_ok($$ select api.evidence_get_download('9a000000-0000-0000-0000-00000000000a',current_setting('t.s2', true)::uuid) $$,'22023','evidence_not_available','W6 an infected (rejected) file cannot be downloaded');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c4',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_get_download('9a000000-0000-0000-0000-00000000000a',current_setting('t.c1', true)::uuid) $$,'42501','insufficient_privilege','W7 a tenant B user cannot download');
reset role;
update hse.evidence_files set status='confirmed', scan_state='not_scanned' where id=current_setting('t.mo', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c3',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_get_download('9a000000-0000-0000-0000-00000000000a',current_setting('t.mo', true)::uuid) $$,'22023','evidence_not_available','W8 a confirmed but never scanned file cannot be downloaded (default switch)');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.u1',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a3','u1.pdf','application/pdf',26214400))->>'evidenceId'),true)$$,'setup u1: the intent is accepted');
reset role;
update hse.evidence_files set scan_state='clean', scan_sha256='ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', scan_detected_mime=mime_type where id=current_setting('t.u1', true)::uuid;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', mime_type) from hse.evidence_files where id=current_setting('t.u1', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.u1', true)::uuid,'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff') $$,'setup step 5: call accepted');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.u2',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a3','u2.pdf','application/pdf',26214400))->>'evidenceId'),true)$$,'setup u2: the intent is accepted');
reset role;
update hse.evidence_files set scan_state='clean', scan_sha256='ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', scan_detected_mime=mime_type where id=current_setting('t.u2', true)::uuid;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', mime_type) from hse.evidence_files where id=current_setting('t.u2', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.u2', true)::uuid,'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff') $$,'setup step 5: call accepted');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.u3',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a3','u3.pdf','application/pdf',26214400))->>'evidenceId'),true)$$,'setup u3: the intent is accepted');
reset role;
update hse.evidence_files set scan_state='clean', scan_sha256='ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', scan_detected_mime=mime_type where id=current_setting('t.u3', true)::uuid;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', mime_type) from hse.evidence_files where id=current_setting('t.u3', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.u3', true)::uuid,'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff') $$,'setup step 5: call accepted');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.u4',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a3','u4.pdf','application/pdf',26214400))->>'evidenceId'),true)$$,'setup u4: the intent is accepted');
reset role;
update hse.evidence_files set scan_state='clean', scan_sha256='ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', scan_detected_mime=mime_type where id=current_setting('t.u4', true)::uuid;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', mime_type) from hse.evidence_files where id=current_setting('t.u4', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.u4', true)::uuid,'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff') $$,'setup step 5: call accepted');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a3','u5.pdf','application/pdf',26214400) $$,'22023','evidence_inspection_bytes_exceeded','U1 negative control: the inspection is at 100 MB, a new file is refused');
select extensions.lives_ok($$select set_config('t.u5',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a3','u5.pdf','application/pdf',26214400,null,current_setting('t.u1', true)::uuid))->>'evidenceId'),true)$$,'setup u5: the intent is accepted');
reset role;
select extensions.is(((select supersedes=current_setting('t.u1', true)::uuid from hse.evidence_files where id=current_setting('t.u5', true)::uuid)),true,'U2 a replacement may be as large as the file it replaces, even at the limit');
update hse.evidence_files set scan_state='clean', scan_sha256='1111111111111111111111111111111111111111111111111111111111111111', scan_detected_mime=mime_type where id=current_setting('t.u5', true)::uuid;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', mime_type) from hse.evidence_files where id=current_setting('t.u5', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.u5', true)::uuid,'1111111111111111111111111111111111111111111111111111111111111111') $$,'setup step 6: call accepted');
reset role;
select extensions.is(((select superseded_by=current_setting('t.u5', true)::uuid from hse.evidence_files where id=current_setting('t.u1', true)::uuid)),true,'U3 confirming the replacement marks the old record as superseded');
select extensions.is(((select status from hse.evidence_files where id=current_setting('t.u1', true)::uuid)),'confirmed','U4 the old record is kept (confirmed, never deleted)');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a3','u6.pdf','application/pdf',1,null,current_setting('t.u1', true)::uuid) $$,'22023','evidence_supersede_invalid','U5 a record that is already superseded cannot be superseded again');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000f1','u7.png','image/png',10,null,current_setting('t.u2', true)::uuid) $$,'22023','evidence_supersede_invalid','U6 a record on another inspection cannot be superseded');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a3','u8.pdf','application/pdf',1,null,current_setting('t.mo', true)::uuid) $$,'22023','evidence_supersede_invalid','U7 only a confirmed record of the same link can be superseded');
select extensions.lives_ok($$select set_config('t.u10',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','u10.pdf','application/pdf',1,'9999999999999999999999999999999999999999999999999999999999999999',null))->>'evidenceId'),true)$$,'setup u10: the intent is accepted');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a3','u9.png','image/png',10,'zz',null) $$,'22023','evidence_hash_invalid','U8 a bad original hash is refused');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','u7b.png','image/png',10,null,current_setting('t.u10', true)::uuid) $$,'22023','evidence_supersede_invalid','U7b a pending record of the same link cannot be superseded');
reset role;
select extensions.is(((select original_sha256 from hse.evidence_files where id=current_setting('t.u10', true)::uuid)),'9999999999999999999999999999999999999999999999999999999999999999','U9 the hash of the original (before client compression) is stored');
reset role;
create or replace function private.evidence_allow_unscanned() returns boolean language sql immutable set search_path = '' as $f$ select true $f$;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.un',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','un.png','image/png',10))->>'evidenceId'),true)$$,'setup un: the intent is accepted');
reset role;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', mime_type) from hse.evidence_files where id=current_setting('t.un', true)::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.un', true)::uuid,'7777777777777777777777777777777777777777777777777777777777777777') $$,'Y1 with the switch on, a not_scanned file can be confirmed');
reset role;
select extensions.is(((select coalesce(detected_mime,'null')||'/'||coalesce(scan_sha256,'null') from hse.evidence_files where id=current_setting('t.un', true)::uuid)),'null/null','Y1b an unscanned confirm stores no detected type (nothing read the bytes)');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c3',true); set local role authenticated;
select extensions.lives_ok($$ select api.evidence_get_download('9a000000-0000-0000-0000-00000000000a',current_setting('t.un', true)::uuid) $$,'Y2 and downloaded');
reset role;
create or replace function private.evidence_allow_unscanned() returns boolean language sql immutable set search_path = '' as $f$ select false $f$;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c3',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_get_download('9a000000-0000-0000-0000-00000000000a',current_setting('t.un', true)::uuid) $$,'22023','evidence_not_available','Y3 with the switch back to the default, the same file is refused');
reset role;
select extensions.is(((select inspection_id from hse.evidence_files where id='98000000-0000-0000-0000-000000000001')),'96000000-0000-0000-0000-0000000000a1'::uuid,'BF1 an old evidence row on an inspection gets its inspection id');
select extensions.is(((select inspection_id from hse.evidence_files where id='98000000-0000-0000-0000-000000000002')),(select inspection_id from hse.findings where id='97000000-0000-0000-0000-0000000000a1'),'BF2 an old evidence row on a finding gets the finding inspection id');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.webp','image/webp',10) $$,'22023','evidence_type_not_allowed','A1 webp is not on the allowlist');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','p1.heic','image/heic',10) $$,'22023','evidence_type_not_allowed','A1b a .heic file is refused (HEIC is closed)');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','p2.heif','image/heif',10) $$,'22023','evidence_type_not_allowed','A1c a .heif file name is refused (no HEIC or HEIF on the extension list)');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.txt','text/plain',10) $$,'22023','evidence_type_not_allowed','A2 txt is not on the allowlist');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.csv','text/csv',10) $$,'22023','evidence_type_not_allowed','A3 csv is not on the allowlist');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.docx','application/vnd.openxmlformats-officedocument.wordprocessingml.document',10) $$,'22023','evidence_type_not_allowed','A4 docx is not on the allowlist');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.xlsx','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',10) $$,'22023','evidence_type_not_allowed','A5 xlsx is not on the allowlist');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.pptx','application/vnd.openxmlformats-officedocument.presentationml.presentation',10) $$,'22023','evidence_type_not_allowed','A6 pptx is not on the allowlist');
select extensions.lives_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','x.jpeg','image/jpeg',10) $$,'A7 positive control: jpeg is accepted');
select extensions.lives_ok($$select set_config('t.r1',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','r1.pdf','application/pdf',500,null,null,'9e000000-0000-0000-0000-000000000001'))->>'evidenceId'),true)$$,'setup r1: the intent is accepted');
select extensions.lives_ok($$select set_config('t.r1b',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','r1.pdf','application/pdf',500,null,null,'9e000000-0000-0000-0000-000000000001'))::text,true)$$,'setup r1b: the retry is accepted');
select extensions.is((current_setting('t.r1b', true)::jsonb->>'evidenceId'),current_setting('t.r1', true)::uuid::text,'CR1 a retry with the same client request id returns the same record');
reset role;
select extensions.is(((select count(*)::int from hse.evidence_files where client_request_id='9e000000-0000-0000-0000-000000000001')),1,'CR2 and no second row exists');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','r1.pdf','application/pdf',501,null,null,'9e000000-0000-0000-0000-000000000001') $$,'22023','evidence_request_id_reused','CR3 same id, different size: refused');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','r2.pdf','application/pdf',500,null,null,'9e000000-0000-0000-0000-000000000001') $$,'22023','evidence_request_id_reused','CR4 same id, different name: refused');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000c1','r1.pdf','application/pdf',500,null,null,'9e000000-0000-0000-0000-000000000001') $$,'22023','evidence_request_id_reused','CR5 same id, different record: refused');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','r1.pdf','application/pdf',500,'3333333333333333333333333333333333333333333333333333333333333333',null,'9e000000-0000-0000-0000-000000000001') $$,'22023','evidence_request_id_reused','CR6 same id, different original hash: refused');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.r6',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a2','r3.pdf','application/pdf',500,null,null,'9e000000-0000-0000-0000-000000000003'))->>'evidenceId'),true)$$,'setup r6: the intent is accepted');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c5',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.r5',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a2','r3.pdf','application/pdf',500,null,null,'9e000000-0000-0000-0000-000000000003'))->>'evidenceId'),true)$$,'setup r5: the intent is accepted');
reset role;
select extensions.is(((select count(*)::int from hse.evidence_files where client_request_id='9e000000-0000-0000-0000-000000000003')),2,'CR7 the id is per uploader: another uploader gets their own row');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c3',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','r1.pdf','application/pdf',500,null,null,'9e000000-0000-0000-0000-000000000001') $$,'42501','insufficient_privilege','CR8 a user without upload permission gets no record back (permission is checked first)');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$ select api.evidence_discard('9a000000-0000-0000-0000-00000000000a',current_setting('t.r1', true)::uuid) $$,'setup step 7: call accepted');
select extensions.lives_ok($$select set_config('t.r1c',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000b1','r1.pdf','application/pdf',500,null,null,'9e000000-0000-0000-0000-000000000001'))::text,true)$$,'setup r1c: the retry is accepted');
select extensions.is((current_setting('t.r1c', true)::jsonb->>'status'),'rejected','CR9 a retry after discard returns the same record with its current status');
select extensions.lives_ok($$select set_config('t.r4',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a4','q1.pdf','application/pdf',26214400,null,null,'9e000000-0000-0000-0000-000000000002'))->>'evidenceId'),true)$$,'setup r4: the intent is accepted');
select extensions.lives_ok($$select set_config('t.r42',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a4','q2.pdf','application/pdf',26214400))->>'evidenceId'),true)$$,'setup r42: the intent is accepted');
select extensions.lives_ok($$select set_config('t.r43',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a4','q3.pdf','application/pdf',26214400))->>'evidenceId'),true)$$,'setup r43: the intent is accepted');
select extensions.lives_ok($$select set_config('t.r44',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a4','q4.pdf','application/pdf',26214400))->>'evidenceId'),true)$$,'setup r44: the intent is accepted');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a4','q5.pdf','application/pdf',1) $$,'22023','evidence_inspection_bytes_exceeded','CR10 negative control: the inspection is at 100 MB, a new file is refused');
select extensions.lives_ok($$select set_config('t.r4b',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a4','q1.pdf','application/pdf',26214400,null,null,'9e000000-0000-0000-0000-000000000002'))::text,true)$$,'setup r4b: the retry is accepted');
select extensions.is((current_setting('t.r4b', true)::jsonb->>'evidenceId'),current_setting('t.r4', true)::uuid::text,'CR11 a retry still returns its record when the inspection is full');
select extensions.throws_ok($$ update hse.evidence_files set client_request_id=null where id=current_setting('t.r4', true)::uuid $$,'42501','evidence_report_fields_are_set_by_the_service','CR12 the uploader cannot change the client request id');
select extensions.throws_ok($$ update hse.evidence_files set inspection_id='96000000-0000-0000-0000-0000000000a1' where id=current_setting('t.r4', true)::uuid $$,'42501','evidence_report_fields_are_set_by_the_service','CR13 the uploader cannot change the inspection id');
select extensions.throws_ok($$ update hse.evidence_files set scan_sha256='5555555555555555555555555555555555555555555555555555555555555555' where id=current_setting('t.r4', true)::uuid $$,'42501','evidence_report_fields_are_set_by_the_service','CR14 the uploader cannot set the scanner hash');
reset role; set local role service_role;
select extensions.throws_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.r4', true)::uuid,'clean',null,'image/png') $$,'22023','evidence_hash_invalid','SC1 clean without a hash is refused');
select extensions.throws_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.r4', true)::uuid,'clean','abc','application/pdf') $$,'22023','evidence_hash_invalid','SC2 clean with a malformed hash is refused');
select extensions.throws_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.r4', true)::uuid,'clean','6666666666666666666666666666666666666666666666666666666666666666',null) $$,'22023','evidence_detected_mime_invalid','SC3 clean without a detected type is refused');
select extensions.lives_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.r4', true)::uuid,'clean','6666666666666666666666666666666666666666666666666666666666666666','application/pdf') $$,'SC4 positive control: clean with hash and detected type');
select extensions.lives_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.r4', true)::uuid,'clean','6666666666666666666666666666666666666666666666666666666666666666','application/pdf') $$,'SC5 the same clean report again is accepted');
select extensions.throws_ok($$ select api.evidence_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.r4', true)::uuid,'clean','7777777777777777777777777777777777777777777777777777777777777777','application/pdf') $$,'22023','evidence_hash_mismatch','SC6 a second clean report with another hash is refused');
reset role;
select extensions.is(((select scan_sha256||'/'||scan_detected_mime from hse.evidence_files where id=current_setting('t.r4', true)::uuid)),'6666666666666666666666666666666666666666666666666666666666666666/application/pdf','SC7 the scanner hash and type are stored');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$ select count(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a5','h'||g||'.pdf','application/pdf',1)) from generate_series(1,20) g $$,'setup: 20 small files on one inspection');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a5','h21.pdf','application/pdf',1) $$,'22023','evidence_inspection_full','EX1 negative control: 20 pending files fill the inspection');
reset role;
update hse.evidence_files set created_at=now()-interval '23 hours' where id=(select id from hse.evidence_files where linked_record_id='96000000-0000-0000-0000-0000000000a5' and file_name='h1.pdf');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a5','h22.pdf','application/pdf',1) $$,'22023','evidence_inspection_full','EX2 a pending file 23 hours old still counts');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a5'))->>'count'),'20','U19 usage: a pending file 23 hours old still counts (count 20)');
reset role;
update hse.evidence_files set created_at=now()-interval '24 hours' where id=(select id from hse.evidence_files where linked_record_id='96000000-0000-0000-0000-0000000000a5' and file_name='h1.pdf');
select set_config('t.h1',(select id::text from hse.evidence_files where linked_record_id='96000000-0000-0000-0000-0000000000a5' and file_name='h1.pdf'),true);
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a5','h23.pdf','application/pdf',1) $$,'EX3 a pending file 24 hours old no longer counts: one place is free');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a5','h24.pdf','application/pdf',1) $$,'22023','evidence_inspection_full','EX4 and only one');
select extensions.is(((api.evidence_usage('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a5'))->>'count'),'20','U18 usage: a pending file older than 24 hours is not counted (21 rows, count 20)');
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.h1', true)::uuid,'8888888888888888888888888888888888888888888888888888888888888888') $$,'22023','evidence_pending_expired','EX5 an expired pending file cannot be confirmed');
select extensions.throws_ok($$ select api.evidence_cleanup_expired() $$,'42501','permission denied for function evidence_cleanup_expired','EX6 an API user cannot run the cleanup');
reset role; set local role service_role;
select extensions.is(((api.evidence_cleanup_expired())->>'rejected'),'1','EX7 the cleanup rejects the one expired pending file');
select extensions.is(((api.evidence_cleanup_expired())->>'rejected'),'0','EX8 a second run finds nothing');
reset role;
select extensions.is(((select status from hse.evidence_files where id=current_setting('t.h1', true)::uuid)),'rejected','EX9 the expired file is rejected');
select extensions.is(((select count(*)::int from audit.events where action_key='hse.evidence.expired' and record_id=current_setting('t.h1', true)::uuid)),1,'EX10 one audit event for the expiry');
update hse.evidence_files set created_at=now()-interval '30 hours' where linked_record_id='96000000-0000-0000-0000-0000000000a5' and file_name='h2.pdf';
select set_config('t.h2key',(select storage_key from hse.evidence_files where linked_record_id='96000000-0000-0000-0000-0000000000a5' and file_name='h2.pdf'),true);
reset role; set local role service_role;
select extensions.ok((((api.evidence_cleanup_expired())->'storageKeys' ? current_setting('t.h2key', true))),'EX11 the cleanup returns the storage key so the object can be deleted');
reset role;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.k1',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a6','k1.pdf','application/pdf',26214400))->>'evidenceId'),true)$$,'setup k1: the intent is accepted');
select extensions.lives_ok($$select set_config('t.k2',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a6','k2.pdf','application/pdf',26214400))->>'evidenceId'),true)$$,'setup k2: the intent is accepted');
select extensions.lives_ok($$select set_config('t.k3',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a6','k3.pdf','application/pdf',26214400))->>'evidenceId'),true)$$,'setup k3: the intent is accepted');
select extensions.lives_ok($$select set_config('t.k4',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a6','k4.pdf','application/pdf',26214400))->>'evidenceId'),true)$$,'setup k4: the intent is accepted');
reset role;
select extensions.is(((select inspection_id from hse.evidence_files where id=current_setting('t.k1', true)::uuid)),'96000000-0000-0000-0000-0000000000a6'::uuid,'RF1 evidence on a finding carries the inspection id');
set local session_replication_role = replica;
delete from hse.findings where id='97000000-0000-0000-0000-0000000000a6';
set local session_replication_role = origin;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a6','k5.pdf','application/pdf',1) $$,'22023','evidence_inspection_bytes_exceeded','RF2 after the finding is removed, its evidence still counts against the inspection');
reset role;
select extensions.is(((select count(*)::int from hse.evidence_files where inspection_id='96000000-0000-0000-0000-0000000000a6')),4,'ID0 control: the inspection has 4 evidence rows before the foreign insert');
set local session_replication_role = replica;
insert into hse.corrective_actions(id,tenant_id,site_id,finding_id,inspection_id,title,owner_membership_id,created_by) select '99000000-0000-0000-0000-0000000000fa','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','97000000-0000-0000-0000-0000000000a1','96000000-0000-0000-0000-0000000000a1','fixture action',(select id from iam.memberships where tenant_id='9a000000-0000-0000-0000-00000000000a' limit 1),'00000000-0000-0000-0000-0000000009c2';
set local session_replication_role = origin;
select extensions.lives_ok($$ insert into hse.evidence_files(id,tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,uploaded_by,inspection_id) values('98000000-0000-0000-0000-0000000000f1','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','action','99000000-0000-0000-0000-0000000000fa','9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/foreign.pdf','foreign.pdf','application/pdf',26214400,'00000000-0000-0000-0000-0000000009c2','96000000-0000-0000-0000-0000000000a6') $$,'ID1 a direct insert on an action link with another inspection id is accepted by the table');
select extensions.is(((select coalesce(inspection_id::text,'null') from hse.evidence_files where id='98000000-0000-0000-0000-0000000000f1')),'null','ID2 the foreign inspection id is replaced by null');
select extensions.is(((select count(*)::int from hse.evidence_files where inspection_id='96000000-0000-0000-0000-0000000000a6')),4,'ID3 the foreign inspection count is unchanged');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c5',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.v1',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a2','v1.png','image/png',10))->>'evidenceId'),true)$$,'setup v1: the intent is accepted');
reset role;
update hse.evidence_files set scan_state='clean', scan_sha256='2222222222222222222222222222222222222222222222222222222222222222', scan_detected_mime=mime_type where id=current_setting('t.v1', true)::uuid;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence', storage_key, uploaded_by, uploaded_by::text, jsonb_build_object('size', size_bytes, 'mimetype', mime_type) from hse.evidence_files where id=current_setting('t.v1', true)::uuid;
update iam.membership_roles set revoked_at=now(), revoked_by='00000000-0000-0000-0000-0000000009c1', revoke_reason='fixture' where tenant_id='9a000000-0000-0000-0000-00000000000a' and membership_id in (select id from iam.memberships where tenant_id='9a000000-0000-0000-0000-00000000000a' and user_id='00000000-0000-0000-0000-0000000009c5');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c5',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.v1', true)::uuid,'2222222222222222222222222222222222222222222222222222222222222222') $$,'42501','insufficient_privilege','V1 the uploader lost the upload permission: confirm is refused');
select extensions.throws_ok($$ select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','inspection','96000000-0000-0000-0000-0000000000a2','v2.png','image/png',10) $$,'42501','insufficient_privilege','V2 and a new intent is refused too');
reset role;
select extensions.throws_ok($$ insert into hse.evidence_files(tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,uploaded_by) values('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','inspection','96000000-0000-0000-0000-0000000000ee','9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/gone.png','gone.png','image/png',10,'00000000-0000-0000-0000-0000000009c2') $$,'22023','evidence_target_missing','K1 evidence for an inspection that does not exist is refused (no orphan row)');
select extensions.ok(((select pg_get_functiondef('private.evidence_intake_rules()'::regprocedure) ~* 'from hse.inspections ins where ins.tenant_id = new.tenant_id and ins.id = v_ins for key share')),'K2 the intake share-locks the inspection row, so a delete of the inspection (schedule cancel) waits for an evidence insert and sees it (the 2-session proof is a manual run, see the report)');
reset role;
drop trigger if exists b_evidence_stamp_times on hse.evidence_files; -- 090 trigger depends on scan_state
-- BEGIN EMBEDDED 068 ROLLBACK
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
-- END EMBEDDED 068 ROLLBACK
select extensions.is(((select count(*)::int from information_schema.columns where table_schema='hse' and table_name='evidence_files' and column_name in ('sha256','original_sha256','detected_mime','scan_state','confirmed_at','supersedes','superseded_by','original_name','scan_sha256','scan_detected_mime','inspection_id','client_request_id'))),0,'Z1 rollback drops the new columns');
select extensions.is(((to_regprocedure('api.evidence_create_intent(uuid,text,uuid,text,text,bigint,text,uuid,uuid)') is null and to_regprocedure('api.evidence_confirm(uuid,uuid,text)') is null and to_regprocedure('api.evidence_get_download(uuid,uuid)') is null and to_regprocedure('api.evidence_report_scan(uuid,uuid,text,text,text)') is null and to_regprocedure('api.evidence_discard(uuid,uuid)') is null and to_regprocedure('api.evidence_cleanup_expired()') is null)),true,'Z2 rollback drops the new RPCs');
select extensions.is(((select count(*)::int from pg_trigger where tgrelid='hse.evidence_files'::regclass and tgname in ('a_evidence_intake_rules','evidence_final_guard'))),0,'Z3 rollback drops the new triggers');
select extensions.ok(((pg_get_functiondef('api.confirm_evidence(uuid,uuid)'::regprocedure) like '%evidence object is not stored%')),'Z4 rollback restores the 046 confirm');
select extensions.is(((select file_size_limit from storage.buckets where id='sentriq-hse-evidence')),10485760::bigint,'Z5 rollback restores the 056 bucket limit');
select extensions.is(((select allowed_mime_types from storage.buckets where id='sentriq-hse-evidence')),array['image/jpeg','image/png','image/webp','application/pdf'],'Z5b rollback restores the 056 mime list exactly (webp back, heic and heif gone)');
select extensions.is((select count(*)::int from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='api' and p.proname='evidence_usage'),0,'Z5c rollback drops api.evidence_usage');
select * from extensions.finish();
rollback;

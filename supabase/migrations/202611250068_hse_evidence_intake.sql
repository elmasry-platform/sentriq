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

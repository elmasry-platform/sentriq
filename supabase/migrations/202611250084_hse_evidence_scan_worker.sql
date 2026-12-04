-- 084 DRAFT (HSE M05): independent scan worker path. Local draft only, not applied anywhere.
-- Design basis: the decisions relayed by Main (Mohamed messages 32682249 and 32682408; the relay is the source, this line is not an approval). Files are checked by a separate worker, the DB trusts only the result that worker records.
-- 1. A named login-less role sentriq_evidence_worker (no bypassrls, not owner, no table grants, no schema grants except api usage).
--    Its login and secret are set outside the migration by the Platform owner (no secret in any file).
-- 2. hse.evidence_scan_results: append only; filled only by api.evidence_worker_report_scan.
-- 3. api.evidence_confirm trusts only that table (same file id, sha256, size, type, and the same storage object id and etag). The scan_state columns on
--    hse.evidence_files stay for display and are not read by confirm.
-- 4. Direct status = confirmed is refused by a trigger for every role except the owner of api.evidence_confirm (allow-list, no role names).
-- 5. The legacy service_role functions api.evidence_report_scan and api.evidence_cleanup_expired lose service_role execute here (apply 084 and 085 together or 084 alone: both are safe).
-- 6. storage_key is unique across the table (the 068 unique key was per tenant), so one Storage key belongs to one row and cleanup can never name another row's file.
--    The unique index fails to apply if duplicate keys exist: check with select storage_key from hse.evidence_files group by 1 having count(*) > 1 first.
-- Storage: the existing policies give users insert only (no update, no delete policy), so a stored object cannot be replaced; confirm also re-checks object id and etag.
-- 7. The user read policy on storage.objects no longer lets an uploader read their own rejected file (see the policy below).
-- Roll back with supabase/rollbacks/202611250084_hse_evidence_scan_worker.rollback.sql (drops the results table: scan results are lost).

do $$ begin
  if not exists (select 1 from pg_roles where rolname = 'sentriq_evidence_worker') then
    create role sentriq_evidence_worker nologin noinherit nosuperuser nocreatedb nocreaterole noreplication nobypassrls;
  end if;
  -- Limits on the worker identity (no secret here). Whoever gives the role a login sets the password outside any file.
  alter role sentriq_evidence_worker connection limit 3;
  alter role sentriq_evidence_worker set statement_timeout = '30s';
  alter role sentriq_evidence_worker set lock_timeout = '5s';
  alter role sentriq_evidence_worker set idle_in_transaction_session_timeout = '30s';
end $$;

create table if not exists hse.evidence_scan_results (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null,
  evidence_id uuid not null references hse.evidence_files(id) on delete restrict,
  state text not null check (state in ('clean', 'infected', 'type_rejected')),
  sha256 text check (sha256 is null or sha256 ~ '^[0-9a-f]{64}$'),
  size_bytes bigint,
  detected_mime text,
  object_id uuid,
  object_etag text,
  scanned_at timestamptz not null default now(),
  scanned_by text not null default session_user,
  unique (evidence_id, state),
  check (state <> 'clean' or (sha256 is not null and size_bytes is not null and detected_mime is not null and object_id is not null))
);
alter table hse.evidence_scan_results enable row level security;
alter table hse.evidence_scan_results force row level security;
revoke all on hse.evidence_scan_results from public, anon, authenticated, service_role;

create or replace function private.guard_scan_results_append_only() returns trigger language plpgsql set search_path = '' as $f$
begin raise exception 'evidence_scan_results_are_append_only' using errcode = '42501'; end $f$;
revoke all on function private.guard_scan_results_append_only() from public, anon, authenticated;
drop trigger if exists evidence_scan_results_append_only on hse.evidence_scan_results;
create trigger evidence_scan_results_append_only before update or delete on hse.evidence_scan_results for each row execute function private.guard_scan_results_append_only();

-- Allow-list: only the owner of api.evidence_confirm (the role the migration runs as) may move a row to confirmed. Every other role is refused,
-- whatever its name (no list of denied roles). confirm is security definer, so inside it current_user is its owner.
create or replace function private.guard_evidence_confirmed_path() returns trigger language plpgsql set search_path = '' as $f$
begin
  if new.status = 'confirmed' and old.status is distinct from 'confirmed'
     and current_user is distinct from (select r.rolname from pg_proc p join pg_namespace n on n.oid = p.pronamespace join pg_roles r on r.oid = p.proowner where n.nspname = 'api' and p.proname = 'evidence_confirm') then
    raise exception 'evidence_confirm_only_through_the_rpc' using errcode = '42501'; end if;
  return new;
end $f$;
revoke all on function private.guard_evidence_confirmed_path() from public, anon, authenticated;
drop trigger if exists z_evidence_confirmed_path_guard on hse.evidence_files;
create trigger z_evidence_confirmed_path_guard before update on hse.evidence_files for each row execute function private.guard_evidence_confirmed_path();

-- Worker: the pending files that still need a scan (no result yet, not expired, the object has landed). Read only.
create or replace function api.evidence_worker_pending_scans(p_limit integer default 50) returns jsonb
language sql security definer stable set search_path = '' as $f$
  select coalesce(jsonb_agg(q.x order by q.created), '[]'::jsonb) from (
    select e.created_at as created, jsonb_build_object('evidenceId', e.id, 'tenantId', e.tenant_id, 'storageKey', e.storage_key, 'fileName', e.file_name,
           'mimeType', e.mime_type, 'sizeBytes', e.size_bytes, 'objectId', o.id, 'objectEtag', o.metadata ->> 'eTag', 'createdAt', e.created_at) as x
      from hse.evidence_files e
      join storage.objects o on o.bucket_id = 'sentriq-hse-evidence' and o.name = e.storage_key
     where e.status = 'pending' and e.created_at > now() - private.evidence_pending_ttl()
       and not exists (select 1 from hse.evidence_scan_results r where r.evidence_id = e.id)
     order by e.created_at limit least(greatest(coalesce(p_limit, 50), 1), 200)) q
$f$;
revoke all on function api.evidence_worker_pending_scans(integer) from public, anon, authenticated, service_role;
grant execute on function api.evidence_worker_pending_scans(integer) to sentriq_evidence_worker;

-- Worker: record one scan result. clean needs the real sha256, size, detected type and the object id and etag the worker read.
-- infected and type_rejected reject the record (also a confirmed one). A repeat of the same clean result is accepted; a different one is refused.
create or replace function api.evidence_worker_report_scan(p_tenant_id uuid, p_evidence_id uuid, p_state text, p_sha256 text default null, p_size_bytes bigint default null,
  p_detected_mime text default null, p_object_id uuid default null, p_object_etag text default null) returns void
language plpgsql security definer set search_path = '' as $f$
declare e hse.evidence_files; o record; r hse.evidence_scan_results;
        v_mime text := nullif(lower(btrim(split_part(coalesce(p_detected_mime, ''), ';', 1))), '');
begin
  if p_state not in ('clean', 'infected', 'type_rejected') then raise exception 'evidence_scan_state_invalid' using errcode = '22023'; end if;
  if p_sha256 is not null and p_sha256 !~ '^[0-9a-f]{64}$' then raise exception 'evidence_hash_invalid' using errcode = '22023'; end if;
  if p_state = 'clean' and (p_sha256 is null or p_size_bytes is null or p_object_id is null) then raise exception 'evidence_hash_invalid' using errcode = '22023'; end if;
  if p_state = 'clean' and (v_mime is null or v_mime not in ('image/jpeg', 'image/png', 'application/pdf')) then raise exception 'evidence_detected_mime_invalid' using errcode = '22023'; end if;
  select * into e from hse.evidence_files where id = p_evidence_id and tenant_id = p_tenant_id for update;
  if e.id is null then raise exception 'evidence_not_found' using errcode = '22023'; end if;
  -- A late infected (or wrong type) result on a row that was already rejected (for example expired while the scan ran) is recorded: the row stays rejected,
  -- but the file then counts as infected and goes to quarantine instead of the 7 day deletion (085). A clean result on a rejected row is refused.
  if e.status = 'superseded' or (e.status = 'rejected' and p_state = 'clean') then raise exception 'evidence_not_pending' using errcode = '22023'; end if;
  if p_state = 'clean' then
    if e.status <> 'pending' then raise exception 'evidence_not_pending' using errcode = '22023'; end if;
    if exists (select 1 from hse.evidence_scan_results x where x.evidence_id = e.id and x.state <> 'clean') then raise exception 'evidence_infected' using errcode = '22023'; end if;
    if p_size_bytes is distinct from e.size_bytes then raise exception 'evidence_size_mismatch' using errcode = '22023'; end if;
    if v_mime is distinct from e.mime_type then raise exception 'evidence_content_mismatch' using errcode = '22023'; end if;
    select * into o from storage.objects where bucket_id = 'sentriq-hse-evidence' and name = e.storage_key;
    if o.id is null then raise exception 'evidence_object_missing' using errcode = '22023'; end if;
    if o.id is distinct from p_object_id or (o.metadata ->> 'eTag') is distinct from p_object_etag or (o.metadata ->> 'size') is distinct from e.size_bytes::text then
      raise exception 'evidence_object_changed' using errcode = '22023'; end if;
    select * into r from hse.evidence_scan_results x where x.evidence_id = e.id and x.state = 'clean';
    if r.id is not null then
      if r.sha256 is distinct from p_sha256 or r.object_id is distinct from p_object_id or r.object_etag is distinct from p_object_etag then
        raise exception 'evidence_hash_mismatch' using errcode = '22023'; end if;
      return;
    end if;
  end if;
  insert into hse.evidence_scan_results(tenant_id, evidence_id, state, sha256, size_bytes, detected_mime, object_id, object_etag)
  values (e.tenant_id, e.id, p_state, p_sha256, p_size_bytes, v_mime, p_object_id, p_object_etag) on conflict (evidence_id, state) do nothing;
  update hse.evidence_files set scan_state = case when p_state = 'clean' then 'clean' else 'infected' end,
         scan_sha256 = case when p_state = 'clean' then p_sha256 else scan_sha256 end,
         scan_detected_mime = case when p_state = 'clean' then v_mime else scan_detected_mime end,
         status = case when p_state = 'clean' then status else 'rejected' end where id = e.id;
  insert into audit.events(tenant_id, actor_user_id, scope_kind, action_key, record_type, record_id, summary)
  values (e.tenant_id, null, 'tenant', 'hse.evidence.scan_reported', 'hse.evidence_files', e.id,
          jsonb_build_object('scan_state', p_state, 'was_status', e.status, 'sha256', p_sha256, 'by', 'worker'));
end $f$;
revoke all on function api.evidence_worker_report_scan(uuid, uuid, text, text, bigint, text, uuid, text) from public, anon, authenticated, service_role;
grant execute on function api.evidence_worker_report_scan(uuid, uuid, text, text, bigint, text, uuid, text) to sentriq_evidence_worker;


-- Storage read policy for users (replaces the policy of 001): a user may read an object only while its row is confirmed, or pending and their own.
-- The 001 policy also let the uploader read their own rejected (for example infected) file until the worker moved it; that is closed here.
-- Reviewers have their own policy (082), which already requires confirmed and not infected. Rollback restores the 001 policy.
drop policy if exists sentriq_evidence_read on storage.objects;
create policy sentriq_evidence_read on storage.objects for select to authenticated using (
  bucket_id='sentriq-hse-evidence' and exists (
    select 1 from hse.evidence_files e where e.storage_key=storage.objects.name
      and e.tenant_id=private.path_uuid(split_part(storage.objects.name,'/',1))
      and e.site_id=private.path_uuid(split_part(storage.objects.name,'/',2))
      and (e.status='confirmed' or (e.status='pending' and e.uploaded_by=auth.uid()))
      and (private.can_access_hse(e.tenant_id,'hse.evidence.read',e.site_id,false,e.linked_record_type,e.linked_record_id)
        or private.can_access_hse(e.tenant_id,'hse.evidence.upload',e.site_id,false,e.linked_record_type,e.linked_record_id))));

grant usage on schema api to sentriq_evidence_worker;

-- Uploader: where is my file in the scan? Read only, same access as api.evidence_get_pending (own row, upload permission), one answer evidence_not_found otherwise.
-- scanState: not_scanned (no result yet), clean, rejected (infected or wrong type: the reason is not shown). Status is the row status.
create or replace function api.evidence_get_status(p_tenant_id uuid, p_evidence_id uuid) returns jsonb
language plpgsql security definer stable set search_path = '' as $f$
declare e hse.evidence_files; v_state text;
begin
  if auth.uid() is null then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  select * into e from hse.evidence_files x where x.id = p_evidence_id and x.tenant_id = p_tenant_id and x.uploaded_by = auth.uid();
  if e.id is null then raise exception 'evidence_not_found' using errcode = '22023'; end if;
  if not private.can_access_hse(e.tenant_id, 'hse.evidence.upload', e.site_id, true, e.linked_record_type, e.linked_record_id) then
    raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  select case when exists (select 1 from hse.evidence_scan_results r where r.evidence_id = e.id and r.state <> 'clean') then 'rejected'
              when exists (select 1 from hse.evidence_scan_results r where r.evidence_id = e.id and r.state = 'clean') then 'clean'
              when e.status = 'rejected' then 'rejected' else 'not_scanned' end into v_state;
  return jsonb_build_object('id', e.id, 'status', e.status, 'scanState', v_state, 'fileName', e.file_name, 'sizeBytes', e.size_bytes);
end $f$;
revoke all on function api.evidence_get_status(uuid, uuid) from public, anon, service_role;
grant execute on function api.evidence_get_status(uuid, uuid) to authenticated;

create unique index if not exists evidence_files_storage_key_uidx on hse.evidence_files (storage_key);

revoke execute on function api.evidence_report_scan(uuid, uuid, text, text, text) from service_role;
revoke execute on function api.evidence_cleanup_expired() from service_role;

-- Confirm: same as 068, but the gate is the worker result (see the header).
create or replace function api.evidence_confirm(p_tenant_id uuid, p_evidence_id uuid, p_sha256 text) returns void
language plpgsql security definer set search_path = '' as $f$
declare e hse.evidence_files; o record; sr hse.evidence_scan_results; v_rows int;
begin
  if auth.uid() is null then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  select * into e from hse.evidence_files where id = p_evidence_id and tenant_id = p_tenant_id for update;
  if e.id is null or e.uploaded_by is distinct from auth.uid()
     or not private.can_access_hse(e.tenant_id, 'hse.evidence.upload', e.site_id, true, e.linked_record_type, e.linked_record_id) then
    raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  if e.status <> 'pending' then raise exception 'evidence_not_pending' using errcode = '22023'; end if;
  if p_sha256 is null or p_sha256 !~ '^[0-9a-f]{64}$' then raise exception 'evidence_hash_invalid' using errcode = '22023'; end if;
  if e.created_at <= now() - private.evidence_pending_ttl() then raise exception 'evidence_pending_expired' using errcode = '22023'; end if;
  -- 084: only a result written by the worker path counts. The scan_state columns on the row are not read here.
  if exists (select 1 from hse.evidence_scan_results r where r.evidence_id = e.id and r.state <> 'clean') then raise exception 'evidence_infected' using errcode = '22023'; end if;
  select * into sr from hse.evidence_scan_results r where r.evidence_id = e.id and r.state = 'clean';
  if sr.id is null then raise exception 'evidence_scan_required' using errcode = '22023'; end if;
  if p_sha256 is distinct from sr.sha256 then raise exception 'evidence_hash_mismatch' using errcode = '22023'; end if;
  if sr.size_bytes is distinct from e.size_bytes or sr.detected_mime is distinct from e.mime_type or sr.tenant_id is distinct from e.tenant_id then
    raise exception 'evidence_content_mismatch' using errcode = '22023'; end if;
  select * into o from storage.objects where bucket_id = 'sentriq-hse-evidence' and name = e.storage_key;
  if o.id is null then raise exception 'evidence_object_missing' using errcode = '22023'; end if;
  if coalesce(o.owner_id, o.owner::text) is distinct from auth.uid()::text or (o.metadata ->> 'size') is distinct from e.size_bytes::text
     or lower(btrim(split_part(coalesce(o.metadata ->> 'mimetype', ''), ';', 1))) is distinct from e.mime_type then
    raise exception 'evidence_object_mismatch' using errcode = '22023'; end if;
  -- the object that was scanned must be the object that is there now (same object id and same etag)
  if sr.object_id is distinct from o.id or sr.object_etag is distinct from (o.metadata ->> 'eTag') then raise exception 'evidence_object_changed' using errcode = '22023'; end if;
  update hse.evidence_files set status = 'confirmed', sha256 = p_sha256, detected_mime = sr.detected_mime, confirmed_at = now() where id = e.id and status = 'pending';
  get diagnostics v_rows = row_count;
  if v_rows <> 1 then raise exception 'evidence_not_pending' using errcode = '22023'; end if;
  if e.supersedes is not null then
    update hse.evidence_files set superseded_by = e.id where id = e.supersedes and tenant_id = e.tenant_id and superseded_by is null and status = 'confirmed';
    get diagnostics v_rows = row_count;
    if v_rows <> 1 then raise exception 'evidence_supersede_invalid' using errcode = '22023'; end if;
  end if;
  insert into audit.events(tenant_id, actor_user_id, scope_kind, action_key, record_type, record_id, summary)
  values (e.tenant_id, auth.uid(), 'tenant', 'hse.evidence.confirmed', 'hse.evidence_files', e.id,
          jsonb_build_object('storage_key', e.storage_key, 'sha256', p_sha256, 'scan_state', 'clean', 'supersedes', e.supersedes));
end $f$;
revoke all on function api.evidence_confirm(uuid, uuid, text) from public, anon, service_role;
grant execute on function api.evidence_confirm(uuid, uuid, text) to authenticated;

-- Rollback for 202612060004_hse_evidence_scan_state_type_rejected.sql.
-- The old constraint cannot hold 'type_rejected', so rows that carry it are first mapped back to 'infected' (the value 084 wrote
-- for them anyway). That is lossless for the display column: the reason stays in hse.evidence_scan_results.state.
-- The function is restored to its 084 text.

update hse.evidence_files set scan_state = 'infected' where scan_state = 'type_rejected';
alter table hse.evidence_files drop constraint if exists evidence_scan_state_check;
alter table hse.evidence_files add constraint evidence_scan_state_check check (scan_state in ('clean', 'infected', 'not_scanned'));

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

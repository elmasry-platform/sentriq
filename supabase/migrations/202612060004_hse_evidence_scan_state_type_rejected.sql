-- 202612060004_hse_evidence_scan_state_type_rejected.sql
-- HSE M05: keep 'type_rejected' distinct from 'infected'. Local draft only, NOT applied to any hosted project. Needs 068, 084 and 202612060003.
--
-- The defect: api.evidence_worker_report_scan (084) writes scan_state = case when p_state = 'clean' then 'clean' else 'infected' end,
-- so a file refused by the Layer 1 header check is displayed as malware. The real reason is still in hse.evidence_scan_results.state
-- ('clean' | 'infected' | 'type_rejected'), so nothing is lost, but the display column says "infected" for a renamed JPEG that was
-- never scanned by the malware engine. That is wrong in both directions: it overstates a type rejection, and it makes the two
-- quarantine and retention paths look identical to anyone reading the column.
--
-- Why it was written that way: evidence_scan_state_check (068) only allows ('clean','infected','not_scanned'), so 084 had nowhere
-- to put a third value. This migration widens the constraint (a superset: every existing row stays valid, nothing is rewritten)
-- and stores the reported state as itself.
--
-- Readers of hse.evidence_files.scan_state, checked one by one (none of them changes behaviour for a rejected row):
--   private.evidence_review_visible (081)  requires status = 'confirmed' first, and a type_rejected row is status = 'rejected'.
--   api.evidence_get_download (081)        same gate (status = 'confirmed' and scan_state <> 'infected').
--   api.evidence_confirm (084)             reads hse.evidence_scan_results, not scan_state.
--   api.evidence_get_status (084)          maps every non-clean result to 'rejected', so the uploader-facing contract is unchanged.
--   private.evidence_stamp_times (090)     only reacts to a transition into 'clean'.
--   private.evidence_object_deletable (085) uses the type_rejected result row, not the column.
--   Backend download gate (canDownload)    passes only 'clean'; a new value cannot open a download.
-- Historical rows that were type_rejected before this migration keep scan_state = 'infected'. They are identifiable and repairable:
--   select e.id from hse.evidence_files e join hse.evidence_scan_results r on r.evidence_id = e.id and r.state = 'type_rejected'
--    where e.scan_state = 'infected';
-- The repair is a hosted data change, so it is left to the owner (a data migration is not written here).
--
-- Roll back with supabase/rollbacks/202612060004_hse_evidence_scan_state_type_rejected.rollback.sql.

alter table hse.evidence_files drop constraint if exists evidence_scan_state_check;
alter table hse.evidence_files add constraint evidence_scan_state_check check (scan_state in ('clean', 'infected', 'not_scanned', 'type_rejected'));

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
  -- The reported state is stored as itself: malware ('infected'), a refused file type ('type_rejected'), and 'clean' stay distinct.
  update hse.evidence_files set scan_state = p_state,
         scan_sha256 = case when p_state = 'clean' then p_sha256 else scan_sha256 end,
         scan_detected_mime = case when p_state = 'clean' then v_mime else scan_detected_mime end,
         status = case when p_state = 'clean' then status else 'rejected' end where id = e.id;
  insert into audit.events(tenant_id, actor_user_id, scope_kind, action_key, record_type, record_id, summary)
  values (e.tenant_id, null, 'tenant', 'hse.evidence.scan_reported', 'hse.evidence_files', e.id,
          jsonb_build_object('scan_state', p_state, 'was_status', e.status, 'sha256', p_sha256, 'by', 'worker'));
end $f$;
revoke all on function api.evidence_worker_report_scan(uuid, uuid, text, text, bigint, text, uuid, text) from public, anon, authenticated, service_role;

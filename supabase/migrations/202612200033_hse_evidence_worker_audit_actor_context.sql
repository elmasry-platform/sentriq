-- 202612200033_hse_evidence_worker_audit_actor_context.sql
-- HSE M05: automated worker actions are recorded as system-worker activity, with the initiating user and the request
-- correlation retained. Local draft only, NOT applied to any hosted project. Needs 084, 085 and 202612200032 (same PR).
--
-- Owner requirement (relayed 2026-12-20): "Record automated actions as system-worker activity, retaining the initiating
-- user and correlation context whenever the work was user-triggered."
--
-- Before this migration the only signal was actor_user_id = null plus a summary string 'by': 'worker'. That is a
-- convention, not a fact the database can check, and it loses who triggered the work and which client request it came
-- from, both of which are already on the evidence row (uploaded_by, client_request_id from 068).
--
-- What changes:
--  1. audit.events.actor_kind text not null default 'user', check in ('user','system_worker'). A first-class actor kind.
--  2. audit.events.initiator_user_id uuid references auth.users(id). The human whose action caused the automated work.
--  3. The correlation reuses the existing audit.events.request_id text column (already used by the platform operator
--     paths) and is filled from the evidence row's client_request_id.
--  4. Constraint audit_events_system_worker_has_no_actor: a system_worker row cannot carry a human actor_user_id, so the
--     two records (who acted, who initiated) cannot be confused with each other.
--  5. The four worker functions write all three. Their behaviour, guards, grants and append-only semantics are unchanged.
--  6. Existing rows: worker rows written before this migration are marked system_worker and backfilled from the evidence
--     row they point at. That is the only UPDATE to audit.events in this file, it runs with the immutability trigger
--     disabled inside the migration, and it only touches rows whose actor is null and whose summary says 'worker'.
--
-- Append-only stays: private.guard_audit_immutable is not modified and is re-enabled before this file ends.
-- Roll back with supabase/rollbacks/202612200033_hse_evidence_worker_audit_actor_context.rollback.sql (drops the columns:
-- the actor kind, the initiator and the correlation recorded here are lost).

alter table audit.events add column if not exists actor_kind text not null default 'user';
alter table audit.events add column if not exists initiator_user_id uuid references auth.users(id) on delete restrict;

alter table audit.events drop constraint if exists audit_events_actor_kind_check;
alter table audit.events add constraint audit_events_actor_kind_check check (actor_kind in ('user', 'system_worker'));
alter table audit.events drop constraint if exists audit_events_system_worker_has_no_actor;
alter table audit.events add constraint audit_events_system_worker_has_no_actor check (actor_kind <> 'system_worker' or actor_user_id is null);

create index if not exists audit_events_initiator_idx on audit.events (tenant_id, initiator_user_id) where initiator_user_id is not null;
create index if not exists idx_audit_events_initiator_user_id on audit.events (initiator_user_id) where initiator_user_id is not null;

-- Backfill: the worker rows written before this migration. The immutability trigger is disabled only for this statement.
do $b$ begin
  if exists (select 1 from pg_trigger where tgname = 'audit_events_immutable' and not tgisinternal) then
    execute 'alter table audit.events disable trigger audit_events_immutable';
  end if;
  update audit.events a
     set actor_kind = 'system_worker',
         initiator_user_id = e.uploaded_by,
         request_id = coalesce(a.request_id, e.client_request_id::text)
    from hse.evidence_files e
   where a.record_type = 'hse.evidence_files' and a.record_id = e.id
     and a.actor_user_id is null and a.actor_kind = 'user'
     and a.summary ->> 'by' = 'worker';
  if exists (select 1 from pg_trigger where tgname = 'audit_events_immutable' and not tgisinternal) then
    execute 'alter table audit.events enable trigger audit_events_immutable';
  end if;
end $b$;

-- Worker scan result: system-worker action, initiator and correlation from the evidence row.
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
  insert into audit.events(tenant_id, actor_user_id, actor_kind, initiator_user_id, request_id, scope_kind, action_key, record_type, record_id, summary)
  values (e.tenant_id, null, 'system_worker', e.uploaded_by, e.client_request_id::text, 'tenant', 'hse.evidence.scan_reported', 'hse.evidence_files', e.id,
          jsonb_build_object('scan_state', p_state, 'was_status', e.status, 'sha256', p_sha256, 'by', 'worker'));
end $f$;
revoke all on function api.evidence_worker_report_scan(uuid, uuid, text, text, bigint, text, uuid, text) from public, anon, authenticated, service_role;
grant execute on function api.evidence_worker_report_scan(uuid, uuid, text, text, bigint, text, uuid, text) to sentriq_evidence_worker;

-- Quarantine move recorded: same three fields.
create or replace function api.evidence_worker_quarantine_done(p_evidence_ids uuid[]) returns integer
language plpgsql security definer set search_path = '' as $f$
declare r hse.evidence_files; v_id uuid; v_n int := 0; v_found boolean;
begin
  if p_evidence_ids is null or array_length(p_evidence_ids, 1) is null then return 0; end if;
  foreach v_id in array p_evidence_ids loop
    select * into r from hse.evidence_files where id = v_id for update;
    if r.id is null or not private.evidence_quarantine_due(r) then raise exception 'evidence_quarantine_not_allowed' using errcode = '22023'; end if;
    if exists (select 1 from storage.objects o where o.bucket_id = 'sentriq-hse-evidence' and o.name = r.storage_key) then raise exception 'evidence_object_still_present' using errcode = '22023'; end if;
    -- No object in quarantine is allowed: the object may never have landed, or may be gone (for example the 7 day deletion ran before a late infected result).
    -- The DB has already checked it is not in the user bucket. The row is logged as quarantined with note object_missing and the audit row says objectFound false, so nothing stays stuck.
    v_found := exists (select 1 from storage.objects o where o.bucket_id = private.evidence_quarantine_bucket() and o.name = r.storage_key);
    insert into hse.evidence_cleanup_log(tenant_id, evidence_id, storage_key, action, note) values (r.tenant_id, r.id, r.storage_key, 'quarantined', case when v_found then null else 'object_missing' end);
    insert into audit.events(tenant_id, actor_user_id, actor_kind, initiator_user_id, request_id, scope_kind, action_key, record_type, record_id, summary)
    values (r.tenant_id, null, 'system_worker', r.uploaded_by, r.client_request_id::text, 'tenant', 'hse.evidence.quarantined', 'hse.evidence_files', r.id, jsonb_build_object('storage_key', r.storage_key, 'by', 'worker', 'objectFound', v_found));
    v_n := v_n + 1;
  end loop;
  return v_n;
end $f$;
revoke all on function api.evidence_worker_quarantine_done(uuid[]) from public, anon, authenticated, service_role;
grant execute on function api.evidence_worker_quarantine_done(uuid[]) to sentriq_evidence_worker;

-- Expiry rejection: same three fields.
create or replace function api.evidence_worker_cleanup(p_dry_run boolean default true, p_limit integer default 200) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare r hse.evidence_files; v_lim int := least(greatest(coalesce(p_limit, 200), 1), 1000); v_exp int := 0; v_keys text[] := '{}'; v_ids uuid[] := '{}'; v_qkeys text[] := '{}'; v_qids uuid[] := '{}';
begin
  for r in select * from hse.evidence_files e where e.status = 'pending' and e.last_upload_activity_at <= now() - private.evidence_pending_ttl() order by e.created_at limit v_lim for update loop
    v_exp := v_exp + 1;
    if not coalesce(p_dry_run, true) then
      update hse.evidence_files set status = 'rejected' where id = r.id and status = 'pending';
      insert into hse.evidence_cleanup_log(tenant_id, evidence_id, storage_key, action) values (r.tenant_id, r.id, r.storage_key, 'expired_rejected') on conflict do nothing;
      insert into audit.events(tenant_id, actor_user_id, actor_kind, initiator_user_id, request_id, scope_kind, action_key, record_type, record_id, summary)
      values (r.tenant_id, null, 'system_worker', r.uploaded_by, r.client_request_id::text, 'tenant', 'hse.evidence.expired', 'hse.evidence_files', r.id, jsonb_build_object('storage_key', r.storage_key, 'by', 'worker'));
    end if;
  end loop;
  for r in select * from hse.evidence_files e where private.evidence_object_deletable(e) order by e.created_at limit v_lim loop
    v_keys := v_keys || r.storage_key; v_ids := v_ids || r.id;
  end loop;
  for r in select * from hse.evidence_files e where private.evidence_infected_deletable(e) order by e.created_at limit v_lim loop
    v_qkeys := v_qkeys || r.storage_key; v_qids := v_qids || r.id;
  end loop;
  -- storageKeys: objects in the user bucket (rejected, 7 days). quarantineKeys: objects in the quarantine bucket (infected, 30 days).
  return jsonb_build_object('dryRun', coalesce(p_dry_run, true), 'expiredRejected', v_exp, 'storageKeys', to_jsonb(v_keys), 'evidenceIds', to_jsonb(v_ids),
    'quarantineKeys', to_jsonb(v_qkeys), 'quarantineEvidenceIds', to_jsonb(v_qids));
end $f$;
revoke all on function api.evidence_worker_cleanup(boolean, integer) from public, anon, authenticated, service_role;
grant execute on function api.evidence_worker_cleanup(boolean, integer) to sentriq_evidence_worker;

-- Object deletion recorded: same three fields.
create or replace function api.evidence_worker_cleanup_done(p_evidence_ids uuid[]) returns integer
language plpgsql security definer set search_path = '' as $f$
declare r hse.evidence_files; v_id uuid; v_n int := 0;
begin
  if p_evidence_ids is null or array_length(p_evidence_ids, 1) is null then return 0; end if;
  foreach v_id in array p_evidence_ids loop
    select * into r from hse.evidence_files where id = v_id for update;
    if r.id is null or not (private.evidence_object_deletable(r) or private.evidence_infected_deletable(r)) then raise exception 'evidence_cleanup_not_allowed' using errcode = '22023'; end if;
    -- the object must really be gone from the bucket it was kept in
    if exists (select 1 from storage.objects o where o.name = r.storage_key
               and o.bucket_id = case when private.evidence_is_infected(r) then private.evidence_quarantine_bucket() else 'sentriq-hse-evidence' end) then
      raise exception 'evidence_object_still_present' using errcode = '22023'; end if;
    insert into hse.evidence_cleanup_log(tenant_id, evidence_id, storage_key, action) values (r.tenant_id, r.id, r.storage_key, 'storage_deleted');
    insert into audit.events(tenant_id, actor_user_id, actor_kind, initiator_user_id, request_id, scope_kind, action_key, record_type, record_id, summary)
    values (r.tenant_id, null, 'system_worker', r.uploaded_by, r.client_request_id::text, 'tenant', 'hse.evidence.object_deleted', 'hse.evidence_files', r.id, jsonb_build_object('storage_key', r.storage_key, 'by', 'worker'));
    v_n := v_n + 1;
  end loop;
  return v_n;
end $f$;
revoke all on function api.evidence_worker_cleanup_done(uuid[]) from public, anon, authenticated, service_role;
grant execute on function api.evidence_worker_cleanup_done(uuid[]) to sentriq_evidence_worker;

-- 085 (HSE M05): cleanup and quarantine worker path (the legacy functions are retired in 084). Local only, not applied. Needs 084.
-- Retention policy (Mohamed decision 34725010 relayed by Main; the relay is the source, this line is not an approval):
--   Pending: 24 h (private.evidence_pending_ttl, from 068). A pending file older than that is rejected (audit row hse.evidence.expired).
--   Temporary, orphaned or rejected (never confirmed, not infected): the stored object is deleted 7 days after the file was rejected
--     (expired pending: 24 h after creation; type_rejected: the scan time). private.evidence_rejected_retention() = 7 days.
--   Infected: moved at once by the worker to the private bucket sentriq-hse-quarantine (no policy for any user role, so no user can read it),
--     then deleted 30 days after the infected scan result. private.evidence_infected_retention() = 30 days.
--   A confirmed or superseded file that is not infected is never deleted. Rows are never deleted at all.
--   An orphan object (a Storage object with no row) cannot occur: the upload policy needs the row and rows are never deleted.
-- Quarantine = a separate private Storage bucket (not a flag, not a path). The row stays, status rejected.
-- The worker moves or deletes Storage objects only for ids returned by the worker functions, then reports them with the matching _done function.
-- A _done function checks the Storage state itself (object gone from the old place; for a quarantine move the object may be missing and is then logged as object_missing) and the same predicate (all or nothing).
-- dry_run (default true) changes nothing. Roll back with supabase/rollbacks/202611250085_hse_evidence_cleanup_worker.rollback.sql.

create or replace function private.evidence_rejected_retention() returns interval language sql immutable set search_path = '' as $f$ select interval '7 days' $f$;
create or replace function private.evidence_infected_retention() returns interval language sql immutable set search_path = '' as $f$ select interval '30 days' $f$;
create or replace function private.evidence_quarantine_bucket() returns text language sql immutable set search_path = '' as $f$ select 'sentriq-hse-quarantine'::text $f$;

-- The quarantine bucket: private, and storage.objects has no policy that mentions it, so users cannot read, list, write or delete in it.
do $b$ begin
  if to_regclass('storage.buckets') is not null then
    insert into storage.buckets(id, name, public) values ('sentriq-hse-quarantine', 'sentriq-hse-quarantine', false) on conflict (id) do nothing;
  end if;
end $b$;

create table if not exists hse.evidence_cleanup_log (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null,
  evidence_id uuid not null references hse.evidence_files(id) on delete restrict,
  storage_key text not null,
  action text not null check (action in ('expired_rejected', 'quarantined', 'storage_deleted')),
  done_at timestamptz not null default now(),
  done_by text not null default session_user,
  note text,
  unique (evidence_id, action)
);
alter table hse.evidence_cleanup_log enable row level security;
alter table hse.evidence_cleanup_log force row level security;
revoke all on hse.evidence_cleanup_log from public, anon, authenticated, service_role;

create or replace function private.evidence_is_infected(e hse.evidence_files) returns boolean language sql stable set search_path = '' as $f$
  select exists (select 1 from hse.evidence_scan_results r where r.evidence_id = e.id and r.state = 'infected')
$f$;
revoke all on function private.evidence_is_infected(hse.evidence_files) from public, anon, authenticated;

-- Infected and not yet moved to quarantine.
create or replace function private.evidence_quarantine_due(e hse.evidence_files) returns boolean language sql stable set search_path = '' as $f$
  select private.evidence_is_infected(e) and not exists (select 1 from hse.evidence_cleanup_log l where l.evidence_id = e.id and l.action in ('quarantined', 'storage_deleted'))
$f$;
revoke all on function private.evidence_quarantine_due(hse.evidence_files) from public, anon, authenticated;

-- Infected, in quarantine, 30 days after the infected result, object not yet deleted.
create or replace function private.evidence_infected_deletable(e hse.evidence_files) returns boolean language sql stable set search_path = '' as $f$
  select private.evidence_is_infected(e)
     and exists (select 1 from hse.evidence_cleanup_log l where l.evidence_id = e.id and l.action = 'quarantined')
     and not exists (select 1 from hse.evidence_cleanup_log l where l.evidence_id = e.id and l.action = 'storage_deleted')
     and (select min(r.scanned_at) from hse.evidence_scan_results r where r.evidence_id = e.id and r.state = 'infected') <= now() - private.evidence_infected_retention()
$f$;
revoke all on function private.evidence_infected_deletable(hse.evidence_files) from public, anon, authenticated;

-- Rejected, never confirmed, not infected: the object may be deleted 7 days after the rejection.
create or replace function private.evidence_object_deletable(e hse.evidence_files) returns boolean language sql stable set search_path = '' as $f$
  select e.status = 'rejected' and e.confirmed_at is null and e.superseded_by is null and not private.evidence_is_infected(e)
     and coalesce((select r.scanned_at from hse.evidence_scan_results r where r.evidence_id = e.id and r.state = 'type_rejected'), e.created_at + private.evidence_pending_ttl())
         <= now() - private.evidence_rejected_retention()
     and not exists (select 1 from hse.evidence_cleanup_log l where l.evidence_id = e.id and l.action = 'storage_deleted')
$f$;
revoke all on function private.evidence_object_deletable(hse.evidence_files) from public, anon, authenticated;

-- Quarantine step 1: the infected files whose object is still to be moved. Read only.
create or replace function api.evidence_worker_quarantine(p_limit integer default 200) returns jsonb
language sql security definer stable set search_path = '' as $f$
  select coalesce(jsonb_agg(q.x order by q.created), '[]'::jsonb) from (
    select e.created_at as created, jsonb_build_object('evidenceId', e.id, 'fromBucket', 'sentriq-hse-evidence', 'toBucket', private.evidence_quarantine_bucket(), 'storageKey', e.storage_key, 'createdAt', e.created_at,
      'infectedAt', (select min(r.scanned_at) from hse.evidence_scan_results r where r.evidence_id = e.id and r.state = 'infected')) as x
      from hse.evidence_files e where private.evidence_quarantine_due(e) order by e.created_at limit least(greatest(coalesce(p_limit, 200), 1), 1000)) q
$f$;
revoke all on function api.evidence_worker_quarantine(integer) from public, anon, authenticated, service_role;
grant execute on function api.evidence_worker_quarantine(integer) to sentriq_evidence_worker;

-- Quarantine step 2: the worker reports the move. The DB checks Storage: gone from the user bucket (an object in quarantine is logged too; none is logged as object_missing). All or nothing.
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
    insert into audit.events(tenant_id, actor_user_id, scope_kind, action_key, record_type, record_id, summary)
    values (r.tenant_id, null, 'tenant', 'hse.evidence.quarantined', 'hse.evidence_files', r.id, jsonb_build_object('storage_key', r.storage_key, 'by', 'worker', 'objectFound', v_found));
    v_n := v_n + 1;
  end loop;
  return v_n;
end $f$;
revoke all on function api.evidence_worker_quarantine_done(uuid[]) from public, anon, authenticated, service_role;
grant execute on function api.evidence_worker_quarantine_done(uuid[]) to sentriq_evidence_worker;

create or replace function api.evidence_worker_cleanup(p_dry_run boolean default true, p_limit integer default 200) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare r hse.evidence_files; v_lim int := least(greatest(coalesce(p_limit, 200), 1), 1000); v_exp int := 0; v_keys text[] := '{}'; v_ids uuid[] := '{}'; v_qkeys text[] := '{}'; v_qids uuid[] := '{}';
begin
  for r in select * from hse.evidence_files e where e.status = 'pending' and e.created_at <= now() - private.evidence_pending_ttl() order by e.created_at limit v_lim for update loop
    v_exp := v_exp + 1;
    if not coalesce(p_dry_run, true) then
      update hse.evidence_files set status = 'rejected' where id = r.id and status = 'pending';
      insert into hse.evidence_cleanup_log(tenant_id, evidence_id, storage_key, action) values (r.tenant_id, r.id, r.storage_key, 'expired_rejected') on conflict do nothing;
      insert into audit.events(tenant_id, actor_user_id, scope_kind, action_key, record_type, record_id, summary)
      values (r.tenant_id, null, 'tenant', 'hse.evidence.expired', 'hse.evidence_files', r.id, jsonb_build_object('storage_key', r.storage_key, 'by', 'worker'));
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
    insert into audit.events(tenant_id, actor_user_id, scope_kind, action_key, record_type, record_id, summary)
    values (r.tenant_id, null, 'tenant', 'hse.evidence.object_deleted', 'hse.evidence_files', r.id, jsonb_build_object('storage_key', r.storage_key, 'by', 'worker'));
    v_n := v_n + 1;
  end loop;
  return v_n;
end $f$;
revoke all on function api.evidence_worker_cleanup_done(uuid[]) from public, anon, authenticated, service_role;
grant execute on function api.evidence_worker_cleanup_done(uuid[]) to sentriq_evidence_worker;

-- The two legacy service_role functions of 068 were retired in 084.

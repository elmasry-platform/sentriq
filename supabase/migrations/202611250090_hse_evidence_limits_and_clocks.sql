-- 090 (HSE M05): evidence limits and retention clocks aligned with the owner rules. Local draft, not applied. Needs 089.
-- Owner rules (Mohamed 35164250, relayed by Main; the relay is the source, this line is not an approval):
--   (1) 20 files and 100 MiB (104,857,600 bytes) per inspection, counting inspection evidence, finding evidence, follow-up attachments and action attachments of the same inspection.
--   (2) Pending expires 24 h after the last server-confirmed upload activity (the intent, and a clean scan result that shows the object arrived).
--   (3) Rejected objects are deleted 7 days after the real rejection time; infected objects 30 days after the real quarantine time.
-- Changes:
--   * hse.evidence_files gets quota_inspection_id (the inspection a row counts against, set by the server for all four link types),
--     last_upload_activity_at (set at insert and when a clean scan result arrives) and rejected_at (set when the status becomes rejected).
--   * inspection_id keeps its old meaning (inspection and finding evidence only), so who can see what does not change (evidence_read_reviewer uses inspection_id).
--   * Count, expiry, confirm, worker scan list and cleanup read the new columns. Infected deletion reads cleanup_log.done_at of the quarantine row.
--   * Existing rows are backfilled in this file (see the backfill block). Each backfilled row writes one audit row (audit_row_change).
-- No change to iam.roles, role_permissions, permission keys, grants or Storage config. Roll back with supabase/rollbacks/202611250090_hse_evidence_limits_and_clocks.rollback.sql.

alter table hse.evidence_files add column if not exists quota_inspection_id uuid;
alter table hse.evidence_files add column if not exists last_upload_activity_at timestamptz;
alter table hse.evidence_files add column if not exists rejected_at timestamptz;

-- Backfill. Pending rows are not shifted (last activity = the later of created_at and the clean scan time). Rejected rows: the real time where a scan result
-- recorded it (type_rejected or the earliest infected result), else created_at + 24 h (the clock the old rule used); a discarded row has no recorded time, so it uses the same fallback.
update hse.evidence_files e set
  quota_inspection_id = case e.linked_record_type
    when 'inspection' then e.linked_record_id
    when 'finding' then (select f.inspection_id from hse.findings f where f.tenant_id = e.tenant_id and f.id = e.linked_record_id)
    when 'action' then (select a.inspection_id from hse.corrective_actions a where a.tenant_id = e.tenant_id and a.id = e.linked_record_id)
    when 'follow_up' then (select a.inspection_id from hse.follow_ups fu join hse.corrective_actions a on a.tenant_id = fu.tenant_id and a.id = fu.action_id where fu.tenant_id = e.tenant_id and fu.id = e.linked_record_id) end,
  last_upload_activity_at = greatest(e.created_at, coalesce((select max(r.scanned_at) from hse.evidence_scan_results r where r.evidence_id = e.id and r.state = 'clean'), e.created_at)),
  rejected_at = case when e.status = 'rejected' then coalesce(
      (select min(r.scanned_at) from hse.evidence_scan_results r where r.evidence_id = e.id and r.state in ('type_rejected', 'infected')),
      e.created_at + private.evidence_pending_ttl()) end
where e.last_upload_activity_at is null;
alter table hse.evidence_files alter column last_upload_activity_at set default now();
alter table hse.evidence_files alter column last_upload_activity_at set not null;
create index if not exists evidence_quota_idx on hse.evidence_files (tenant_id, quota_inspection_id) where quota_inspection_id is not null;

-- Server-set time columns. Insert: activity = now, rejected_at empty. Update: a status change to rejected stamps rejected_at; a first clean scan stamps the activity.
create or replace function private.evidence_stamp_times() returns trigger language plpgsql set search_path = '' as $f$
begin
  if tg_op = 'INSERT' then
    new.last_upload_activity_at := now();
    new.rejected_at := case when new.status = 'rejected' then now() end;
  else
    if new.status = 'rejected' and old.status is distinct from 'rejected' then new.rejected_at := now(); end if;
    if new.scan_state = 'clean' and old.scan_state is distinct from 'clean' then new.last_upload_activity_at := now(); end if;
  end if;
  return new;
end $f$;
drop trigger if exists b_evidence_stamp_times on hse.evidence_files;
create trigger b_evidence_stamp_times before insert or update of status, scan_state on hse.evidence_files for each row execute function private.evidence_stamp_times();

CREATE OR REPLACE FUNCTION private.evidence_intake_rules()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  v_name text; v_parts text[]; v_ext text; v_cls text[]; v_mime text; v_i int; v_ins uuid; v_q uuid; v_cnt int; v_bytes bigint; o hse.evidence_files;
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
  -- the inspection this row counts against: all four link types (action and follow-up through the action's inspection)
  v_q := case new.linked_record_type
    when 'inspection' then new.linked_record_id
    when 'finding' then v_ins
    when 'action' then (select a.inspection_id from hse.corrective_actions a where a.tenant_id = new.tenant_id and a.id = new.linked_record_id)
    when 'follow_up' then (select a.inspection_id from hse.follow_ups fu join hse.corrective_actions a on a.tenant_id = fu.tenant_id and a.id = fu.action_id where fu.tenant_id = new.tenant_id and fu.id = new.linked_record_id) end;
  new.quota_inspection_id := v_q;
  if v_q is not null then
    -- The inspection row is share-locked (FOR KEY SHARE): a delete of the inspection (a schedule cancel) waits for this insert and then sees the evidence,
    -- and an insert after such a delete finds no row. Evidence has no foreign key to the inspection, so this lock is the only protection.
    perform 1 from hse.inspections ins where ins.tenant_id = new.tenant_id and ins.id = v_q for key share;
    if not found then raise exception 'evidence_target_missing' using errcode = '22023'; end if;
    perform pg_advisory_xact_lock(hashtextextended('evidence:' || v_q::text, 0));
    select count(*), coalesce(sum(e.size_bytes), 0) into v_cnt, v_bytes from hse.evidence_files e
     where e.tenant_id = new.tenant_id and e.quota_inspection_id = v_q and e.superseded_by is null and e.id is distinct from new.supersedes
       and (e.status = 'confirmed' or (e.status = 'pending' and e.last_upload_activity_at > now() - private.evidence_pending_ttl()));
    if v_cnt + 1 > private.evidence_max_files() then raise exception 'evidence_inspection_full' using errcode = '22023'; end if;
    if v_bytes + new.size_bytes > private.evidence_inspection_max_bytes() then raise exception 'evidence_inspection_bytes_exceeded' using errcode = '22023'; end if;
  end if;
  return new;
end $function$;
CREATE OR REPLACE FUNCTION api.evidence_usage(p_tenant_id uuid, p_linked_type text, p_linked_id uuid, p_supersedes uuid DEFAULT NULL::uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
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
    when 'finding' then (select f.inspection_id from hse.findings f where f.tenant_id = p_tenant_id and f.id = p_linked_id)
    when 'action' then (select a.inspection_id from hse.corrective_actions a where a.tenant_id = p_tenant_id and a.id = p_linked_id)
    when 'follow_up' then (select a.inspection_id from hse.follow_ups fu join hse.corrective_actions a on a.tenant_id = fu.tenant_id and a.id = fu.action_id where fu.tenant_id = p_tenant_id and fu.id = p_linked_id) end;
  if v_ins is null then
    return jsonb_build_object('inspectionId', null, 'count', 0, 'bytes', 0, 'maxFiles', null, 'maxBytes', null);
  end if;
  select count(*), coalesce(sum(e.size_bytes), 0) into v_cnt, v_bytes from hse.evidence_files e
   where e.tenant_id = p_tenant_id and e.quota_inspection_id = v_ins and e.superseded_by is null
     and not (e.id is not distinct from p_supersedes and e.status = 'confirmed' and e.linked_record_type = p_linked_type and e.linked_record_id = p_linked_id)
     and (e.status = 'confirmed' or (e.status = 'pending' and e.last_upload_activity_at > now() - private.evidence_pending_ttl()));
  return jsonb_build_object('inspectionId', v_ins, 'count', v_cnt, 'bytes', v_bytes,
    'maxFiles', private.evidence_max_files(), 'maxBytes', private.evidence_inspection_max_bytes());
end $function$;
CREATE OR REPLACE FUNCTION api.evidence_confirm(p_tenant_id uuid, p_evidence_id uuid, p_sha256 text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare e hse.evidence_files; o record; sr hse.evidence_scan_results; v_rows int;
begin
  if auth.uid() is null then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  select * into e from hse.evidence_files where id = p_evidence_id and tenant_id = p_tenant_id for update;
  if e.id is null or e.uploaded_by is distinct from auth.uid()
     or not private.can_access_hse(e.tenant_id, 'hse.evidence.upload', e.site_id, true, e.linked_record_type, e.linked_record_id) then
    raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  if e.status <> 'pending' then raise exception 'evidence_not_pending' using errcode = '22023'; end if;
  if p_sha256 is null or p_sha256 !~ '^[0-9a-f]{64}$' then raise exception 'evidence_hash_invalid' using errcode = '22023'; end if;
  if e.last_upload_activity_at <= now() - private.evidence_pending_ttl() then raise exception 'evidence_pending_expired' using errcode = '22023'; end if;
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
end $function$;
CREATE OR REPLACE FUNCTION api.evidence_cleanup_expired()
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r record; v_keys text[] := '{}';
begin
  for r in select e.id, e.tenant_id, e.storage_key from hse.evidence_files e
            where e.status = 'pending' and e.last_upload_activity_at <= now() - private.evidence_pending_ttl() order by e.created_at for update loop
    update hse.evidence_files set status = 'rejected' where id = r.id;
    v_keys := v_keys || r.storage_key;
    insert into audit.events(tenant_id, actor_user_id, scope_kind, action_key, record_type, record_id, summary)
    values (r.tenant_id, null, 'tenant', 'hse.evidence.expired', 'hse.evidence_files', r.id, jsonb_build_object('storage_key', r.storage_key));
  end loop;
  return jsonb_build_object('rejected', coalesce(array_length(v_keys, 1), 0), 'storageKeys', to_jsonb(v_keys));
end $function$;
CREATE OR REPLACE FUNCTION api.evidence_worker_cleanup(p_dry_run boolean DEFAULT true, p_limit integer DEFAULT 200)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare r hse.evidence_files; v_lim int := least(greatest(coalesce(p_limit, 200), 1), 1000); v_exp int := 0; v_keys text[] := '{}'; v_ids uuid[] := '{}'; v_qkeys text[] := '{}'; v_qids uuid[] := '{}';
begin
  for r in select * from hse.evidence_files e where e.status = 'pending' and e.last_upload_activity_at <= now() - private.evidence_pending_ttl() order by e.created_at limit v_lim for update loop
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
end $function$;
CREATE OR REPLACE FUNCTION api.evidence_worker_pending_scans(p_limit integer DEFAULT 50)
 RETURNS jsonb
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
  select coalesce(jsonb_agg(q.x order by q.created), '[]'::jsonb) from (
    select e.created_at as created, jsonb_build_object('evidenceId', e.id, 'tenantId', e.tenant_id, 'storageKey', e.storage_key, 'fileName', e.file_name,
           'mimeType', e.mime_type, 'sizeBytes', e.size_bytes, 'objectId', o.id, 'objectEtag', o.metadata ->> 'eTag', 'createdAt', e.created_at) as x
      from hse.evidence_files e
      join storage.objects o on o.bucket_id = 'sentriq-hse-evidence' and o.name = e.storage_key
     where e.status = 'pending' and e.last_upload_activity_at > now() - private.evidence_pending_ttl()
       and not exists (select 1 from hse.evidence_scan_results r where r.evidence_id = e.id)
     order by e.created_at limit least(greatest(coalesce(p_limit, 50), 1), 200)) q
$function$;
CREATE OR REPLACE FUNCTION private.evidence_object_deletable(e hse.evidence_files)
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SET search_path TO ''
AS $function$
  select e.status = 'rejected' and e.confirmed_at is null and e.superseded_by is null and not private.evidence_is_infected(e)
     and coalesce(e.rejected_at, e.last_upload_activity_at + private.evidence_pending_ttl())
         <= now() - private.evidence_rejected_retention()
     and not exists (select 1 from hse.evidence_cleanup_log l where l.evidence_id = e.id and l.action = 'storage_deleted')
$function$;
CREATE OR REPLACE FUNCTION private.evidence_infected_deletable(e hse.evidence_files)
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SET search_path TO ''
AS $function$
  select private.evidence_is_infected(e)
     and exists (select 1 from hse.evidence_cleanup_log l where l.evidence_id = e.id and l.action = 'quarantined')
     and not exists (select 1 from hse.evidence_cleanup_log l where l.evidence_id = e.id and l.action = 'storage_deleted')
     and (select max(l.done_at) from hse.evidence_cleanup_log l where l.evidence_id = e.id and l.action = 'quarantined') <= now() - private.evidence_infected_retention()
$function$;
CREATE OR REPLACE FUNCTION private.guard_evidence_final()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
begin
  if current_user in ('authenticated', 'anon') and old.status <> 'pending' then raise exception 'evidence_is_final' using errcode = '42501'; end if;
  if current_user in ('authenticated', 'anon') and (new.sha256 is distinct from old.sha256 or new.original_sha256 is distinct from old.original_sha256
     or new.detected_mime is distinct from old.detected_mime or new.scan_state is distinct from old.scan_state or new.confirmed_at is distinct from old.confirmed_at
     or new.supersedes is distinct from old.supersedes or new.superseded_by is distinct from old.superseded_by or new.original_name is distinct from old.original_name
     or new.scan_sha256 is distinct from old.scan_sha256 or new.scan_detected_mime is distinct from old.scan_detected_mime
     or new.inspection_id is distinct from old.inspection_id or new.quota_inspection_id is distinct from old.quota_inspection_id
     or new.last_upload_activity_at is distinct from old.last_upload_activity_at or new.rejected_at is distinct from old.rejected_at or new.client_request_id is distinct from old.client_request_id) then
    raise exception 'evidence_report_fields_are_set_by_the_service' using errcode = '42501'; end if;
  return new;
end $function$;

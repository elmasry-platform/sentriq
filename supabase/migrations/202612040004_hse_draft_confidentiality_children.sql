-- 202612040004 hse_draft_confidentiality_children (P0 follow-up to 202612040003).
-- Independent review found Draft inspection data still reachable through paths the 202612040003 policies do not cover:
--  A) api.evidence_get_download is SECURITY DEFINER: it reads hse.evidence_files as the function owner and authorizes only with hse.evidence.read/upload or reviewer visibility, so a
--     site-level evidence reader/uploader obtained the storage key of another inspector's Draft evidence. It now also requires the Draft boundary (same error as any unauthorized caller).
--  B) hse.evidence_files.inspection_id is stamped only for linked types 'inspection' and 'finding' (private.evidence_intake_rules); evidence linked to an 'action' or 'follow_up' carries NULL, and
--     private.draft_inspection_readable(NULL) is true, so that evidence bypassed the 202612040003 policy. The evidence policy now resolves the parent inspection from the real relationships
--     (finding -> inspection, action -> inspection, follow_up -> action -> inspection, all tenant-scoped) in addition to inspection_id and quota_inspection_id, and fails closed when the link cannot be resolved.
--  C) hse.corrective_actions, hse.action_updates and hse.follow_ups are read with hse.actions.read keys only. hse.corrective_actions.inspection_id is NOT NULL and tenant-bound by foreign key, so every Action
--     has a parent inspection; action_updates and follow_ups reach it through action_id. Restrictive select policies apply the same boundary: another person's Draft hides its Actions, updates and follow-ups.
--  D) Two other SECURITY DEFINER routines returned Draft-derived metadata without the boundary: api.evidence_usage (file count / bytes of the inspection's evidence) and private.sync_finding_questions (the
--     question ids that have findings on an inspection). Both now require the boundary.
-- Business effect to confirm with the owner: an Action (and its updates/follow-ups/evidence) on an inspection that is STILL a Draft is visible only to the inspector, assignees and the Company Superadmin
--   (not to the action owner or to hse.actions.* holders) until the inspection leaves Draft. No new permission is introduced and nobody gets more access than before.
-- Left unchanged on purpose: api.inspection_review_decide (a holder of the generic review key gets distinct error codes for a Draft: existence/status/revision oracle, no content), api.evidence_create_intent
--   (writes to another person's Draft are an integrity question, not confidentiality), api.platform_read_company (audited platform read, unchanged), evidence_get_pending/status (own uploads only).
-- Policies are restrictive and select-only, so they can only remove rows. New functions: SECURITY DEFINER, empty search_path, EXECUTE for authenticated only, fail closed.
-- Rollback: supabase/rollbacks/202612040004_hse_draft_confidentiality_children.rollback.sql (restores the 202612040003 evidence policy and the exact previous function bodies; run BEFORE the 202612040003 rollback).

create or replace function private.action_draft_readable(p_tenant_id uuid, p_action_id uuid)
returns boolean language sql stable security definer set search_path = '' as $f$
  select coalesce((select private.draft_inspection_readable(a.tenant_id, a.inspection_id) from hse.corrective_actions a where a.tenant_id = p_tenant_id and a.id = p_action_id), false)
$f$;
revoke all on function private.action_draft_readable(uuid, uuid) from public, anon, service_role;
grant execute on function private.action_draft_readable(uuid, uuid) to authenticated;

create or replace function private.evidence_draft_readable(p_tenant_id uuid, p_linked_type text, p_linked_id uuid, p_inspection_id uuid, p_quota_inspection_id uuid)
returns boolean language sql stable security definer set search_path = '' as $f$
  select private.draft_inspection_readable(p_tenant_id, p_inspection_id)
     and private.draft_inspection_readable(p_tenant_id, p_quota_inspection_id)
     and case p_linked_type
           when 'inspection' then private.draft_inspection_readable(p_tenant_id, p_linked_id)
           when 'finding' then coalesce((select private.draft_inspection_readable(f.tenant_id, f.inspection_id) from hse.findings f where f.tenant_id = p_tenant_id and f.id = p_linked_id), false)
           when 'action' then private.action_draft_readable(p_tenant_id, p_linked_id)
           when 'follow_up' then private.action_draft_readable(p_tenant_id, (select fu.action_id from hse.follow_ups fu where fu.tenant_id = p_tenant_id and fu.id = p_linked_id))
           else true end
$f$;
revoke all on function private.evidence_draft_readable(uuid, text, uuid, uuid, uuid) from public, anon, service_role;
grant execute on function private.evidence_draft_readable(uuid, text, uuid, uuid, uuid) to authenticated;

drop policy if exists evidence_files_draft_confidentiality on hse.evidence_files;
create policy evidence_files_draft_confidentiality on hse.evidence_files as restrictive for select to authenticated
  using (private.evidence_draft_readable(tenant_id, linked_record_type, linked_record_id, inspection_id, quota_inspection_id));

drop policy if exists corrective_actions_draft_confidentiality on hse.corrective_actions;
create policy corrective_actions_draft_confidentiality on hse.corrective_actions as restrictive for select to authenticated
  using (private.draft_inspection_readable(tenant_id, inspection_id));

drop policy if exists action_updates_draft_confidentiality on hse.action_updates;
create policy action_updates_draft_confidentiality on hse.action_updates as restrictive for select to authenticated
  using (private.action_draft_readable(tenant_id, action_id));

drop policy if exists follow_ups_draft_confidentiality on hse.follow_ups;
create policy follow_ups_draft_confidentiality on hse.follow_ups as restrictive for select to authenticated
  using (private.action_draft_readable(tenant_id, action_id));

-- SECURITY DEFINER routines that bypass table RLS (bodies are the current ones plus the marked boundary check; ACLs are kept by create or replace).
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
      or private.can_access_hse(e.tenant_id, 'hse.evidence.upload', e.site_id, false, e.linked_record_type, e.linked_record_id)
      or private.evidence_review_visible(e.tenant_id, e.site_id, e.inspection_id, e.status, e.scan_state, e.superseded_by))
      or not private.evidence_draft_readable(e.tenant_id, e.linked_record_type, e.linked_record_id, e.inspection_id, e.quota_inspection_id) then
    raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  if e.status <> 'confirmed' or e.scan_state = 'infected' or (e.scan_state = 'not_scanned' and not private.evidence_allow_unscanned()) then
    raise exception 'evidence_not_available' using errcode = '22023'; end if;
  insert into audit.events(tenant_id, actor_user_id, scope_kind, action_key, record_type, record_id, summary)
  values (e.tenant_id, auth.uid(), 'tenant', 'hse.evidence.download_requested', 'hse.evidence_files', e.id, jsonb_build_object('storage_key', e.storage_key));
  return jsonb_build_object('evidenceId', e.id, 'storageKey', e.storage_key, 'fileName', e.file_name, 'mimeType', e.mime_type, 'sizeBytes', e.size_bytes,
    'sha256', e.sha256, 'supersededBy', e.superseded_by, 'expiresInSeconds', 600, 'disposition', 'attachment');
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
  -- 202612040004: the quota counters describe the evidence of the inspection; another person's Draft is not readable, so its counters are not either
  if v_ins is not null and not private.draft_inspection_readable(p_tenant_id, v_ins) then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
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

CREATE OR REPLACE FUNCTION private.sync_finding_questions(p_tenant uuid, p_inspection uuid)
 RETURNS text[]
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
  select coalesce(array_agg(distinct f.question_id), '{}') from hse.findings f
   where f.tenant_id = p_tenant and f.inspection_id = p_inspection and f.question_id is not null
     and auth.uid() is not null and private.current_membership_id(p_tenant) is not null
     and private.draft_inspection_readable(p_tenant, p_inspection)
$function$;

-- 202612040003 hse_draft_inspection_visibility_rls (P0, confidentiality).
-- Problem: hse.inspections.inspections_read (migration 001) has no status predicate. Any caller holding site-scoped hse.inspections.read (the seeded
--   inspector role does), or the reviewer-stage key (current_stage is NULL for a Draft, so 'hse.inspections.review.'||coalesce(current_stage,'reviewer_1')
--   resolves to reviewer_1), reads other people's Draft rows, including the answers column that api.v_inspections exposes and drafts generated ahead of time
--   by schedules (private.schedule_generate, up to 30 days). Findings (written while the inspection is still a draft, see private.sync_apply_findings) and evidence
--   (hse.evidence_files, and Storage objects through the sentriq_evidence_read policy) of a Draft were readable through their own direct can_access_hse branches.
--   hse.inspection_evaluations, hse.inspection_history and hse.inspection_review_stages read through "exists (select 1 from hse.inspections ...)" under the caller's
--   RLS, so they inherit the boundary below without a change.
-- Fix (additive, no existing policy is changed or dropped): three RESTRICTIVE select policies. A restrictive policy is ANDed with the existing permissive policies and
--   with the existing restrictive platform_company_read_audit_boundary, so it can only remove rows, never add access.
--   A Draft is visible only to: (1) the tenant's active company_superadmin (private.can_manage_tenant), (2) the row's own inspector (active membership),
--   (3) a member with an ACTIVE iam.task_assignments row of task_kind 'inspection' for that exact inspection id. A 'review' (or any other kind) assignment,
--   a site-scoped read grant, a reviewer-stage key and a tenant-wide read grant do NOT open a Draft. Rows whose status is not 'draft' keep the existing rules.
--   NULL status is treated as draft (fail closed); the column is NOT NULL with a CHECK today.
-- Not changed: no new permission key, no role/permission data, no iam change, no change to Platform Owner/Sub-owner rules (the platform restrictive boundary still applies
--   and this migration cannot add access). Delegated Company Admins and HSE managers get NO new Draft access: the authorization model has no
--   explicit "see others' drafts" permission, so the safe default (deny) applies. Decision needed from the owner if that access is wanted (not decided here).
-- Why one SECURITY DEFINER helper exists: findings/evidence must tell "this inspection is a Draft I may not see" from "no such inspection". Under the caller's RLS both
--   look like zero rows, which would fail open. The helper reads the inspection row as its owner (the same dependency private.inspection_occurrence_cancelled (092) and the
--   other definer helpers already have on the migration owner bypassing RLS) and FAILS CLOSED: an unreadable or missing inspection answers false. It is never called by the
--   hse.inspections policy, so there is no policy recursion. The parent policy uses only the INVOKER predicate, which never reads hse.inspections.
-- Role: the migration runner. Rollback: supabase/rollbacks/202612040003_hse_draft_inspection_visibility_rls.rollback.sql (drops the 3 policies, then the 2 functions).

-- Predicate. INVOKER on purpose: it reads only iam.task_assignments (own rows are readable by the caller through task_assignments_read) and calls the existing definer
-- helpers private.can_manage_tenant / private.current_membership_id. It never reads hse.inspections, so it cannot recurse into the policy that calls it.
create or replace function private.can_view_draft_inspection(p_tenant_id uuid, p_inspection_id uuid, p_inspector_membership_id uuid)
returns boolean language sql stable security invoker set search_path = '' as $f$
  select auth.uid() is not null and p_tenant_id is not null and (
       private.can_manage_tenant(p_tenant_id)
    or (p_inspector_membership_id is not null and p_inspector_membership_id = private.current_membership_id(p_tenant_id))
    or exists (select 1 from iam.task_assignments ta
                where ta.tenant_id = p_tenant_id and ta.task_kind = 'inspection' and ta.task_id = p_inspection_id and ta.active
                  and ta.membership_id = private.current_membership_id(p_tenant_id)))
$f$;
revoke all on function private.can_view_draft_inspection(uuid, uuid, uuid) from public, anon, service_role;
grant execute on function private.can_view_draft_inspection(uuid, uuid, uuid) to authenticated;

-- Child-table helper. true when there is no inspection link, or the inspection is not a draft, or the caller may view that draft. false when the inspection cannot be read
-- (fail closed). SECURITY DEFINER with a fixed empty search_path, EXECUTE for authenticated only (policies run with the caller's privileges).
create or replace function private.draft_inspection_readable(p_tenant_id uuid, p_inspection_id uuid)
returns boolean language sql stable security definer set search_path = '' as $f$
  select case when p_inspection_id is null then true
    else coalesce((select coalesce(i.status, 'draft') <> 'draft' or private.can_view_draft_inspection(i.tenant_id, i.id, i.inspector_membership_id)
                     from hse.inspections i where i.tenant_id = p_tenant_id and i.id = p_inspection_id), false) end
$f$;
revoke all on function private.draft_inspection_readable(uuid, uuid) from public, anon, service_role;
grant execute on function private.draft_inspection_readable(uuid, uuid) to authenticated;

-- Parent table. Same pattern as platform_company_read_audit_boundary (025): restrictive, for select, to authenticated.
drop policy if exists inspections_draft_confidentiality on hse.inspections;
create policy inspections_draft_confidentiality on hse.inspections as restrictive for select to authenticated
  using (coalesce(status, 'draft') <> 'draft' or private.can_view_draft_inspection(tenant_id, id, inspector_membership_id));

-- Findings of a draft inspection (hse.findings.inspection_id is NOT NULL and tenant-bound by foreign key).
drop policy if exists findings_draft_confidentiality on hse.findings;
create policy findings_draft_confidentiality on hse.findings as restrictive for select to authenticated
  using (private.draft_inspection_readable(tenant_id, inspection_id));

-- Evidence linked (directly or through a finding/action/follow-up) to a draft inspection. hse.evidence_files.inspection_id is stamped by the BEFORE INSERT trigger
-- private.evidence_intake_rules, not by the caller. The Storage read policy sentriq_evidence_read reads hse.evidence_files under the caller's RLS, so it inherits this.
drop policy if exists evidence_files_draft_confidentiality on hse.evidence_files;
create policy evidence_files_draft_confidentiality on hse.evidence_files as restrictive for select to authenticated
  using (private.draft_inspection_readable(tenant_id, inspection_id));

-- 070 (HSE M04 gaps): review queue view, flagged question ids and photo refs in views, findings read for reviewers.
-- Views and one read policy only. No table change, no iam change, no new permission key.

-- 1. Review queue. The template title comes from a small definer helper, because a reviewer cannot read form_templates directly.
create or replace function private.template_title(p_tenant_id uuid, p_template_id uuid) returns jsonb
language sql stable security definer set search_path = '' as $f$
  select t.title from hse.form_templates t where t.tenant_id = p_tenant_id and t.id = p_template_id
$f$;
revoke all on function private.template_title(uuid, uuid) from public;
grant execute on function private.template_title(uuid, uuid) to authenticated;

-- Review queue: submitted and in_review inspections the caller may see (inspections RLS applies).
create or replace view api.v_review_queue with (security_invoker = true) as
select i.id,
       i.tenant_id as "workspaceId",
       i.site_id as "siteId",
       i.template_id as "templateId",
       private.template_title(i.tenant_id, i.template_id) as "templateTitle",
       i.title,
       i.status,
       i.current_stage as "currentStage",
       i.inspector_membership_id as "inspectorMembershipId",
       i.revision,
       i.submitted_at as "submittedAt",
       floor(extract(epoch from (now() - i.submitted_at)) / 3600)::integer as "waitingHours",
       (private.can_access_hse(i.tenant_id, 'hse.inspections.review', i.site_id, false, 'review', i.id)
        or private.can_access_hse(i.tenant_id, 'hse.inspections.review.' || i.current_stage, i.site_id, false, 'review', i.id)) as "assignedToMe"
  from hse.inspections i
 where i.status in ('submitted', 'in_review');
grant select on api.v_review_queue to authenticated;

-- 2a. Reviews view gets the flagged question ids (new column at the end).
create or replace view api.v_inspection_reviews with (security_invoker = true) as
select id,
       tenant_id as "workspaceId",
       inspection_id as "inspectionId",
       stage,
       decision,
       actor_user_id as "actorId",
       reason,
       revision,
       created_at as at,
       flagged_question_ids as "flaggedQuestionIds"
  from hse.inspection_reviews;

-- 2b. Findings view gets the photo refs (new column at the end).
create or replace view api.v_findings with (security_invoker = true) as
select id,
       tenant_id as "workspaceId",
       site_id as "siteId",
       inspection_id as "inspectionId",
       question_id as "questionId",
       title,
       description,
       priority,
       status,
       created_at as "createdAt",
       photo_refs as "photoRefs"
  from hse.findings;

-- 3. A reviewer with only the review key reads the findings of the inspections they can review.
drop policy if exists findings_read on hse.findings;
create policy findings_read on hse.findings for select to authenticated using (
  private.can_access_hse(tenant_id, 'hse.findings.read', site_id)
  or private.can_access_hse(tenant_id, 'hse.findings.manage', site_id)
  or (exists (
        select 1 from hse.inspections i
         where i.tenant_id = findings.tenant_id and i.id = findings.inspection_id
           and (private.can_access_hse(i.tenant_id, 'hse.inspections.review', i.site_id, false, 'review', i.id)
             or private.can_access_hse(i.tenant_id, 'hse.inspections.review.' || i.current_stage, i.site_id, false, 'review', i.id)))));

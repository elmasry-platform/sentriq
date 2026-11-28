-- Rollback of 070. Restores the 067 findings read policy and the previous views. No data is lost.
drop policy if exists findings_read on hse.findings;
create policy findings_read on hse.findings for select to authenticated using (
  private.can_access_hse(tenant_id, 'hse.findings.read', site_id)
  or private.can_access_hse(tenant_id, 'hse.findings.manage', site_id));
drop view if exists api.v_review_queue;
drop function if exists private.template_title(uuid, uuid);
drop view if exists api.v_findings;
create view api.v_findings with (security_invoker = true) as
select id, tenant_id as "workspaceId", site_id as "siteId", inspection_id as "inspectionId", question_id as "questionId",
       title, description, priority, status, created_at as "createdAt"
  from hse.findings;
drop view if exists api.v_inspection_reviews;
create view api.v_inspection_reviews with (security_invoker = true) as
select id, tenant_id as "workspaceId", inspection_id as "inspectionId", stage, decision, actor_user_id as "actorId",
       reason, revision, created_at as at
  from hse.inspection_reviews;
grant select on api.v_findings, api.v_inspection_reviews to authenticated;

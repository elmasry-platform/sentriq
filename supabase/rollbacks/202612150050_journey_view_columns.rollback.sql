-- rollback for 202612150050: the four views go back to the portal-era projections.
--
-- The columns are removed, and CREATE OR REPLACE VIEW cannot drop a column, so each view is
-- dropped and recreated with its previous definition. Grants on the views are reissued.
begin;

drop view if exists api.v_findings;
create view api.v_findings with (security_invoker = true) as
select f.id,
       f.tenant_id as "workspaceId",
       f.site_id as "siteId",
       f.inspection_id as "inspectionId",
       f.question_id as "questionId",
       f.title,
       f.description,
       f.priority,
       f.status,
       f.created_at as "createdAt",
       f.photo_refs as "photoRefs"
  from hse.findings f;

drop view if exists api.v_actions;
create view api.v_actions with (security_invoker = true) as
select a.id,
       a.tenant_id as "workspaceId",
       a.site_id as "siteId",
       a.finding_id as "findingId",
       a.inspection_id as "inspectionId",
       a.title,
       a.description,
       a.owner_membership_id as "ownerMembershipId",
       a.priority,
       a.status,
       a.response_due_at as "responseDueAt",
       a.plan_due_at as "planDueAt",
       a.closure_due_at as "closureDueAt",
       om.user_id as "ownerId",
       a.revision,
       a.created_at as "createdAt",
       a.updated_at as "updatedAt"
  from hse.corrective_actions a
  left join iam.memberships om on om.tenant_id = a.tenant_id and om.id = a.owner_membership_id;

drop view if exists api.v_inspections;
create view api.v_inspections with (security_invoker = true) as
select i.id,
       i.tenant_id as "workspaceId",
       i.site_id as "siteId",
       i.template_id as "templateId",
       v.version as "templateVersion",
       i.title,
       m.user_id as "inspectorId",
       i.inspector_membership_id as "inspectorMembershipId",
       i.status,
       i.current_stage as "currentStage",
       i.answers,
       i.revision,
       i.created_at as "createdAt",
       i.submitted_at as "submittedAt",
       i.updated_at as "updatedAt"
  from hse.inspections i
  join hse.form_versions v on v.tenant_id = i.tenant_id and v.id = i.form_version_id
  left join iam.memberships m on m.tenant_id = i.tenant_id and m.id = i.inspector_membership_id
 where not private.inspection_occurrence_cancelled(i.tenant_id, i.id);

drop view if exists api.v_forms;
create view api.v_forms with (security_invoker = true) as
select t.id,
       t.tenant_id as "workspaceId",
       t.title,
       t.category,
       t.status,
       t.revision,
       t.definition,
       t.owner_membership_id as "ownerMembershipId",
       t.updated_at as "updatedAt",
       t.languages,
       t.change_note as "changeNote",
       t.return_reason as "returnReason",
       t.submitted_by as "submittedBy",
       t.submitted_at as "submittedAt",
       t.last_edited_by as "lastEditedBy",
       t.review_due_date as "reviewDueDate",
       t.is_library as "isLibrary"
  from hse.form_templates t;

grant select on api.v_findings, api.v_actions, api.v_inspections, api.v_forms to authenticated;

commit;

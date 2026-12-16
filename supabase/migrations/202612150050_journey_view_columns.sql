-- api.v_findings, api.v_actions, api.v_inspections and api.v_forms are still the portal-era
-- projections: the journey screens cannot read the fields the journey tables already carry. This
-- appends the journey columns to the four views and adds siteName where the base table has a site.
--
-- Nothing else changes: every existing column keeps its name, order and meaning, every row filter
-- stays exactly as it was (including the cancelled-occurrence exclusion on api.v_inspections), and
-- no view gains or loses a row. New columns are appended, which is what CREATE OR REPLACE VIEW
-- allows.
begin;

create or replace view api.v_findings with (security_invoker = true) as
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
       f.photo_refs as "photoRefs",
       f.code,
       f.title_ar as "titleAr",
       f.severity,
       f.owner_id as "ownerId",
       f.owner_name as "ownerName",
       f.raised_date as "raisedDate",
       f.due_date as "dueDate",
       f.closed_date as "closedDate",
       f.source_inspection_code as "sourceInspectionCode",
       f.source_form_revision as "sourceFormRevision",
       f.source_section_en as "sourceSectionEn",
       f.source_section_ar as "sourceSectionAr",
       f.source_question_en as "sourceQuestionEn",
       f.source_question_ar as "sourceQuestionAr",
       f.source_answer as "sourceAnswer",
       f.linked_action_ids as "linkedActionIds",
       f.facility_area as "facilityArea",
       f.facility_area_ar as "facilityAreaAr",
       s.name as "siteName"
  from hse.findings f
  left join core.sites s on s.tenant_id = f.tenant_id and s.id = f.site_id;

create or replace view api.v_actions with (security_invoker = true) as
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
       a.updated_at as "updatedAt",
       a.code,
       a.title_ar as "titleAr",
       a.scope_description_ar as "scopeDescriptionAr",
       a.assignee_id as "assigneeId",
       a.assignee_name as "assigneeName",
       a.reviewer_id as "reviewerId",
       a.reviewer_name as "reviewerName",
       a.created_date as "createdDate",
       a.response_due_date as "responseDueDate",
       a.due_date as "dueDate",
       a.closed_date as "closedDate",
       a.last_return_reason as "lastReturnReason",
       a.source_finding_code as "sourceFindingCode",
       a.source_inspection_code as "sourceInspectionCode",
       a.facility_area as "facilityArea",
       s.name as "siteName"
  from hse.corrective_actions a
  left join iam.memberships om on om.tenant_id = a.tenant_id and om.id = a.owner_membership_id
  left join core.sites s on s.tenant_id = a.tenant_id and s.id = a.site_id;

create or replace view api.v_inspections with (security_invoker = true) as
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
       i.updated_at as "updatedAt",
       i.code,
       i.form_code as "formCode",
       i.form_title_en as "formTitleEn",
       i.form_title_ar as "formTitleAr",
       i.form_revision as "formRevision",
       i.facility_area as "facilityArea",
       i.inspector_name as "inspectorName",
       i.title_ar as "titleAr",
       i.in_current_cohort as "inCurrentCohort",
       i.scheduled_date as "scheduledDate",
       i.completed_date as "completedDate",
       i.responses,
       s.name as "siteName"
  from hse.inspections i
  join hse.form_versions v on v.tenant_id = i.tenant_id and v.id = i.form_version_id
  left join iam.memberships m on m.tenant_id = i.tenant_id and m.id = i.inspector_membership_id
  left join core.sites s on s.tenant_id = i.tenant_id and s.id = i.site_id
 where not private.inspection_occurrence_cancelled(i.tenant_id, i.id);

create or replace view api.v_forms with (security_invoker = true) as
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
       t.is_library as "isLibrary",
       t.code,
       t.source_template_id as "sourceTemplateId",
       t.summary_en as "summaryEn",
       t.summary_ar as "summaryAr",
       t.owner_name as "ownerName"
  from hse.form_templates t;

commit;

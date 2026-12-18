-- The inspection detail screen never showed the findings the inspection derived.
--
-- hse.inspections.derived_finding_ids has been written by the submit path (202612150024) and read back by nobody:
-- api.v_inspections did not project it, so GET /v1/inspections/{id} carried no derivedFindingIds even though
-- GET /v1/inspections/{id}/findings answers the same rows. The column is projected here, with the view otherwise
-- unchanged, so the case file can link the findings its own submission created.
begin;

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
       s.name as "siteName",
       i.derived_finding_ids as "derivedFindingIds"
  from hse.inspections i
  join hse.form_versions v on v.tenant_id = i.tenant_id and v.id = i.form_version_id
  left join iam.memberships m on m.tenant_id = i.tenant_id and m.id = i.inspector_membership_id
  left join core.sites s on s.tenant_id = i.tenant_id and s.id = i.site_id
 where not private.inspection_occurrence_cancelled(i.tenant_id, i.id);

commit;

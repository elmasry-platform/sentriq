-- rollback of 092: old view text, then drop the helper.
create or replace view api.v_inspections as
SELECT i.id,
    i.tenant_id AS "workspaceId",
    i.site_id AS "siteId",
    i.template_id AS "templateId",
    v.version AS "templateVersion",
    i.title,
    m.user_id AS "inspectorId",
    i.inspector_membership_id AS "inspectorMembershipId",
    i.status,
    i.current_stage AS "currentStage",
    i.answers,
    i.revision,
    i.created_at AS "createdAt",
    i.submitted_at AS "submittedAt",
    i.updated_at AS "updatedAt"
   FROM hse.inspections i
     JOIN hse.form_versions v ON v.tenant_id = i.tenant_id AND v.id = i.form_version_id
     LEFT JOIN iam.memberships m ON m.tenant_id = i.tenant_id AND m.id = i.inspector_membership_id
  WHERE NOT (EXISTS ( SELECT 1
           FROM hse.inspection_occurrences o
          WHERE o.inspection_id = i.id AND o.cancelled));
alter view api.v_inspections set (security_invoker = true);
drop function if exists private.inspection_occurrence_cancelled(uuid,uuid);

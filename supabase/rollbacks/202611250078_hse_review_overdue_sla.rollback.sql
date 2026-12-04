-- Rollback of 078: drops and recreates api.v_review_queue with its 081 columns (create or replace cannot remove columns) and removes everything 078 added. Stage rows and SLA policies are dropped (their data is lost).
drop view if exists api.v_review_stages;
drop view if exists api.v_review_queue;
create view api.v_review_queue with (security_invoker = true) as
 SELECT id,
    tenant_id AS "workspaceId",
    site_id AS "siteId",
    template_id AS "templateId",
    private.template_title(tenant_id, template_id) AS "templateTitle",
    title,
    status,
    current_stage AS "currentStage",
    inspector_membership_id AS "inspectorMembershipId",
    revision,
    submitted_at AS "submittedAt",
    (floor((EXTRACT(epoch FROM (now() - submitted_at)) / (3600)::numeric)))::integer AS "waitingHours",
    (private.can_access_hse(tenant_id, 'hse.inspections.review'::text, site_id, false, 'review'::text, id) OR private.can_access_hse(tenant_id, ('hse.inspections.review.'::text || current_stage), site_id, false, 'review'::text, id)) AS "assignedToMe"
   FROM hse.inspections i
  WHERE (status = ANY (ARRAY['submitted'::text, 'in_review'::text]));
grant select on api.v_review_queue to authenticated;
drop function if exists api.review_sla_effective(uuid);
drop function if exists api.review_sla_policy_set(uuid, text, integer);
drop trigger if exists inspection_review_stage_track_078 on hse.inspections;
drop function if exists private.review_stage_track();
drop table if exists hse.inspection_review_stages;
drop table if exists hse.review_sla_policies;
drop function if exists private.guard_review_stage_write();
drop function if exists private.review_due_at(timestamptz, integer);
drop function if exists private.review_sla_hours(uuid, text);
drop function if exists private.review_sla_member(uuid);

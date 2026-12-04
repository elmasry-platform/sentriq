-- 092 (DRAFT, DE, not applied). Read gap: api.v_inspections hid a cancelled draft with a NOT EXISTS on hse.inspection_occurrences run as the CALLER (security_invoker).
-- The occurrences_read policy lets only a tenant superadmin or the SCHEDULE inspector read an occurrence, so an inspector who got the draft by inspection_reassign
-- could not see the cancelled flag and still saw the draft (measured: 04 reads 0 occurrence rows, sees the draft; superadmin sees none).
-- Fix: a definer helper answers only "is this inspection's occurrence cancelled" for a caller who has an active membership in that tenant; the view calls it.
-- View columns, grants and security_invoker stay as they are. No RLS policy change, no table change, no iam change. Rollback restores the old view text.
create or replace function private.inspection_occurrence_cancelled(p_tenant_id uuid, p_inspection_id uuid) returns boolean
language sql stable security definer set search_path = '' as $f$
  select private.current_membership_id(p_tenant_id) is not null
     and exists (select 1 from hse.inspection_occurrences o where o.tenant_id = p_tenant_id and o.inspection_id = p_inspection_id and o.cancelled)
$f$;
revoke all on function private.inspection_occurrence_cancelled(uuid,uuid) from public, anon, service_role;
grant execute on function private.inspection_occurrence_cancelled(uuid,uuid) to authenticated;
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
  WHERE NOT private.inspection_occurrence_cancelled(i.tenant_id, i.id);
alter view api.v_inspections set (security_invoker = true);

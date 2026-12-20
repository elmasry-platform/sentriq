-- 118: the platform console reads platform-plane audit events through a definer view.
--
-- api.v_audit_events is security_invoker, and 202611250025_iam_platform_read_boundary.sql makes audit.events
-- unreadable to a platform operator on purpose: a restrictive policy, `using(not private.is_platform_operator())`.
-- That boundary is right for tenant HSE audit rows and it is not touched here.
--
-- But it also hid the platform's own actions from the platform's own console. Measured on staging after a real
-- entry into E2E Company A: GET /v1/platform/audit answered 200 {"items":[]} for the platform_subowner, because the
-- console read the same view the boundary denies. The event existed; the operator could not select it back.
--
-- A suspension or a re-enable is audited by api.platform_company_status, which writes the reason to audit.events.note.
-- The tenant view never exposed note, so the console would have shown a status change with no reason. This surface
-- carries it.
--
-- This adds a second read surface that is narrower than the boundary is wide. It returns only rows whose action_key
-- starts with 'platform.', only to a caller private.is_platform_operator() accepts, and it is a view, so there is no
-- write path. audit.events keeps its restrictive policy exactly as it was: an operator still selects zero rows from
-- the tenant surface.
begin;

create or replace view api.v_platform_audit_events as
  select e.id, e.tenant_id as "workspaceId", e.actor_user_id as "actorId", e.action_key as action,
         e.record_type as "recordType", e.record_id as "recordId", e.summary, e.note, e.created_at as at
    from audit.events e
   where private.is_platform_operator()
     and e.action_key like 'platform.%';

comment on view api.v_platform_audit_events is
  'Platform-plane audit rows (action_key like platform.%) for the platform console. Deliberately a definer view: it reads past the tenant read boundary, and only for platform actions. Read-only by construction.';

grant select on api.v_platform_audit_events to authenticated;

commit;

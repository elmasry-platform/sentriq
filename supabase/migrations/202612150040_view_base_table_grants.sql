-- The two guarded views could not be read at all by a member.
--
-- api.v_platform_operators and api.v_engagement_notes are security_invoker views,
-- so the caller needs SELECT on what they read. authenticated had none on
-- iam.platform_operators or hse.engagement_supervisor_notes, so the view raised
-- permission denied instead of returning the rows RLS allows. Both tables force
-- RLS, so the grant exposes nothing to a caller the policies do not admit, and the
-- view's own guard stays as the second layer.
begin;

grant select on iam.platform_operators to authenticated;
grant select on hse.engagement_supervisor_notes to authenticated;

commit;

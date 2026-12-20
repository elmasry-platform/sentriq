-- Rollback of 202612200004: remove the assurance gate entirely. Privileged writes fall back to whatever
-- the individual RPCs check, which is the pre-migration behaviour.
drop trigger if exists privileged_write_requires_aal2 on iam.member_permission_decisions;
drop trigger if exists privileged_write_requires_aal2 on iam.membership_roles;
drop trigger if exists privileged_write_requires_aal2 on iam.superadmin_capability_limits;
drop trigger if exists privileged_write_requires_aal2 on iam.platform_permission_grants;
drop trigger if exists privileged_write_requires_aal2 on iam.platform_operators;
drop trigger if exists privileged_write_requires_aal2 on core.entitlement_grants;
drop trigger if exists privileged_invitation_insert_requires_aal2 on iam.invitations;
drop function if exists api.aal2_required();
drop function if exists private.privileged_write_requires_aal2();
drop function if exists private.platform_require_aal2(text);

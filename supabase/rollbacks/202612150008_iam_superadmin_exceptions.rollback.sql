-- rollback for 202612150008.
begin;
drop view if exists api.v_platform_invitations;
drop view if exists api.v_superadmin_exceptions;
drop trigger if exists platform_invitations_touch on iam.platform_invitations;
drop trigger if exists superadmin_exceptions_touch on iam.superadmin_exceptions;
drop table if exists iam.platform_invitations;
drop table if exists iam.superadmin_exceptions;
commit;

-- rollback for 202612150006.
begin;
drop view if exists api.v_company_invitations;
drop index if exists iam.invitations_tenant_expiry_idx;
drop index if exists iam.invitations_pending_unique;
alter table iam.invitations drop constraint if exists invitations_role_label_check;
alter table iam.invitations drop column if exists expires_date;
alter table iam.invitations drop column if exists site_scope;
alter table iam.invitations drop column if exists role_label;
commit;

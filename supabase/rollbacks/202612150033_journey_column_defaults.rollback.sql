-- rollback for 202612150033: remove the defaults and the tenant-filling trigger.
begin;
alter table hse.form_templates alter column code drop default;
alter table hse.inspections alter column code drop default;
alter table hse.findings alter column code drop default;
alter table hse.corrective_actions alter column code drop default;
alter table hse.findings alter column severity drop default;
alter table hse.findings alter column raised_date drop default;
alter table hse.corrective_actions alter column created_date drop default;
drop trigger if exists role_version_permissions_fill_tenant on iam.role_version_permissions;
drop function if exists private.fill_role_version_permission_tenant();
commit;

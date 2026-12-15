-- rollback for 202612150001. Drops the profile columns added above; the
-- backfilled values disappear with the columns.
begin;
drop index if exists core.tenants_superadmin_email_key;
drop index if exists core.tenants_code_key;
alter table core.tenants drop constraint if exists tenants_active_since_check;
alter table core.tenants drop constraint if exists tenants_code_shape_check;
alter table core.tenants drop constraint if exists tenants_status_check;
alter table core.tenants add constraint tenants_status_check
  check (status in ('active','suspended','closed'));
alter table core.tenants drop column if exists profile_complete;
alter table core.tenants drop column if exists primary_superadmin_email;
alter table core.tenants drop column if exists active_since;
alter table core.tenants drop column if exists timezone;
alter table core.tenants drop column if exists region_ar;
alter table core.tenants drop column if exists region;
alter table core.tenants drop column if exists industry_ar;
alter table core.tenants drop column if exists registration_number;
alter table core.tenants drop column if exists legal_name;
alter table core.tenants drop column if exists name_ar;
alter table core.tenants drop column if exists code;
commit;

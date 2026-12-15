-- rollback for 202612150002.
begin;
drop table if exists core.site_org_units;
drop index if exists core.org_units_tenant_code_key;
alter table core.org_units drop column if exists updated_at;
alter table core.org_units drop column if exists description_ar;
alter table core.org_units drop column if exists description;
alter table core.org_units drop column if exists name_ar;
alter table core.org_units drop column if exists code;
drop index if exists core.sites_tenant_code_key;
alter table core.sites drop constraint if exists sites_status_check;
alter table core.sites add constraint sites_status_check
  check (status in ('active','inactive'));
alter table core.sites drop column if exists updated_at;
alter table core.sites drop column if exists site_lead_name;
alter table core.sites drop column if exists location_ar;
alter table core.sites drop column if exists location;
alter table core.sites drop column if exists name_ar;
commit;

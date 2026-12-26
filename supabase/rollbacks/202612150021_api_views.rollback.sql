-- rollback for 202612150021.
begin;
drop view if exists api.v_company_entitlements;
drop view if exists api.v_company_access_rules;
drop view if exists api.v_engagement_notes;
drop view if exists api.v_engagements;
drop view if exists api.v_people;
drop view if exists api.v_org_units;
drop view if exists api.v_platform_operators;
drop view if exists api.v_platform_companies;
drop view if exists api.v_my_tenants;
drop view if exists api.v_sites;
create view api.v_sites with (security_invoker = true) as
select id, tenant_id as "workspaceId", name, code, city, status from core.sites;
grant select on api.v_sites to authenticated;
drop index if exists iam.platform_operators_email_key;
alter table iam.platform_operators drop column if exists last_action_ar;
alter table iam.platform_operators drop column if exists last_action_en;
alter table iam.platform_operators drop column if exists mfa_status;
alter table iam.platform_operators drop column if exists email;
alter table iam.platform_operators drop column if exists name_ar;
alter table iam.platform_operators drop column if exists name;
commit;

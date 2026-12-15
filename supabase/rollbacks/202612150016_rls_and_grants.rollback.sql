-- rollback for 202612150016.
begin;
drop policy if exists platform_invitations_select on iam.platform_invitations;
drop policy if exists superadmin_exceptions_select on iam.superadmin_exceptions;
drop policy if exists public_form_templates_select on hse.public_form_templates;
drop policy if exists company_access_rules_select on iam.company_access_rules;
drop policy if exists site_org_units_select on core.site_org_units;
commit;

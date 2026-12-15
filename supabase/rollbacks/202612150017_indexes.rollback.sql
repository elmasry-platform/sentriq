-- rollback for 202612150017.
begin;
drop index if exists iam.invitations_tenant_email_idx;
drop index if exists core.tenant_entitlements_tenant_module_idx;
drop index if exists core.site_org_units_site_idx;
drop index if exists hse.corrective_actions_due_idx;
drop index if exists hse.corrective_actions_finding_idx;
drop index if exists hse.findings_due_idx;
drop index if exists hse.findings_inspection_idx;
drop index if exists hse.inspections_site_date_idx;
drop index if exists hse.inspections_form_idx;
drop index if exists hse.form_templates_tenant_status_idx;
drop index if exists hse.person_engagements_person_idx;
drop index if exists hse.person_engagements_tenant_type_idx;
drop index if exists hse.people_primary_site_idx;
drop index if exists hse.people_tenant_status_idx;
commit;

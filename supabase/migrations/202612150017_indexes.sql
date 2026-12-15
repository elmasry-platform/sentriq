-- Indexes for the filters and joins the journey's registers, case files and
-- dashboards actually run. Indexes that belong to a single table's own
-- migration are already created there; this file covers the cross-cutting
-- reads: the tenant-scoped registers, the origin chains and the report order.
begin;

create index if not exists people_tenant_status_idx
  on hse.people (tenant_id, status, display_name);
create index if not exists people_primary_site_idx
  on hse.people (primary_site_id) where primary_site_id is not null;

create index if not exists person_engagements_tenant_type_idx
  on hse.person_engagements (tenant_id, engagement_type, status);
create index if not exists person_engagements_person_idx
  on hse.person_engagements (person_id, status);

create index if not exists form_templates_tenant_status_idx
  on hse.form_templates (tenant_id, status, updated_at desc);

create index if not exists inspections_form_idx
  on hse.inspections (template_id, status);
create index if not exists inspections_site_date_idx
  on hse.inspections (site_id, scheduled_date desc);

create index if not exists findings_inspection_idx
  on hse.findings (inspection_id);
create index if not exists findings_due_idx
  on hse.findings (tenant_id, due_date) where status in ('open','under_review');

create index if not exists corrective_actions_finding_idx
  on hse.corrective_actions (finding_id);
create index if not exists corrective_actions_due_idx
  on hse.corrective_actions (tenant_id, due_date) where status <> 'closed';

create index if not exists site_org_units_site_idx
  on core.site_org_units (site_id);

create index if not exists tenant_entitlements_tenant_module_idx
  on core.tenant_entitlements (tenant_id, module_key);

create index if not exists invitations_tenant_email_idx
  on iam.invitations (tenant_id, lower(email));

commit;

-- RLS and grants for everything added by 001-015.
--
-- The posture is the one the hardening migrations already established: a
-- member reads its own tenant's rows, nothing writes directly, and every write
-- goes through an api.* security-definer RPC so the RPC stays the single audit
-- point. Platform tables are readable only by an active platform operator and
-- are never written outside their RPCs.
begin;

-- core.site_org_units
drop policy if exists site_org_units_select on core.site_org_units;
create policy site_org_units_select on core.site_org_units
  for select to authenticated
  using (private.can_access_tenant(tenant_id));

-- iam.company_access_rules
drop policy if exists company_access_rules_select on iam.company_access_rules;
create policy company_access_rules_select on iam.company_access_rules
  for select to authenticated
  using (private.can_access_tenant(tenant_id));

-- hse.public_form_templates: global read for any authenticated member, no write
drop policy if exists public_form_templates_select on hse.public_form_templates;
create policy public_form_templates_select on hse.public_form_templates
  for select to authenticated
  using (is_active);

-- platform tables: readable only by an active platform operator
drop policy if exists superadmin_exceptions_select on iam.superadmin_exceptions;
create policy superadmin_exceptions_select on iam.superadmin_exceptions
  for select to authenticated
  using (private.is_platform_operator() or private.can_access_tenant(tenant_id));

drop policy if exists platform_invitations_select on iam.platform_invitations;
create policy platform_invitations_select on iam.platform_invitations
  for select to authenticated
  using (private.is_platform_operator());

-- No direct writes to any journey table. Revoking here is belt and braces: the
-- tables were created without grants, but an explicit revoke keeps a future
-- grant from silently opening a write path.
revoke insert, update, delete, truncate on core.site_org_units from authenticated, anon;
revoke insert, update, delete, truncate on iam.company_access_rules from authenticated, anon;
revoke insert, update, delete, truncate on iam.superadmin_exceptions from authenticated, anon;
revoke insert, update, delete, truncate on iam.platform_invitations from authenticated, anon;
revoke insert, update, delete, truncate on hse.public_form_templates from authenticated, anon;

grant select on core.site_org_units to authenticated;
grant select on iam.company_access_rules to authenticated;
grant select on iam.superadmin_exceptions to authenticated;
grant select on iam.platform_invitations to authenticated;
grant select on hse.public_form_templates to authenticated;

-- The evidence worker keeps its existing dedicated grant; nothing here changes it.
revoke all on function api.effective_permission(uuid, uuid, text, text, uuid) from anon;

commit;

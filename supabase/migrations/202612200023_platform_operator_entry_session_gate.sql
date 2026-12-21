-- 123: an operator's rank is not a tenant key.
--
-- private.can_access_tenant opened with private.is_platform_operator(), so any active operator - owner and subowner
-- alike - passed the row policy on every tenant table for every company without entering anything. Measured against
-- staging as the platform_subowner account: a session token read a company's HSE rows straight through PostgREST,
-- with no entry session and no membership.
--
-- The console does not need that arm: it reads through the operator-gated definer surfaces (v_platform_*), and the
-- owner's entry into a company is a read-only session - iam.platform_owner_sessions, one row per entry, eight hours,
-- written by api.platform_enter_company and asked about by private.platform_owner_session_active.
--
-- So the operator arm becomes an entry-session arm, and nothing else moves. That is the whole of this migration:
-- can_manage_tenant on main already admits no operator, and can_access_core and can_access_hse already delegate to
-- the permission resolvers without an operator arm, so neither is touched. The membership branch below is main's
-- body byte for byte. The operator arm can only ever satisfy a read, because can_access_tenant is referenced by
-- SELECT policies only: core.tenants, core.tenant_entitlements, core.org_units, core.site_org_units,
-- iam.company_access_rules, iam.roles, iam.role_permissions and the journey tables.
begin;

create or replace function private.can_access_tenant(p_tenant_id uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select (private.is_platform_operator() and private.platform_owner_session_active(auth.uid(), p_tenant_id)) or exists (
    select 1 from iam.memberships m join core.tenants t on t.id=m.tenant_id
    where m.tenant_id=p_tenant_id and m.user_id=auth.uid() and m.status='active' and t.status='active')
$$;

commit;

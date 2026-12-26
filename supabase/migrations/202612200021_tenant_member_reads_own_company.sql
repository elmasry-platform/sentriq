-- 121: a member can still see their own company when it is suspended.
--
-- api.v_my_tenants is security_invoker over core.tenants, and core.tenants' tenant_read policy asks
-- private.can_access_tenant, which requires t.status = 'active'. So the moment a company is suspended its own members
-- cannot read the row: measured on staging, GET /v1/me/tenants answered {"items":[]} for the company_admin of a
-- suspended company while GET /v1/me still carried her companyId. The shell had nothing to name, so it told her she
-- was "not a member of a company yet".
--
-- This adds a second permissive policy that lets an active member read the tenant row they belong to, whatever its
-- status, and only that row: the company's name and status, not its data. private.can_access_tenant is untouched, so
-- every read that gates work still requires an active tenant; the platform read boundary is not involved.
begin;

create or replace function private.is_active_member_of(p_tenant uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $fn$
  select exists (
    select 1 from iam.memberships m
     where m.tenant_id = p_tenant and m.user_id = auth.uid() and m.status = 'active'
  );
$fn$;

comment on function private.is_active_member_of(uuid) is
  'True when the caller holds an active membership of this tenant, whatever the tenant''s status. Used only by the core.tenants read policy that lets a member see the company they belong to.';

revoke all on function private.is_active_member_of(uuid) from public;
grant execute on function private.is_active_member_of(uuid) to authenticated;

create policy tenant_read_own_company on core.tenants
  for select to authenticated
  using (private.is_active_member_of(id));

commit;

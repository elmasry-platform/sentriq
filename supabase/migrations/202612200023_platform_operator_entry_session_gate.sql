-- 123: an operator's rank is not a tenant key.
--
-- private.can_access_tenant, can_manage_tenant, can_access_core and can_access_hse each opened with
-- private.is_platform_operator(). That made every active operator - owner and subowner alike - pass the row policy on
-- every tenant table for every company without entering anything, and can_manage_tenant handed the same operator
-- management rights over any company. Measured against staging as the platform_subowner account: a session token read
-- a company's HSE rows straight through PostgREST, with no entry session and no membership.
--
-- The console does not need that arm. It reads through the operator-gated definer surfaces (v_platform_*), and the
-- owner's entry into a company is a read-only session: iam.platform_owner_sessions, one row per entry, eight hours,
-- written by api.platform_enter_company and asked about by private.platform_owner_session_active.
--
-- So the operator arm becomes an entry-session arm, and nothing else moves:
--   * can_access_tenant: an operator reads a company only while an unexpired entry session for that company exists.
--   * can_access_core and can_access_hse: the same, and only for reads - p_write is never satisfied by an entry, so a
--     platform operator cannot write tenant data through an entry.
--   * can_manage_tenant: the operator arm is removed outright. An entry is a read; managing a company is not.
--
-- Every membership arm is reproduced byte for byte, and no policy, grant, view or function signature changes. This
-- narrows what an operator can reach; it widens nothing, and it does not touch private.is_platform_operator or
-- private.is_platform_owner, which the console's own definer surfaces are gated by.
begin;

create or replace function private.can_access_tenant(p_tenant_id uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select (private.is_platform_operator() and private.platform_owner_session_active(auth.uid(), p_tenant_id)) or exists (
    select 1 from iam.memberships m join core.tenants t on t.id=m.tenant_id
    where m.tenant_id=p_tenant_id and m.user_id=auth.uid() and m.status='active' and t.status='active')
$$;

create or replace function private.can_manage_tenant(p_tenant_id uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from iam.memberships m join core.tenants t on t.id=m.tenant_id
    where m.tenant_id=p_tenant_id and m.user_id=auth.uid() and m.member_role='company_superadmin'
      and m.status='active' and t.status='active')
$$;

create or replace function private.can_access_core(p_tenant_id uuid,p_permission text,p_site_id uuid default null,p_write boolean default false)
returns boolean language sql stable security definer set search_path = '' as $$
  select (private.is_platform_operator() and not p_write
          and private.platform_owner_session_active(auth.uid(), p_tenant_id)) or exists (
    select 1 from iam.memberships m join core.tenants t on t.id=m.tenant_id
    where m.tenant_id=p_tenant_id and m.user_id=auth.uid() and m.status='active' and t.status='active'
      and (m.member_role='company_superadmin' or exists (
        select 1 from iam.member_permissions g where g.tenant_id=m.tenant_id and g.membership_id=m.id
          and g.active and g.permission_key=p_permission
          and (case when p_write then g.can_write else (g.can_read or g.can_write) end)
          and ((g.scope_kind='tenant' and (p_site_id is null or exists (
              select 1 from iam.site_access sa where sa.tenant_id=m.tenant_id and sa.membership_id=m.id
                and sa.site_id=p_site_id and sa.active)))
            or (g.scope_kind='site' and g.site_id=p_site_id and exists (
              select 1 from iam.site_access sa where sa.tenant_id=m.tenant_id and sa.membership_id=m.id
                and sa.site_id=p_site_id and sa.active)))
      ))
  )
$$;

create or replace function private.can_access_hse(
  p_tenant_id uuid, p_permission text, p_site_id uuid default null, p_write boolean default false,
  p_task_kind text default null, p_task_id uuid default null
) returns boolean language sql stable security definer set search_path = '' as $$
  select (private.is_platform_operator() and not p_write
          and private.platform_owner_session_active(auth.uid(), p_tenant_id)) or exists (
    select 1 from iam.memberships m join core.tenants t on t.id=m.tenant_id
    where m.tenant_id=p_tenant_id and m.user_id=auth.uid() and m.status='active' and t.status='active'
      and (m.member_role='company_superadmin' or exists (
        select 1 from iam.member_permissions g where g.tenant_id=m.tenant_id and g.membership_id=m.id
          and g.active and g.permission_key=p_permission and (case when p_write then g.can_write else (g.can_read or g.can_write) end)
          and ((g.scope_kind='tenant' and (p_site_id is null or exists (
              select 1 from iam.site_access sa where sa.tenant_id=m.tenant_id and sa.membership_id=m.id and sa.site_id=p_site_id and sa.active))
            or (g.scope_kind='site' and g.site_id=p_site_id and exists (
              select 1 from iam.site_access sa where sa.tenant_id=m.tenant_id and sa.membership_id=m.id
                and sa.site_id=p_site_id and sa.active))
            or (g.scope_kind='assigned_task' and p_task_id is not null and exists (
              select 1 from iam.task_assignments ta where ta.tenant_id=m.tenant_id and ta.membership_id=m.id
                and ta.task_kind=p_task_kind and ta.task_id=p_task_id and ta.active)))
      ) and exists (select 1 from core.tenant_entitlements e where e.tenant_id=m.tenant_id
        and e.module_key='hse' and e.status='active' and (e.valid_to is null or e.valid_to>now())))))
$$;

commit;

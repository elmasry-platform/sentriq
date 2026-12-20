-- Rollback for 123: restore the operator arm in the four tenant predicates exactly as 20261122174208 defines them.
begin;

create or replace function private.can_access_tenant(p_tenant_id uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select private.is_platform_operator() or exists (
    select 1 from iam.memberships m join core.tenants t on t.id=m.tenant_id
    where m.tenant_id=p_tenant_id and m.user_id=auth.uid() and m.status='active' and t.status='active')
$$;

create or replace function private.can_manage_tenant(p_tenant_id uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select private.is_platform_operator() or exists (
    select 1 from iam.memberships m join core.tenants t on t.id=m.tenant_id
    where m.tenant_id=p_tenant_id and m.user_id=auth.uid() and m.member_role='company_superadmin'
      and m.status='active' and t.status='active')
$$;

create or replace function private.can_access_core(p_tenant_id uuid,p_permission text,p_site_id uuid default null,p_write boolean default false)
returns boolean language sql stable security definer set search_path = '' as $$
  select private.is_platform_operator() or exists (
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
  select private.is_platform_operator() or exists (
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

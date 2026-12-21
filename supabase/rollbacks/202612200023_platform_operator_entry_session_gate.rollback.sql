-- Rollback for 123: restore private.can_access_tenant exactly as 20261122174208 defines it. That function is the
-- whole of what this migration changes.
begin;

create or replace function private.can_access_tenant(p_tenant_id uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select private.is_platform_operator() or exists (
    select 1 from iam.memberships m join core.tenants t on t.id=m.tenant_id
    where m.tenant_id=p_tenant_id and m.user_id=auth.uid() and m.status='active' and t.status='active')
$$;

commit;

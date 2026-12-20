-- 116: a platform subowner who has entered a company reads its envelope too.
--
-- 115 opened the entry to any active platform operator, but api.my_capabilities still gated its read-only envelope on
-- private.is_platform_owner(): a subowner entered the company (POST .../enter 200, iam.platform_owner_sessions row
-- written) and the very next GET /v1/me/capabilities?tenantId=... answered 403 capability_denied, so the company
-- screen painted "This company is not open to your account" over an entry that had just succeeded.
--
-- One condition changes: is_platform_owner() becomes is_platform_operator(). The live entry session is still required
-- (private.platform_owner_session_active), the company must still be active, and the envelope is still read-only -
-- can_write false on every key, reason_key platform_owner_read, and api.authorize answers the same caller by the same
-- rule. Nothing else in the function is touched, and private.is_platform_owner itself is unchanged.
begin;

create or replace function api.my_capabilities(
  p_tenant uuid,
  p_site_id uuid default null,
  p_org_unit_id uuid default null,
  p_task_kind text default null,
  p_task_id uuid default null
)
returns table (
  capability_key text,
  effective text,
  reason_key text,
  scope_type text,
  scope_detail text,
  explicit_deny_reason text,
  can_read boolean,
  can_write boolean
)
language plpgsql
stable
security definer
set search_path = ''
as $fn$
declare
  v_membership uuid;
  v_role text;
begin
  if p_tenant is null then
    raise exception 'validation_failed' using errcode = '22023', detail = 'p_tenant is required';
  end if;

  select m.id, m.member_role into v_membership, v_role
    from iam.memberships m
    join core.tenants t on t.id = m.tenant_id
   where m.tenant_id = p_tenant
     and m.user_id = auth.uid()
     and m.status = 'active'
     and t.status = 'active'
   limit 1;

  if v_membership is null then
    -- A platform owner who has entered this company. The envelope is the catalogue filtered by the modules the
    -- company actually holds, read-only throughout: can_write is false for every key, and the reason says whose
    -- access this is. api.authorize answers the same caller with the same rule, so a screen cannot say allowed
    -- while the guarded route answers 403. Without a live session this branch is not taken and the caller is
    -- refused below - which is the difference between "not entered" and "entered" that the UI needs.
    if private.is_platform_operator()
       and private.platform_owner_session_active(auth.uid(), p_tenant)
       and exists (select 1 from core.tenants t where t.id = p_tenant and t.status = 'active') then
      return query
      select k.permission_key,
             case when private.platform_owner_holds_module(p_tenant, k.module_key) then 'allowed' else 'denied' end,
             case when private.platform_owner_holds_module(p_tenant, k.module_key) then 'platform_owner_read' else 'module_not_entitled' end,
             'tenant'::text,
             null::text,
             null::text,
             private.platform_owner_holds_module(p_tenant, k.module_key),
             false
        from iam.permission_catalog k
       where k.enabled
         and k.permission_key not like 'platform.%'
       order by k.module_key, k.permission_key;
      return;
    end if;
    -- No active membership in this company, or no session at all. Never a partial or empty envelope:
    -- an empty list would hide the difference between a closed door and a broken client.
    raise exception 'capability_denied' using errcode = '42501';
  end if;

  return query
  select k.permission_key,
         case when d.can_read or d.can_write then 'allowed'
              when e.expired then 'expired'
              else 'denied' end as effective,
         case
           when d.can_read or d.can_write then
             case
               when v_role = 'company_superadmin' then 'superadmin'
               when a.allowed then 'explicit_allow'
               when k.permission_key = 'core.workspace.access' and v_role in ('company_admin','company_superadmin') then 'admin_inherent'
               when p.profiled then 'permission_profile'
               else 'inherited_role'
             end
           when n.denied then 'explicit_deny'
           when e.expired then 'expired'
           when not private.has_member_module_entitlement(p_tenant, v_membership, k.module_key) then 'module_not_entitled'
           else 'no_grant'
         end as reason_key,
         case
           when p_site_id is not null then 'site'
           when p_org_unit_id is not null then 'org_unit'
           when p_task_id is not null then 'assigned_task'
           else 'tenant'
         end as scope_type,
         case
           when p_site_id is not null then p_site_id::text
           when p_org_unit_id is not null then p_org_unit_id::text
           when p_task_id is not null then coalesce(p_task_kind,'task')||':'||p_task_id::text
           else null
         end as scope_detail,
         n.reason as explicit_deny_reason,
         d.can_read,
         d.can_write
    from iam.permission_catalog k
    cross join lateral (
      select private.phase1_permission_allowed(p_tenant, k.permission_key, p_site_id, p_org_unit_id, false, p_task_kind, p_task_id) as can_read,
             private.phase1_permission_allowed(p_tenant, k.permission_key, p_site_id, p_org_unit_id, true, p_task_kind, p_task_id) as can_write
    ) d
    left join lateral (
      select true as allowed from iam.member_permission_decisions x
       where x.tenant_id = p_tenant and x.membership_id = v_membership and x.permission_key = k.permission_key
         and x.decision = 'allow' and x.status = 'active'
         and x.starts_at <= now() and (x.ends_at is null or now() < x.ends_at)
         and (case when true then x.can_write else x.can_read or x.can_write end)
       limit 1
    ) a on true
    left join lateral (
      select true as denied, x.reason from iam.member_permission_decisions x
       where x.tenant_id = p_tenant and x.membership_id = v_membership and x.permission_key = k.permission_key
         and x.decision = 'deny' and x.status = 'active'
         and x.starts_at <= now() and (x.ends_at is null or now() < x.ends_at)
       order by x.created_at desc limit 1
    ) n on true
    left join lateral (
      select true as profiled from iam.membership_permission_profiles mp
        join iam.permission_profile_versions pv on pv.tenant_id = mp.tenant_id and pv.id = mp.profile_version_id
        join iam.permission_profile_permissions pp on pp.tenant_id = mp.tenant_id and pp.profile_version_id = pv.id
       where mp.tenant_id = p_tenant and mp.membership_id = v_membership and mp.is_current
         and pp.permission_key = k.permission_key
       limit 1
    ) p on true
    left join lateral (
      select true as expired from iam.member_permission_decisions x
       where x.tenant_id = p_tenant and x.membership_id = v_membership and x.permission_key = k.permission_key
         and x.decision = 'allow'
         and (x.status <> 'active' or (x.ends_at is not null and x.ends_at <= now()))
       limit 1
    ) e on true
   where k.enabled
   order by k.module_key, k.permission_key;
end
$fn$;

commit;

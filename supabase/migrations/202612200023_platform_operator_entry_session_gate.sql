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

-- 202612180115 opened api.platform_enter_company to any active operator and 202612180116 updated api.my_capabilities
-- to match, but api.authorize (202612180104) still checked is_platform_owner() in the entered-company read branch.
-- Align that branch to is_platform_operator() so an entered subowner gets the same read-only answer as the envelope.
-- platform.operators.manage stays owner-only in the platform branch above.
CREATE OR REPLACE FUNCTION api.authorize(p_tenant_id uuid, p_permission_key text, p_action text, p_site_id uuid DEFAULT NULL::uuid, p_org_unit_id uuid DEFAULT NULL::uuid, p_task_kind text DEFAULT NULL::text, p_task_id uuid DEFAULT NULL::uuid)
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare m iam.memberships%rowtype; c iam.permission_catalog%rowtype; v_allowed boolean;
begin
 if p_action is null then return false;end if;

 -- A platform route carries no company: the guard asks with p_tenant_id null, and the membership
 -- row below cannot exist without one, so every platform call answered false and the whole control
 -- plane refused its own operator. The contract (docs/journey-capability-keys.md) gives these four
 -- keys to the operator personas: any active operator reads them, the owner holds all four, and
 -- platform.operators.manage is the owner's alone. No company key is answered from here.
 if p_tenant_id is null then
  if p_permission_key is null then return false; end if;
  if p_site_id is not null or p_org_unit_id is not null or p_task_kind is not null or p_task_id is not null then return false; end if;
  if p_permission_key not in ('platform.workspace.access','platform.tenants.manage','platform.invitations.manage','platform.operators.manage') then return false; end if;
  if not exists (select 1 from iam.permission_catalog pc
                  where pc.permission_key = p_permission_key and pc.enabled
                    and p_action = any (pc.supported_actions)) then return false; end if;
  if not private.is_platform_operator() then return false; end if;
  if p_permission_key = 'platform.operators.manage' and not private.is_platform_owner() then return false; end if;
  return private.platform_permission_allowed(p_permission_key);
 end if;
 select * into m from iam.memberships where tenant_id=p_tenant_id and user_id=private.request_actor_id() and status='active';

 -- A platform owner entering a company it does not belong to reads that company, and only reads it. The entry is
 -- the grant: api.platform_enter_company records a session, and without an unexpired session for this operator and
 -- this company the answer stays false, so an owner who has not entered reaches nothing. It is scoped to the
 -- company and to the modules the company actually holds (private.has_module_entitlement, the tenant-level grant),
 -- and it never answers a write action. Anything that is not a read falls through to the membership path below and is refused
 -- there, because a platform operator holds no membership by design.
 if m.id is null then
  if p_action = 'read'
     and private.is_platform_operator()
     and private.platform_owner_session_active(private.request_actor_id(), p_tenant_id)
     and exists (select 1 from core.tenants t where t.id = p_tenant_id and t.status = 'active')
     and exists (select 1 from iam.permission_catalog pc
                  where pc.permission_key = p_permission_key and pc.enabled
                    and p_action = any (pc.supported_actions)
                    and pc.permission_key not like 'platform.%'
                    and private.platform_owner_holds_module(p_tenant_id, pc.module_key)) then
   return true;
  end if;
 end if;
 select * into c from iam.permission_catalog where permission_key=p_permission_key and enabled;
 if m.id is null or c.permission_key is null or not p_action=any(c.supported_actions)
  or not exists(select 1 from core.tenants where id=p_tenant_id and status='active')
  or not private.has_member_module_entitlement(p_tenant_id,m.id,c.module_key)
  or (c.feature_key is not null and not private.has_feature_entitlement(p_tenant_id,m.id,c.feature_key))
  or not private.people_scope_allowed(p_tenant_id,m.id,p_site_id,p_org_unit_id)
  or (p_site_id is not null and not exists(select 1 from core.sites where tenant_id=p_tenant_id and id=p_site_id
    and (p_org_unit_id is null or org_unit_id=p_org_unit_id)))
  or (p_task_id is not null and not exists(select 1 from iam.task_assignments where tenant_id=p_tenant_id
    and membership_id=m.id and task_kind=p_task_kind and task_id=p_task_id and active
    and (site_id is null or site_id=p_site_id) and (org_unit_id is null or org_unit_id=p_org_unit_id))) then return false; end if;
 -- Legacy read/write grants retain only their original explicit meaning.
 if p_action in ('read','write') then
  return private.phase1_permission_allowed(p_tenant_id,p_permission_key,p_site_id,p_org_unit_id,p_action='write',p_task_kind,p_task_id);
 end if;
 if exists(select 1 from iam.member_permission_decisions d where d.tenant_id=p_tenant_id and d.membership_id=m.id
   and d.permission_key=p_permission_key and d.decision='deny' and d.status='active'
   and d.starts_at<=now() and (d.ends_at is null or now()<d.ends_at)
   and private.scope_matches(d.scope_kind,d.site_id,d.org_unit_id,d.task_kind,d.task_id,p_site_id,p_org_unit_id,p_task_kind,p_task_id)
   and not (d.scope_kind='tenant' and not coalesce(d.protected_origin,false) and exists(select 1 from iam.member_permission_decisions o
     where o.tenant_id=p_tenant_id and o.membership_id=m.id and o.permission_key=p_permission_key and o.decision='allow'
       and o.exception_kind='specific_override' and o.status='active' and o.starts_at<=now() and (o.ends_at is null or now()<o.ends_at)
       and private.decision_source_valid(o.source_delegation_id,o.tenant_id)
       and o.scope_kind in ('site','org_unit','assigned_task')
       and private.scope_matches(o.scope_kind,o.site_id,o.org_unit_id,o.task_kind,o.task_id,p_site_id,p_org_unit_id,p_task_kind,p_task_id)
       and (o.protected_origin or not private.deny_locked_for(d.id,o.granted_by))))) then return false; end if;
 if exists(select 1 from iam.permission_action_grants d where d.tenant_id=p_tenant_id and d.membership_id=m.id
   and d.permission_key=p_permission_key and d.action_key=p_action and d.decision='deny' and d.status='active'
   and d.starts_at<=now() and (d.ends_at is null or now()<d.ends_at)
   and private.scope_matches(d.scope_kind,d.site_id,d.org_unit_id,d.task_kind,d.task_id,p_site_id,p_org_unit_id,p_task_kind,p_task_id)
   and not (d.scope_kind='tenant' and private.valid_specific_override(p_tenant_id,m.id,p_permission_key,p_site_id,p_org_unit_id,p_task_kind,p_task_id))) then return false; end if;
 if m.member_role='company_superadmin' then
  -- Company Superadmin default: every enabled catalog permission that passed the
  -- entitlement and scope gates above, minus explicit Deny decisions (checked above).
  return true;
 end if;
 return private.functional_action_allowed(p_tenant_id,m.id,p_permission_key,p_action,p_site_id,p_org_unit_id,p_task_kind,p_task_id) or exists(select 1 from iam.permission_action_grants d where d.tenant_id=p_tenant_id and d.membership_id=m.id
   and d.permission_key=p_permission_key and d.action_key=p_action and d.decision='allow' and d.status='active'
   and d.starts_at<=now() and (d.ends_at is null or now()<d.ends_at)
   and private.decision_source_valid(d.source_delegation_id,d.tenant_id)
   and private.scope_matches(d.scope_kind,d.site_id,d.org_unit_id,d.task_kind,d.task_id,p_site_id,p_org_unit_id,p_task_kind,p_task_id));
end $function$;

revoke all on function api.authorize(uuid, text, text, uuid, uuid, text, uuid) from public, anon, service_role;
grant execute on function api.authorize(uuid, text, text, uuid, uuid, text, uuid) to authenticated;

commit;

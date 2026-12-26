-- The platform control plane must be answerable by the platform operator.
--
-- Every /v1/platform/* route is guarded by a capability question that has no company in scope, so the
-- backend asks api.authorize with p_tenant_id null. The function then read iam.memberships for that
-- tenant, found no row (a membership cannot exist without a tenant) and answered false. The result was
-- that the whole platform workspace refused its own operator with capability_denied and GET /v1/me
-- reported no platform role at all, so a signed-in Platform Owner had no workspace to open.
--
-- Nothing about the operator rows was wrong: iam.platform_operators already held the active owner.
-- The function simply never had a platform branch. This adds exactly that branch, with the holders
-- docs/journey-capability-keys.md names, and leaves every tenant-scoped path as it was:
--
--   platform.workspace.access      owner, subowner
--   platform.tenants.manage        owner, subowner
--   platform.invitations.manage    owner, subowner
--   platform.operators.manage      owner only
--
-- private.is_platform_operator keeps the AAL2 switch, private.is_platform_owner keeps the owner rule,
-- and private.platform_permission_allowed still applies a subowner's explicit deny. The branch answers
-- only those four keys: a company key asked without a tenant is refused here, so this cannot become a
-- way around a membership.
begin;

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

commit;

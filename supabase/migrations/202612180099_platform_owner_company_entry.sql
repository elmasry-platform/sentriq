-- The platform owner can enter a company it provisions, read-only, and the entry is attributable.
--
-- Until now the owner could not enter a company at all. private.guard_operator_membership_separation forbids a
-- platform operator holding a membership, the capability envelope is resolved per membership, and api.authorize
-- answered every company key false for a caller with no membership - so "Enter Audited Context" wrote a tenant id
-- to sessionStorage, landed on /company/home and bounced straight back to the platform overview with "No company".
--
-- This is the smallest thing that gives the owner the company he asked to see, without inventing an impersonation
-- system and without a membership row:
--
--   * api.platform_enter_company(p_tenant) - owner only, an active company only. It records the entry: one row in
--     iam.platform_owner_sessions for this operator and this company with a short expiry, and one audit event
--     (action_key platform.company.enter, actor_user_id the operator, tenant_id the company, scope_kind tenant).
--     The session is what grants; the audit event is the record of it. This is the only write in the whole path.
--   * api.authorize - a caller with no membership who is the platform owner answers READ on a company key only
--     while an unexpired session for that operator and that company exists, the company is active and it holds
--     that key's module. Nothing else: no write action, no other operator, no other company, and nothing at all
--     before an entry or after the session expires.
--   * api.my_capabilities - the same rule, as an envelope, so the screens and the guarded routes agree. Every
--     key carries can_write = false and the reason platform_owner_read.
--
-- What this deliberately does not do: it does not create a membership, it does not make the owner a member of
-- anything, it does not let a subowner or an operator use it, and it does not answer any write. Acting inside a
-- company stays the company's own Superadmin invitation.
begin;

-- The record of an entry, and the thing the read is gated by. One row per entry; the newest unexpired row for an
-- operator and a company is the session. Eight hours is a working day: long enough to read a company through, short
-- enough that an entry made this morning is not still open tomorrow. Expiry is read from the clock on every check,
-- so nothing has to run to close it, and re-entering writes a new row rather than extending an old one.
create table if not exists iam.platform_owner_sessions (
  id uuid primary key default extensions.gen_random_uuid(),
  operator_user_id uuid not null,
  tenant_id uuid not null references core.tenants(id),
  entered_at timestamptz not null default now(),
  expires_at timestamptz not null,
  constraint platform_owner_session_window check (expires_at > entered_at)
);

create index if not exists platform_owner_sessions_live_idx
  on iam.platform_owner_sessions (operator_user_id, tenant_id, expires_at desc);
-- The foreign key needs an index of its own: the live lookup above leads with the operator, so it does not cover a
-- delete or update on core.tenants reaching these rows.
create index if not exists platform_owner_sessions_tenant_idx
  on iam.platform_owner_sessions (tenant_id);

-- Enabled and forced, like every other table in the app schemas: no role bypasses it, not even the owner of the
-- table, and only the security definer functions above read or write it.
alter table iam.platform_owner_sessions enable row level security;
alter table iam.platform_owner_sessions force row level security;
revoke all on iam.platform_owner_sessions from public;
revoke all on iam.platform_owner_sessions from anon, authenticated;

-- The one question the gate asks. Security definer so the session is readable from inside api.authorize and
-- api.my_capabilities, which run as their own owner; it answers only about the caller it is given.
create or replace function private.platform_owner_session_active(p_operator uuid, p_tenant uuid)
returns boolean
language sql
security definer
set search_path = ''
as $$
  select exists (
    select 1 from iam.platform_owner_sessions s
     where s.operator_user_id = p_operator
       and s.tenant_id = p_tenant
       and s.expires_at > now()
  );
$$;
revoke all on function private.platform_owner_session_active(uuid, uuid) from public;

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
     and private.is_platform_owner()
     and private.platform_owner_session_active(private.request_actor_id(), p_tenant_id)
     and exists (select 1 from core.tenants t where t.id = p_tenant_id and t.status = 'active')
     and exists (select 1 from iam.permission_catalog pc
                  where pc.permission_key = p_permission_key and pc.enabled
                    and p_action = any (pc.supported_actions)
                    and private.has_module_entitlement(p_tenant_id, pc.module_key)) then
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
    if private.is_platform_owner()
       and private.platform_owner_session_active(auth.uid(), p_tenant)
       and exists (select 1 from core.tenants t where t.id = p_tenant and t.status = 'active') then
      return query
      select k.permission_key,
             case when private.has_module_entitlement(p_tenant, k.module_key) then 'allowed' else 'denied' end,
             case when private.has_module_entitlement(p_tenant, k.module_key) then 'platform_owner_read' else 'module_not_entitled' end,
             'tenant'::text,
             null::text,
             null::text,
             private.has_module_entitlement(p_tenant, k.module_key),
             false
        from iam.permission_catalog k
       where k.enabled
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

-- The entry itself: the one write in this path, and the record that makes the access attributable.
create or replace function api.platform_enter_company(p_tenant uuid)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $fn$
declare
  v_actor uuid := auth.uid();
  v_tenant core.tenants%rowtype;
  v_expires_at timestamptz;
begin
  if not private.is_platform_owner() then
    raise exception 'capability_denied' using errcode = '42501';
  end if;
  if p_tenant is null then
    raise exception 'validation_failed' using errcode = '22023', detail = 'p_tenant is required';
  end if;

  select * into v_tenant from core.tenants t where t.id = p_tenant;
  if v_tenant.id is null then
    raise exception 'not_found' using errcode = 'P0002';
  end if;
  if v_tenant.status <> 'active' then
    raise exception 'company_not_active' using errcode = '22023', detail = 'only an active company can be entered';
  end if;

  -- The grant, then the record of it. The session is what api.authorize and api.my_capabilities read; the audit
  -- event is what says it was him. Both in the same transaction, so an entry cannot be recorded without granting
  -- and cannot grant without being recorded.
  insert into iam.platform_owner_sessions (operator_user_id, tenant_id, entered_at, expires_at)
  values (v_actor, p_tenant, now(), now() + interval '8 hours')
  returning expires_at into v_expires_at;

  insert into audit.events (tenant_id, actor_user_id, action_key, record_type, record_id, summary, scope_kind)
  values (p_tenant, v_actor, 'platform.company.enter', 'tenant', p_tenant,
          jsonb_build_object('access', 'platform_owner_read_only', 'code', v_tenant.code,
                             'session_expires_at', v_expires_at), 'tenant');

  return jsonb_build_object('tenantId', v_tenant.id, 'name', v_tenant.name, 'code', v_tenant.code,
                            'access', 'platform_owner_read_only', 'enteredAt', now(),
                            'expiresAt', v_expires_at);
end
$fn$;

revoke all on function api.platform_enter_company(uuid) from public;
revoke all on function api.platform_enter_company(uuid) from anon;
grant execute on function api.platform_enter_company(uuid) to authenticated;

commit;

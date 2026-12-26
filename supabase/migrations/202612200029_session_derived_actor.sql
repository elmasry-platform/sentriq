-- 202612200029: derive the human actor from the verified session.
-- Owner mandate, Telegram 196733880/196733891, 20 Dec 2026 18:44:
--   "Derive human actor identity from the verified authenticated session. Never trust an actor ID supplied by the frontend."
--   "Every sensitive operation must have a reliable actor identity."
--
-- What changes:
--   1. NEW api.create_invitation(p_tenant_id, p_email, p_level, p_ttl): the actor is auth.uid(). There is no actor
--      parameter to forge. Executable by `authenticated`; the same rule applies as before (the actor must be an active
--      company superadmin of an active company, level limited to company_admin/employee, TTL <= 30 days).
--   2. NEW api.set_membership_status(p_tenant_id, p_membership_id, p_status, p_reason): the actor is auth.uid(), with the
--      same authority branches as the machine form (platform owner; sub-owner holding membership.lifecycle; or an active
--      company superadmin of that company who is neither the target nor another superadmin).
--   3. The five- and two-argument forms remain for machine callers only. EXECUTE stays with service_role alone and the
--      service_role claim is required inside, so a human session (role=authenticated) cannot reach them.
--   4. api.route_authorize: a caller may ask about its own membership, or about another membership only if it can manage
--      the tenant or is a platform operator.
--
-- No grant, ACL or authority is widened: the new functions grant EXECUTE to `authenticated` only, and the rules they
-- enforce are the ones the machine forms already enforced on the actor they were given.
-- Rollback: supabase/rollbacks/202612200029_session_derived_actor.rollback.sql

-- 1. The human invitation path.
CREATE OR REPLACE FUNCTION api.create_invitation(p_tenant_id uuid, p_email text, p_level text, p_ttl interval DEFAULT '7 days'::interval)
 RETURNS TABLE(invitation_id uuid, token text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_actor uuid:=auth.uid(); v_token text:=encode(extensions.gen_random_bytes(32),'hex'); v_id uuid; v_email text:=lower(btrim(p_email));
begin
 -- The actor is the verified session. There is no actor parameter on this signature, so a caller cannot supply one.
 if v_actor is null then
   raise exception 'actor_identity_required' using errcode='42501';
 end if;
 if not exists(select 1 from iam.memberships m join core.tenants t on t.id=m.tenant_id
    where m.tenant_id=p_tenant_id and m.user_id=v_actor and m.member_role='company_superadmin'
      and m.status='active' and t.status='active')
   or p_level not in ('company_admin','employee') or v_email is null or length(v_email)<3 or length(v_email)>254
   or p_ttl is null or p_ttl<=interval '0' or p_ttl>interval '30 days' then
   raise exception 'invitation_not_allowed' using errcode='42501';
 end if;
 perform pg_advisory_xact_lock(hashtextextended('sentriq-invitation:'||p_tenant_id::text||':'||v_email,0));
 if exists(select 1 from iam.memberships m where m.tenant_id=p_tenant_id and m.email=v_email
    and m.status='active') then
   raise exception 'active_membership_already_exists' using errcode='23505';
 end if;
 update iam.invitations set revoked_at=now(),revoked_by=v_actor,revoke_reason='Expired before reinvitation'
  where tenant_id=p_tenant_id and email=v_email and accepted_at is null and revoked_at is null and expires_at<=now();
 if exists(select 1 from iam.invitations where tenant_id=p_tenant_id and email=v_email
    and accepted_at is null and revoked_at is null) then
   raise exception 'invitation_already_pending' using errcode='23505';
 end if;
 insert into iam.invitations(tenant_id,email,token_hash,intended_level,invited_by,expires_at)
 values(p_tenant_id,v_email,extensions.digest(v_token,'sha256'),p_level,v_actor,now()+p_ttl)
 returning id into v_id;
 return query select v_id,v_token;
end $function$;
revoke all on function api.create_invitation(uuid,text,text,interval) from public, anon, service_role;
grant execute on function api.create_invitation(uuid,text,text,interval) to authenticated;

-- 2. The human membership-lifecycle path.
CREATE OR REPLACE FUNCTION api.set_membership_status(p_tenant_id uuid, p_membership_id uuid, p_status text, p_reason text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  v_actor uuid:=auth.uid();
  v_old_status text;
  v_member_role text;
  v_target_user uuid;
  v_actor_membership uuid;
  v_actor_operator_role text;
begin
  -- The actor is the verified session. There is no actor parameter on this signature, so a caller cannot supply one.
  if v_actor is null
     or p_tenant_id is null or p_membership_id is null
     or p_status is null or p_status not in ('suspended','ended')
     or p_reason is null or length(btrim(p_reason)) not between 3 and 500 then
    raise exception 'membership_status_change_not_allowed' using errcode='42501';
  end if;

  select m.status,m.member_role,m.user_id
    into v_old_status,v_member_role,v_target_user
    from iam.memberships m
   where m.tenant_id=p_tenant_id and m.id=p_membership_id
   for update;
  if not found then
    raise exception 'membership_not_found' using errcode='22023';
  end if;

  if not ((p_status='suspended' and v_old_status='active')
       or (p_status='ended' and v_old_status in ('active','suspended'))) then
    raise exception 'invalid_membership_status_transition' using errcode='23514';
  end if;

  select po.operator_role into v_actor_operator_role
    from iam.platform_operators po
   where po.user_id=v_actor and po.active;

  if v_actor_operator_role = 'owner' then
    null; -- owner is always allowed
  elsif v_actor_operator_role = 'subowner' then
    -- sub-owner follows the withdrawable membership.lifecycle gate,
    -- same as api.platform_set_membership_status.
    if not private.platform_permission_allowed('membership.lifecycle', v_actor) then
      raise exception 'platform_membership_lifecycle_not_authorized' using errcode='42501';
    end if;
  else
    select m.id into v_actor_membership
      from iam.memberships m
      join core.tenants t on t.id=m.tenant_id
     where m.tenant_id=p_tenant_id and m.user_id=v_actor
       and m.member_role='company_superadmin' and m.status='active' and t.status='active';

    if v_actor_membership is null or v_target_user=v_actor
       or v_member_role='company_superadmin' then
      raise exception 'company_superadmin_required_for_membership_status' using errcode='42501';
    end if;
  end if;

  -- Publish the validated actor for table-level guards (transaction-local).
  perform set_config('sentriq.actor_user_id', v_actor::text, true);

  update iam.memberships
     set status=p_status,updated_at=now()
   where tenant_id=p_tenant_id and id=p_membership_id;

  insert into audit.events(
    tenant_id,actor_user_id,actor_membership_id,scope_kind,action_key,record_type,record_id,summary
  ) values (
    p_tenant_id,v_actor,v_actor_membership,'tenant','iam.membership.status_changed',
    'iam.memberships',p_membership_id,
    jsonb_build_object('before_status',v_old_status,'after_status',p_status,'reason',btrim(p_reason))
  );
end $function$;
revoke all on function api.set_membership_status(uuid,uuid,text,text) from public, anon, service_role;
grant execute on function api.set_membership_status(uuid,uuid,text,text) to authenticated;

-- 3. The machine forms keep their behaviour but get names that cannot be confused with the human ones.
--    Overloading api.create_invitation with an extra uuid argument made a plain-literal call ambiguous between the
--    interval and the uuid parameter, which broke existing callers. A distinct name removes the ambiguity.
CREATE OR REPLACE FUNCTION api.create_invitation_for_actor(p_tenant_id uuid, p_email text, p_level text, p_actor_user_id uuid, p_ttl interval DEFAULT '7 days'::interval)
 RETURNS TABLE(invitation_id uuid, token text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_token text:=encode(extensions.gen_random_bytes(32),'hex'); v_id uuid; v_email text:=lower(btrim(p_email));
begin
 if auth.role() is distinct from 'service_role' then
   raise exception 'trusted_invitation_required' using errcode='42501';
 end if;
 if not exists(select 1 from iam.memberships m join core.tenants t on t.id=m.tenant_id
    where m.tenant_id=p_tenant_id and m.user_id=p_actor_user_id and m.member_role='company_superadmin'
      and m.status='active' and t.status='active')
   or p_level not in ('company_admin','employee') or v_email is null or length(v_email)<3 or length(v_email)>254
   or p_ttl is null or p_ttl<=interval '0' or p_ttl>interval '30 days' then
   raise exception 'invitation_not_allowed' using errcode='42501';
 end if;
 perform pg_advisory_xact_lock(hashtextextended('sentriq-invitation:'||p_tenant_id::text||':'||v_email,0));
 if exists(select 1 from iam.memberships m where m.tenant_id=p_tenant_id and m.email=v_email
    and m.status='active') then
   raise exception 'active_membership_already_exists' using errcode='23505';
 end if;
 update iam.invitations set revoked_at=now(),revoked_by=p_actor_user_id,revoke_reason='Expired before reinvitation'
  where tenant_id=p_tenant_id and email=v_email and accepted_at is null and revoked_at is null and expires_at<=now();
 if exists(select 1 from iam.invitations where tenant_id=p_tenant_id and email=v_email
    and accepted_at is null and revoked_at is null) then
   raise exception 'invitation_already_pending' using errcode='23505';
 end if;
 insert into iam.invitations(tenant_id,email,token_hash,intended_level,invited_by,expires_at)
 values(p_tenant_id,v_email,extensions.digest(v_token,'sha256'),p_level,p_actor_user_id,now()+p_ttl)
 returning id into v_id;
 return query select v_id,v_token;
end $function$;

revoke all on function api.create_invitation_for_actor(uuid,text,text,uuid,interval) from public, anon, authenticated;
grant execute on function api.create_invitation_for_actor(uuid,text,text,uuid,interval) to service_role;
comment on function api.create_invitation_for_actor(uuid,text,text,uuid,interval) is 'Machine caller only: the actor is a parameter and must come from the trusted caller, never from a browser. Human callers use api.create_invitation(uuid,text,text,interval), which takes the actor from auth.uid().';

CREATE OR REPLACE FUNCTION api.set_membership_status_for_actor(p_tenant_id uuid, p_membership_id uuid, p_status text, p_actor_user_id uuid, p_reason text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  v_old_status text;
  v_member_role text;
  v_target_user uuid;
  v_actor_membership uuid;
  v_actor_operator_role text;
begin
  if auth.role() is distinct from 'service_role'
     or p_tenant_id is null or p_membership_id is null or p_actor_user_id is null
     or p_status is null or p_status not in ('suspended','ended')
     or p_reason is null or length(btrim(p_reason)) not between 3 and 500 then
    raise exception 'membership_status_change_not_allowed' using errcode='42501';
  end if;

  select m.status,m.member_role,m.user_id
    into v_old_status,v_member_role,v_target_user
    from iam.memberships m
   where m.tenant_id=p_tenant_id and m.id=p_membership_id
   for update;
  if not found then
    raise exception 'membership_not_found' using errcode='22023';
  end if;

  if not ((p_status='suspended' and v_old_status='active')
       or (p_status='ended' and v_old_status in ('active','suspended'))) then
    raise exception 'invalid_membership_status_transition' using errcode='23514';
  end if;

  select po.operator_role into v_actor_operator_role
    from iam.platform_operators po
   where po.user_id=p_actor_user_id and po.active;

  if v_actor_operator_role = 'owner' then
    null; -- owner is always allowed
  elsif v_actor_operator_role = 'subowner' then
    -- sub-owner follows the withdrawable membership.lifecycle gate,
    -- same as api.platform_set_membership_status.
    if not private.platform_permission_allowed('membership.lifecycle', p_actor_user_id) then
      raise exception 'platform_membership_lifecycle_not_authorized' using errcode='42501';
    end if;
  else
    select m.id into v_actor_membership
      from iam.memberships m
      join core.tenants t on t.id=m.tenant_id
     where m.tenant_id=p_tenant_id and m.user_id=p_actor_user_id
       and m.member_role='company_superadmin' and m.status='active' and t.status='active';

    if v_actor_membership is null or v_target_user=p_actor_user_id
       or v_member_role='company_superadmin' then
      raise exception 'company_superadmin_required_for_membership_status' using errcode='42501';
    end if;
  end if;

  -- Publish the validated actor for table-level guards (transaction-local).
  perform set_config('sentriq.actor_user_id', p_actor_user_id::text, true);

  update iam.memberships
     set status=p_status,updated_at=now()
   where tenant_id=p_tenant_id and id=p_membership_id;

  insert into audit.events(
    tenant_id,actor_user_id,actor_membership_id,scope_kind,action_key,record_type,record_id,summary
  ) values (
    p_tenant_id,p_actor_user_id,v_actor_membership,'tenant','iam.membership.status_changed',
    'iam.memberships',p_membership_id,
    jsonb_build_object('before_status',v_old_status,'after_status',p_status,'reason',btrim(p_reason))
  );
end $function$;

revoke all on function api.set_membership_status_for_actor(uuid,uuid,text,uuid,text) from public, anon, authenticated;
grant execute on function api.set_membership_status_for_actor(uuid,uuid,text,uuid,text) to service_role;
comment on function api.set_membership_status_for_actor(uuid,uuid,text,uuid,text) is 'Machine caller only: the actor is a parameter and must come from the trusted caller, never from a browser. Human callers use api.set_membership_status(uuid,uuid,text,text), which takes the actor from auth.uid().';

drop function if exists api.create_invitation(uuid,text,text,uuid,interval);
drop function if exists api.set_membership_status(uuid,uuid,text,uuid,text);
revoke all on function api.accept_invitation(text,uuid) from public, anon, authenticated;
grant execute on function api.accept_invitation(text,uuid) to service_role;
comment on function api.accept_invitation(text,uuid) is 'Machine caller only: the accepted auth user is a parameter. Human callers use api.accept_my_invitation(text), which takes the actor from auth.uid().';

-- 4. effective_permission and route_authorize answer only for the caller, a membership the caller may manage,
--    or a platform operator (who holds no membership row, so p_membership / p_person may be null).
create or replace function api.effective_permission(
  p_person uuid,
  p_tenant uuid,
  p_capability text,
  p_scope_type text default 'company',
  p_scope_id uuid default null
) returns table(allowed boolean, reason_key text)
language plpgsql stable security definer set search_path = '' as $$
declare
  v_deny boolean := false;
  v_task_deny boolean := false;
  v_allow boolean := false;
  v_expired boolean := false;
  v_inherited boolean := false;
  v_membership uuid;
begin
  if not (private.can_access_tenant(p_tenant) or private.is_platform_operator()) then
    raise exception 'capability_denied' using errcode = '42501';
  end if;
  if p_person is not null
     and not (private.is_platform_operator()
              or private.can_manage_tenant(p_tenant)
              or p_person is not distinct from private.current_membership_id(p_tenant)) then
    raise exception 'capability_denied' using errcode = '42501';
  end if;

  select r.id into v_membership
    from iam.memberships r
   where r.tenant_id = p_tenant and r.id = p_person;

  if v_membership is null then
    return query select false, 'inherited_deny'::text;
    return;
  end if;

  select
    bool_or(coalesce(r.expires_at, 'infinity'::date) < current_date) filter (where true),
    bool_or(r.rule = 'denied' and r.scope_type = 'task'),
    bool_or(r.rule = 'denied' and r.scope_type <> 'task'),
    bool_or(r.rule = 'allowed')
  into v_expired, v_task_deny, v_deny, v_allow
    from iam.company_access_rules r
   where r.tenant_id = p_tenant
     and r.person_id = p_person
     and r.capability_key = p_capability
     and (r.scope_type = 'company'
          or (r.scope_type = p_scope_type and r.scope_id = p_scope_id)
          or (r.scope_type = 'task' and p_scope_type = 'task' and r.scope_id = p_scope_id));

  select private.has_hse_permission(p_tenant, p_person, p_capability, p_scope_id, true, null, null)
    into v_inherited;

  if coalesce(v_expired, false) then
    return query select false, 'expired'::text;
  elsif coalesce(v_task_deny, false) then
    return query select false, 'task_deny_overrides_broader_allow'::text;
  elsif coalesce(v_deny, false) then
    return query select false, 'explicit_deny'::text;
  elsif coalesce(v_allow, false) then
    return query select true, 'explicit_allow'::text;
  elsif coalesce(v_inherited, false) then
    return query select true, 'inherited_allow'::text;
  else
    return query select false, 'inherited_deny'::text;
  end if;
end $$;

CREATE OR REPLACE FUNCTION api.route_authorize(p_tenant uuid, p_membership uuid, p_capability text, p_action text DEFAULT 'read'::text)
 RETURNS TABLE(allowed boolean, reason_key text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  v_ep_allowed boolean;
  v_ep_reason text;
  v_rule_denial boolean;
  v_role_allowed boolean;
begin
  -- The question is about a membership. A caller may ask about its own; asking about another needs the authority
  -- to manage this tenant (or a platform operator). Platform operators hold no membership row, so p_membership may be
  -- null for them; api.authorize below still requires an active entry session and module entitlement.
  if not (private.is_platform_operator()
          or (p_membership is not null
              and (p_membership = private.current_membership_id(p_tenant)
                   or private.can_manage_tenant(p_tenant)))) then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  select e.allowed, e.reason_key into v_ep_allowed, v_ep_reason
    from api.effective_permission(p_membership, p_tenant, p_capability, 'company', null) e
   limit 1;

  -- The three reasons that mean a rule row refused the caller. Any other refusal is inherited_deny: no rule row exists,
  -- so the role model decides. This set is the guard's RULE_DENIALS.
  v_rule_denial := v_ep_reason = any (array['expired', 'task_deny_overrides_broader_allow', 'explicit_deny']);

  if v_ep_allowed then
    return query select true, coalesce(v_ep_reason, 'allowed');
    return;
  end if;
  if v_rule_denial then
    return query select false, v_ep_reason;
    return;
  end if;

  v_role_allowed := api.authorize(p_tenant, p_capability, p_action, null, null, null, null);
  return query select v_role_allowed, case when v_role_allowed then 'allowed' else 'inherited_deny' end;
end
$function$;

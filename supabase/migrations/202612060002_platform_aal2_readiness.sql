-- 202612060002 (security P0): MFA / AAL2 readiness. PREPARATION ONLY: this migration does NOT turn AAL2 on.
-- iam.platform_security_settings.require_aal2 stays exactly as it is (false on recovera at the time of writing).
--
-- 1. private.platform_aal_ok(): a MISSING settings row used to mean "not required" (open). It now means
--    "required" (closed). A present row behaves as before: enabled=false -> ok, enabled=true -> JWT aal must be 'aal2'.
--    The row cannot be deleted (existing trigger), and TRUNCATE is now blocked as well.
-- 2. Lock-out protection: the setting cannot be switched ON (UPDATE or INSERT) unless at least one active Platform
--    Owner exists and EVERY active Platform Owner has a verified MFA factor in auth.mfa_factors.
--    Switching OFF is always allowed (break-glass). This is enforced in the trigger, so a direct UPDATE by a DB admin
--    is checked too.
-- 3. api.set_membership_status() (service_role only, actor passed as a parameter) cannot verify the actor's aal.
--    While AAL2 is required it refuses operator actors (owner/sub-owner) and tells the caller to use
--    api.platform_set_membership_status with the user's own session. Company Superadmin actors are unchanged.
-- 4. Read-only helpers for the rollout: private.platform_aal2_required(), private.platform_aal2_rollout_status().
--    Not executable by API roles.

create or replace function private.platform_aal2_required() returns boolean
 language plpgsql stable security definer set search_path = '' as $f$
declare v_enabled boolean; v_found boolean;
begin
  select s.enabled, true into v_enabled, v_found from iam.platform_security_settings s where s.setting_key = 'require_aal2';
  if v_found is not true or v_enabled is null then return true; end if;  -- missing or unreadable setting: required
  return v_enabled;
exception when others then
  return true;
end $f$;
revoke all on function private.platform_aal2_required() from public, anon, authenticated, service_role;

create or replace function private.platform_aal_ok() returns boolean
 language plpgsql stable security definer set search_path = '' as $f$
begin
  if not private.platform_aal2_required() then
    return true;
  end if;
  return coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'aal', '') = 'aal2';
exception when others then
  return false; -- required and the claim cannot be read: fail closed
end $f$;
revoke all on function private.platform_aal_ok() from public, anon, authenticated, service_role;

-- True only when it is safe to require aal2: >= 1 active owner and every active owner has a verified factor.
create or replace function private.platform_owners_mfa_enrolled() returns boolean
 language sql stable security definer set search_path = '' as $f$
  select exists (select 1 from iam.platform_operators o where o.active and o.operator_role = 'owner')
     and not exists (select 1 from iam.platform_operators o
                      where o.active and o.operator_role = 'owner'
                        and not exists (select 1 from auth.mfa_factors f where f.user_id = o.user_id and f.status = 'verified'))
$f$;
revoke all on function private.platform_owners_mfa_enrolled() from public, anon, authenticated, service_role;

create or replace function private.platform_aal2_rollout_status() returns jsonb
 language sql stable security definer set search_path = '' as $f$
  select jsonb_build_object(
    'setting_row_present', exists (select 1 from iam.platform_security_settings where setting_key = 'require_aal2'),
    'require_aal2_effective', private.platform_aal2_required(),
    'active_owners', (select count(*) from iam.platform_operators where active and operator_role = 'owner'),
    'active_owners_with_verified_factor', (select count(*) from iam.platform_operators o where o.active and o.operator_role = 'owner'
        and exists (select 1 from auth.mfa_factors f where f.user_id = o.user_id and f.status = 'verified')),
    'active_subowners', (select count(*) from iam.platform_operators where active and operator_role = 'subowner'),
    'active_subowners_with_verified_factor', (select count(*) from iam.platform_operators o where o.active and o.operator_role = 'subowner'
        and exists (select 1 from auth.mfa_factors f where f.user_id = o.user_id and f.status = 'verified')),
    'safe_to_enable', private.platform_owners_mfa_enrolled())
$f$;
revoke all on function private.platform_aal2_rollout_status() from public, anon, authenticated, service_role;

-- Guard: keeps the 057 rules (no delete, reason required on change) and adds the enrolment check and INSERT/TRUNCATE.
create or replace function private.platform_security_settings_guard() returns trigger
 language plpgsql security definer set search_path = '' as $f$
begin
  if tg_op = 'TRUNCATE' then raise exception 'platform_security_setting_not_deletable' using errcode = '23514'; end if;
  if tg_op = 'DELETE' then raise exception 'platform_security_setting_not_deletable' using errcode = '23514'; end if;
  if tg_op = 'INSERT' then
    if new.enabled and not private.platform_owners_mfa_enrolled() then
      raise exception 'platform_aal2_owner_not_enrolled' using errcode = '23514';
    end if;
    return new;
  end if;
  if tg_op = 'UPDATE' then
    new.setting_key := old.setting_key; new.updated_at := now();
    if new.enabled is distinct from old.enabled and (new.reason is not distinct from old.reason or nullif(btrim(coalesce(new.reason, '')), '') is null) then
      raise exception 'platform_security_setting_reason_required' using errcode = '23514'; end if;
    if new.enabled and old.enabled is distinct from true and not private.platform_owners_mfa_enrolled() then
      raise exception 'platform_aal2_owner_not_enrolled' using errcode = '23514';
    end if;
  end if;
  return new;
end $f$;
revoke all on function private.platform_security_settings_guard() from public, anon, authenticated;
drop trigger if exists platform_security_settings_guard on iam.platform_security_settings;
create trigger platform_security_settings_guard before insert or update or delete on iam.platform_security_settings
  for each row execute function private.platform_security_settings_guard();
drop trigger if exists platform_security_settings_no_truncate on iam.platform_security_settings;
create trigger platform_security_settings_no_truncate before truncate on iam.platform_security_settings
  for each statement execute function private.platform_security_settings_guard();

CREATE OR REPLACE FUNCTION api.set_membership_status(p_tenant_id uuid, p_membership_id uuid, p_status text, p_actor_user_id uuid, p_reason text)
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

  -- 202612060002: this service_role path cannot see the actor's session assurance level (aal). While the
  -- platform requires aal2, an operator actor is refused here; operators use api.platform_set_membership_status
  -- with their own session, where aal2 is checked. Company Superadmin actors are unaffected.
  if v_actor_operator_role is not null and private.platform_aal2_required() then
    raise exception 'platform_mfa_required_use_operator_rpc' using errcode='42501';
  end if;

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

revoke all on function api.set_membership_status(uuid,uuid,text,uuid,text) from public, anon, authenticated;
grant execute on function api.set_membership_status(uuid,uuid,text,uuid,text) to service_role;

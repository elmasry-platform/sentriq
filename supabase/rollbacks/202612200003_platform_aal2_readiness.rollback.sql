-- Rollback of 202612200003: back to the 057 behaviour.
-- A missing settings row is "not required" again; the enrolment check on switching ON is gone; the service_role
-- membership-status path accepts operator actors regardless of the AAL switch.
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

drop trigger if exists platform_security_settings_no_truncate on iam.platform_security_settings;
drop trigger if exists platform_security_settings_guard on iam.platform_security_settings;
create or replace function private.platform_security_settings_guard() returns trigger language plpgsql security definer set search_path = '' as $f$
begin
  if tg_op = 'DELETE' then raise exception 'platform_security_setting_not_deletable' using errcode = '23514'; end if;
  if tg_op = 'UPDATE' then
    new.setting_key := old.setting_key; new.updated_at := now();
    if new.enabled is distinct from old.enabled and (new.reason is not distinct from old.reason or nullif(btrim(coalesce(new.reason, '')), '') is null) then
      raise exception 'platform_security_setting_reason_required' using errcode = '23514'; end if;
  end if;
  return new;
end $f$;
revoke all on function private.platform_security_settings_guard() from public, anon, authenticated;
create trigger platform_security_settings_guard before update or delete on iam.platform_security_settings
  for each row execute function private.platform_security_settings_guard();

create or replace function private.platform_aal_ok() returns boolean language plpgsql stable security definer set search_path = '' as $f$
begin
  if not coalesce((select s.enabled from iam.platform_security_settings s where s.setting_key = 'require_aal2'), false) then
    return true;
  end if;
  return coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'aal', '') = 'aal2';
exception when others then
  return false;
end $f$;
revoke all on function private.platform_aal_ok() from public, anon, authenticated;

drop function if exists private.platform_aal2_rollout_status();
drop function if exists private.platform_owners_mfa_enrolled();
drop function if exists private.platform_aal2_required();

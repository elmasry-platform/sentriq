-- rollback for 202612150028: drop the identifier-resolving signatures and
-- restore the id-only platform mutations from 022 verbatim.
begin;

drop function api.platform_exception_create(uuid,uuid,text,text,date,text);
drop function api.platform_entitlement_patch(uuid,uuid,text,integer,date,text);
drop function api.platform_operator_status(uuid,text,text);
drop function api.platform_invitation_set_status(uuid,text,text,uuid);

create or replace function api.platform_exception_create(
  p_tenant uuid, p_target_person uuid, p_capability_name text, p_rationale text, p_expires_date date
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v iam.superadmin_exceptions%rowtype;
begin
  if not private.is_platform_operator() then raise exception 'capability_denied' using errcode='42501'; end if;
  if p_rationale is null or length(btrim(p_rationale)) = 0 then
    raise exception 'rationale_required' using errcode='22023';
  end if;
  if p_expires_date is null or p_expires_date < current_date then
    raise exception 'expiry_in_past' using errcode='22023';
  end if;
  if p_target_person is null then
    raise exception 'validation_failed' using errcode='22023', detail='p_target_person is required';
  end if;
  insert into iam.superadmin_exceptions(tenant_id, target_person_id, target_person_name,
                                        capability_name, rationale, expires_date, configured_by)
  values (p_tenant, p_target_person,
          (select display_name from iam.memberships where id = p_target_person),
          btrim(p_capability_name), btrim(p_rationale), p_expires_date, auth.uid())
  returning * into v;
  return jsonb_build_object('id', v.id, 'targetPersonId', v.target_person_id,
                            'targetPersonName', v.target_person_name,
                            'capabilityName', v.capability_name, 'rationale', v.rationale,
                            'expiresDate', v.expires_date, 'configuredBy', v.configured_by,
                            'active', v.active);
end $$;

create or replace function api.platform_entitlement_patch(
  p_tenant uuid, p_entitlement uuid, p_state text, p_duration_days integer, p_expires_date date
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v core.tenant_entitlements%rowtype;
begin
  if not private.is_platform_operator() then raise exception 'capability_denied' using errcode='42501'; end if;
  if p_duration_days is not null and (p_duration_days < 1 or p_duration_days > 3650) then
    raise exception 'invalid_duration' using errcode='22023';
  end if;
  if p_state is not null and p_state not in ('enabled','disabled','planned') then
    raise exception 'validation_failed' using errcode='22023', detail='p_state must be enabled, disabled or planned';
  end if;
  update core.tenant_entitlements set
    state = coalesce(p_state, state),
    duration_days = coalesce(p_duration_days, duration_days),
    expires_date = coalesce(p_expires_date, expires_date),
    status = case when coalesce(p_state, state) = 'enabled' then 'active' else 'suspended' end,
    changed_by = auth.uid()
   where id = p_entitlement and tenant_id = p_tenant
   returning * into v;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  return jsonb_build_object('id', v.id, 'moduleKey', v.module_key, 'state', v.state,
                            'durationDays', v.duration_days, 'grantedDate', v.granted_date,
                            'expiresDate', v.expires_date);
end $$;

create or replace function api.platform_operator_status(p_operator uuid, p_status text)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v iam.platform_operators%rowtype;
begin
  if not private.is_platform_owner() then raise exception 'owner_only' using errcode='42501'; end if;
  if p_status not in ('active','deactivated') then
    raise exception 'validation_failed' using errcode='22023', detail='p_status must be active or deactivated';
  end if;
  if p_status = 'deactivated' and exists (select 1 from iam.platform_operators
                                           where user_id = p_operator and operator_role = 'owner' and active) then
    raise exception 'cannot_deactivate_owner' using errcode='22023';
  end if;
  update iam.platform_operators
     set active = (p_status = 'active'),
         deactivated_at = case when p_status = 'active' then null else now() end
   where user_id = p_operator
   returning * into v;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  return jsonb_build_object('id', v.user_id, 'role', v.operator_role,
                            'status', case when v.active then 'active' else 'deactivated' end);
end $$;

create or replace function api.platform_invitation_set_status(p_invitation uuid, p_status text)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v iam.platform_invitations%rowtype;
begin
  if not private.is_platform_operator() then raise exception 'capability_denied' using errcode='42501'; end if;
  select * into v from iam.platform_invitations where id = p_invitation for update;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  if not ((v.status = 'pending' and p_status in ('revoked','pending'))
       or (v.status in ('revoked','expired') and p_status = 'pending')) then
    raise exception 'invalid_transition' using errcode='22023';
  end if;
  update iam.platform_invitations
     set status = p_status,
         issued_at = case when p_status = 'pending' then current_date else issued_at end,
         expires_at = case when p_status = 'pending' then current_date + 14 else expires_at end
   where id = p_invitation
   returning * into v;
  return jsonb_build_object('id', v.id, 'status', v.status, 'issuedAt', v.issued_at, 'expiresAt', v.expires_at);
end $$;

revoke all on function api.platform_exception_create(uuid,uuid,text,text,date) from public;
revoke all on function api.platform_entitlement_patch(uuid,uuid,text,integer,date) from public;
revoke all on function api.platform_operator_status(uuid,text) from public;
revoke all on function api.platform_invitation_set_status(uuid,text) from public;
grant execute on function api.platform_exception_create(uuid,uuid,text,text,date) to authenticated;
grant execute on function api.platform_entitlement_patch(uuid,uuid,text,integer,date) to authenticated;
grant execute on function api.platform_operator_status(uuid,text) to authenticated;
grant execute on function api.platform_invitation_set_status(uuid,text) to authenticated;

commit;

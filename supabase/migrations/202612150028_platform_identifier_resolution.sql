-- A platform operator works from what a person or a plan screen shows them, not
-- from primary keys. Every platform mutation that took a bare row id now also
-- takes the identifier the operator actually holds: a member by email, an
-- entitlement by module key, an operator by email, an invitation by recipient
-- email. Exactly one of the two forms must be given. Resolution is confined to
-- the tenant being acted on, so an address in another company is not found
-- rather than silently targeted, and a match that is still ambiguous is refused
-- instead of guessed.
begin;

drop function api.platform_exception_create(uuid, uuid, text, text, date);
drop function api.platform_entitlement_patch(uuid, uuid, text, integer, date);
drop function api.platform_operator_status(uuid, text);
drop function api.platform_invitation_set_status(uuid, text);

create or replace function api.platform_exception_create(
  p_tenant uuid, p_target_person uuid, p_capability_name text, p_rationale text,
  p_expires_date date, p_target_email text default null
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v iam.superadmin_exceptions%rowtype; v_person uuid; v_n integer;
begin
  if not private.is_platform_operator() then raise exception 'capability_denied' using errcode='42501'; end if;
  if p_rationale is null or length(btrim(p_rationale)) = 0 then
    raise exception 'rationale_required' using errcode='22023';
  end if;
  if p_expires_date is null or p_expires_date < current_date then
    raise exception 'expiry_in_past' using errcode='22023';
  end if;
  if (p_target_person is null) = (p_target_email is null or length(btrim(p_target_email)) = 0) then
    raise exception 'validation_failed' using errcode='22023',
      detail='give exactly one of p_target_person or p_target_email';
  end if;
  if p_target_person is not null then
    if not exists (select 1 from iam.memberships where id = p_target_person and tenant_id = p_tenant) then
      raise exception 'person_not_found' using errcode='P0002';
    end if;
    v_person := p_target_person;
  else
    -- An ended row for the same address does not make the person ambiguous.
    select count(*), (array_agg(id))[1] into v_n, v_person from iam.memberships
     where tenant_id = p_tenant and lower(email) = lower(btrim(p_target_email)) and status = 'active';
    if v_n = 0 then
      select count(*), (array_agg(id))[1] into v_n, v_person from iam.memberships
       where tenant_id = p_tenant and lower(email) = lower(btrim(p_target_email));
    end if;
    if v_n = 0 then raise exception 'person_not_found' using errcode='P0002'; end if;
    if v_n > 1 then raise exception 'ambiguous_person' using errcode='22023'; end if;
  end if;
  insert into iam.superadmin_exceptions(tenant_id, target_person_id, target_person_name,
                                        capability_name, rationale, expires_date, configured_by)
  values (p_tenant, v_person,
          (select display_name from iam.memberships where id = v_person),
          btrim(p_capability_name), btrim(p_rationale), p_expires_date, auth.uid())
  returning * into v;
  return jsonb_build_object('id', v.id, 'targetPersonId', v.target_person_id,
                            'targetPersonName', v.target_person_name,
                            'capabilityName', v.capability_name, 'rationale', v.rationale,
                            'expiresDate', v.expires_date, 'configuredBy', v.configured_by,
                            'active', v.active);
end $$;

create or replace function api.platform_entitlement_patch(
  p_tenant uuid, p_entitlement uuid, p_state text, p_duration_days integer, p_expires_date date,
  p_module_key text default null
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v core.tenant_entitlements%rowtype; v_ent uuid; v_n integer;
begin
  if not private.is_platform_operator() then raise exception 'capability_denied' using errcode='42501'; end if;
  if p_duration_days is not null and (p_duration_days < 1 or p_duration_days > 3650) then
    raise exception 'invalid_duration' using errcode='22023';
  end if;
  if p_state is not null and p_state not in ('enabled','disabled','planned') then
    raise exception 'validation_failed' using errcode='22023', detail='p_state must be enabled, disabled or planned';
  end if;
  if (p_entitlement is null) = (p_module_key is null or length(btrim(p_module_key)) = 0) then
    raise exception 'validation_failed' using errcode='22023',
      detail='give exactly one of p_entitlement or p_module_key';
  end if;
  if p_entitlement is not null then
    v_ent := p_entitlement;
  else
    -- The live row for the module wins over an older row for the same module.
    select count(*), (array_agg(id))[1] into v_n, v_ent from core.tenant_entitlements
     where tenant_id = p_tenant and module_key = btrim(p_module_key) and state = 'enabled';
    if v_n = 0 then
      select count(*), (array_agg(id))[1] into v_n, v_ent from core.tenant_entitlements
       where tenant_id = p_tenant and module_key = btrim(p_module_key);
    end if;
    if v_n = 0 then raise exception 'entitlement_not_found' using errcode='P0002'; end if;
    if v_n > 1 then raise exception 'ambiguous_entitlement' using errcode='22023'; end if;
  end if;
  update core.tenant_entitlements set
    state = coalesce(p_state, state),
    duration_days = coalesce(p_duration_days, duration_days),
    expires_date = coalesce(p_expires_date, expires_date),
    status = case when coalesce(p_state, state) = 'enabled' then 'active' else 'suspended' end,
    changed_by = auth.uid()
   where id = v_ent and tenant_id = p_tenant
   returning * into v;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  -- Switching a module on has to switch the access on too. core.tenant_entitlements
  -- is the plan record; private.has_module_entitlement reads core.entitlement_grants,
  -- and the HSE plan row is keyed 'hse_core' while its grant is keyed 'hse'.
  if v.state = 'enabled' then
    insert into core.entitlement_grants(tenant_id, module_key, starts_at, expires_at, granted_by,
                                        reason, billing_treatment, source_kind, status, can_use, can_delegate)
    select v.tenant_id, case when v.module_key = 'hse_core' then 'hse' else v.module_key end,
           now(), case when v.expires_date is null then null else (v.expires_date + 1)::timestamptz end,
           auth.uid(), 'Enabled from the platform module switch', 'complimentary', 'platform', 'active', true, false
     where not exists (select 1 from core.entitlement_grants g
                        where g.tenant_id = v.tenant_id and g.membership_id is null and g.revoked_at is null
                          and g.module_key = case when v.module_key = 'hse_core' then 'hse' else v.module_key end);
  else
    update core.entitlement_grants g
       set status = 'suspended'
     where g.tenant_id = v.tenant_id and g.membership_id is null and g.revoked_at is null
       and g.module_key = case when v.module_key = 'hse_core' then 'hse' else v.module_key end;
  end if;
  return jsonb_build_object('id', v.id, 'moduleKey', v.module_key, 'state', v.state,
                            'durationDays', v.duration_days, 'grantedDate', v.granted_date,
                            'expiresDate', v.expires_date);
end $$;

create or replace function api.platform_operator_status(
  p_operator uuid, p_status text, p_operator_email text default null
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v iam.platform_operators%rowtype; v_op uuid; v_n integer;
begin
  if not private.is_platform_owner() then raise exception 'owner_only' using errcode='42501'; end if;
  if p_status not in ('active','deactivated') then
    raise exception 'validation_failed' using errcode='22023', detail='p_status must be active or deactivated';
  end if;
  if (p_operator is null) = (p_operator_email is null or length(btrim(p_operator_email)) = 0) then
    raise exception 'validation_failed' using errcode='22023',
      detail='give exactly one of p_operator or p_operator_email';
  end if;
  if p_operator is not null then
    v_op := p_operator;
  else
    select count(*), (array_agg(user_id))[1] into v_n, v_op from iam.platform_operators
     where lower(email) = lower(btrim(p_operator_email));
    if v_n = 0 then raise exception 'operator_not_found' using errcode='P0002'; end if;
    if v_n > 1 then raise exception 'ambiguous_operator' using errcode='22023'; end if;
  end if;
  if p_status = 'deactivated' and exists (select 1 from iam.platform_operators
                                           where user_id = v_op and operator_role = 'owner' and active) then
    raise exception 'cannot_deactivate_owner' using errcode='22023';
  end if;
  update iam.platform_operators
     set active = (p_status = 'active'),
         deactivated_at = case when p_status = 'active' then null else now() end
   where user_id = v_op
   returning * into v;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  return jsonb_build_object('id', v.user_id, 'role', v.operator_role,
                            'status', case when v.active then 'active' else 'deactivated' end);
end $$;

create or replace function api.platform_invitation_set_status(
  p_invitation uuid, p_status text, p_email text default null, p_tenant uuid default null
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v iam.platform_invitations%rowtype; v_id uuid; v_n integer;
begin
  if not private.is_platform_operator() then raise exception 'capability_denied' using errcode='42501'; end if;
  if (p_invitation is null) = (p_email is null or length(btrim(p_email)) = 0) then
    raise exception 'validation_failed' using errcode='22023',
      detail='give p_invitation, or p_email together with p_tenant';
  end if;
  if p_invitation is not null then
    v_id := p_invitation;
  else
    if p_tenant is null then
      raise exception 'validation_failed' using errcode='22023', detail='p_tenant is required with p_email';
    end if;
    -- An invitation still pending for that address is the one being acted on.
    select count(*), (array_agg(id))[1] into v_n, v_id from iam.platform_invitations
     where tenant_id = p_tenant and lower(email) = lower(btrim(p_email)) and status = 'pending';
    if v_n = 0 then
      select count(*), (array_agg(id))[1] into v_n, v_id from iam.platform_invitations
       where tenant_id = p_tenant and lower(email) = lower(btrim(p_email));
    end if;
    if v_n = 0 then raise exception 'invitation_not_found' using errcode='P0002'; end if;
    if v_n > 1 then raise exception 'ambiguous_invitation' using errcode='22023'; end if;
  end if;
  select * into v from iam.platform_invitations where id = v_id for update;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  if not ((v.status = 'pending' and p_status in ('revoked','pending'))
       or (v.status in ('revoked','expired') and p_status = 'pending')) then
    raise exception 'invalid_transition' using errcode='22023';
  end if;
  update iam.platform_invitations
     set status = p_status,
         issued_at = case when p_status = 'pending' then current_date else issued_at end,
         expires_at = case when p_status = 'pending' then current_date + 14 else expires_at end
   where id = v_id
   returning * into v;
  return jsonb_build_object('id', v.id, 'status', v.status, 'issuedAt', v.issued_at, 'expiresAt', v.expires_at);
end $$;

revoke all on function api.platform_exception_create(uuid,uuid,text,text,date,text) from public;
revoke all on function api.platform_entitlement_patch(uuid,uuid,text,integer,date,text) from public;
revoke all on function api.platform_operator_status(uuid,text,text) from public;
revoke all on function api.platform_invitation_set_status(uuid,text,text,uuid) from public;
grant execute on function api.platform_exception_create(uuid,uuid,text,text,date,text) to authenticated;
grant execute on function api.platform_entitlement_patch(uuid,uuid,text,integer,date,text) to authenticated;
grant execute on function api.platform_operator_status(uuid,text,text) to authenticated;
grant execute on function api.platform_invitation_set_status(uuid,text,text,uuid) to authenticated;

commit;

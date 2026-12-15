-- The platform administration mutations. Each asserts an active platform
-- operator, and the operator mutations additionally assert the owner, so a
-- subowner is refused server-side rather than by a hidden control.
begin;

create or replace function api.platform_company_update(
  p_tenant uuid, p_name text, p_name_ar text, p_industry text, p_region text, p_profile_complete boolean
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v core.tenants%rowtype;
begin
  if not private.is_platform_operator() then raise exception 'capability_denied' using errcode='42501'; end if;
  update core.tenants set
    name = coalesce(nullif(btrim(p_name), ''), name),
    name_ar = coalesce(p_name_ar, name_ar),
    industry_label = coalesce(p_industry, industry_label),
    region = coalesce(p_region, region),
    profile_complete = coalesce(p_profile_complete, profile_complete)
   where id = p_tenant returning * into v;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  return jsonb_build_object('id', v.id, 'code', v.code, 'name', v.name, 'nameAr', v.name_ar,
                            'industry', v.industry_label, 'region', v.region,
                            'profileComplete', v.profile_complete);
end $$;

create or replace function api.platform_company_status(p_tenant uuid, p_status text, p_reason text)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v core.tenants%rowtype;
begin
  if not private.is_platform_operator() then raise exception 'capability_denied' using errcode='42501'; end if;
  if p_reason is null or length(btrim(p_reason)) = 0 then
    raise exception 'reason_required' using errcode='22023';
  end if;
  if p_status not in ('active','suspended','closed') then
    raise exception 'validation_failed' using errcode='22023', detail='p_status must be active, suspended or closed';
  end if;
  update core.tenants set status = p_status where id = p_tenant returning * into v;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  insert into audit.events(tenant_id, actor_user_id, action_key, record_type, record_id, note, scope_kind)
  values (v.id, auth.uid(), 'platform.company.status.' || p_status, 'tenant', v.id, btrim(p_reason), 'tenant');
  return jsonb_build_object('id', v.id, 'code', v.code, 'status', v.status);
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

create or replace function api.platform_operator_add(p_name text, p_email text)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v iam.platform_operators%rowtype; v_user uuid;
begin
  if not private.is_platform_owner() then raise exception 'owner_only' using errcode='42501'; end if;
  if exists (select 1 from iam.platform_operators where lower(email) = lower(btrim(p_email))) then
    raise exception 'email_exists' using errcode='23505';
  end if;
  select id into v_user from auth.users where lower(email) = lower(btrim(p_email)) limit 1;
  if v_user is null then
    -- The operator row is keyed by the auth user and the database does not
    -- create identities. An address with no account is invited instead.
    raise exception 'validation_failed' using errcode='22023',
      detail = 'no auth user for that email; issue a platform invitation first';
  end if;
  insert into iam.platform_operators(user_id, operator_role, active, created_by, name, email, last_action_en, last_action_ar)
  values (v_user, 'subowner', true, auth.uid(), btrim(p_name), lower(btrim(p_email)),
          'Provisioned by Platform Owner', 'تم التهيئة بواسطة مالك المنصة')
  returning * into v;
  return jsonb_build_object('id', v.user_id, 'name', v.name, 'email', v.email,
                            'role', v.operator_role, 'mfaStatus', v.mfa_status, 'status', 'active');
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

revoke all on function api.platform_company_update(uuid,text,text,text,text,boolean) from public;
revoke all on function api.platform_company_status(uuid,text,text) from public;
revoke all on function api.platform_entitlement_patch(uuid,uuid,text,integer,date) from public;
revoke all on function api.platform_exception_create(uuid,uuid,text,text,date) from public;
revoke all on function api.platform_operator_add(text,text) from public;
revoke all on function api.platform_operator_status(uuid,text) from public;
revoke all on function api.platform_invitation_set_status(uuid,text) from public;
grant execute on function api.platform_company_update(uuid,text,text,text,text,boolean) to authenticated;
grant execute on function api.platform_company_status(uuid,text,text) to authenticated;
grant execute on function api.platform_entitlement_patch(uuid,uuid,text,integer,date) to authenticated;
grant execute on function api.platform_exception_create(uuid,uuid,text,text,date) to authenticated;
grant execute on function api.platform_operator_add(text,text) to authenticated;
grant execute on function api.platform_operator_status(uuid,text) to authenticated;
grant execute on function api.platform_invitation_set_status(uuid,text) to authenticated;

commit;

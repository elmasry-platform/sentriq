-- Rollback for 202612200036: put back the 202612150028 body of api.platform_entitlement_patch, so a company
-- with no plan row again answers entitlement_not_found and only an existing row can be switched. The setting
-- stays as 202612150043 left it - an empty search_path - because that hardening is not this migration's to
-- undo. No data is touched: this migration replaces a function body and nothing else.
begin;

create or replace function api.platform_entitlement_patch(
  p_tenant uuid, p_entitlement uuid, p_state text, p_duration_days integer, p_expires_date date,
  p_module_key text default null
) returns jsonb language plpgsql security definer set search_path = '' as $$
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

revoke all on function api.platform_entitlement_patch(uuid, uuid, text, integer, date, text) from public;
grant execute on function api.platform_entitlement_patch(uuid, uuid, text, integer, date, text) to authenticated;

commit;

X-- 152: the module switch creates the plan row a company never had, and the access grant it writes always ends.
--
-- His section 1 requirement: the platform owner selects each module a company gets, each explicitly, with a
-- one-year free default, and changes status and expiry at runtime. api.platform_entitlement_patch
-- (202612150028) resolved p_module_key only against core.tenant_entitlements, so a company provisioned before
-- any module selection - Nile Food, QA Co 1 - could never be given one: every call answered 404
-- entitlement_not_found "This company has no module row for that key", and the Module Availability screen had
-- nothing it could write. The screen shipped; the write path behind it did not exist.
--
-- Switching a module ON is now also how a plan row comes into existence: exactly the module the operator
-- named, at the catalogue's own key, for the one-year free default when no duration is given. Nothing else
-- creates: switching OFF a module the company does not hold is still entitlement_not_found, because there is
-- nothing to switch off, and a key that is not an enabled module in core.modules is module_not_found.
--
-- Two more faults in the same statement, both fixed here:
--   * core.entitlement_grants.expires_at is NOT NULL and has a starts_at < expires_at check, but the old
--     write passed NULL whenever the plan row had no expires_date, so enabling such a module raised a
--     constraint violation instead of switching it on. The grant now always carries an end date: the plan
--     row's expiry plus a day, or the one-year default when the row has none.
--   * switching a module off suspended its grant, and switching it back on did nothing, because the old
--     write only inserted a grant when none existed. A suspended platform grant is now reactivated with the
--     new expiry, so off-then-on restores access instead of leaving the screen enabled and the access dead.
--
-- private.has_module_entitlement reads core.entitlement_grants (tenant-level, status active, revoked_at null,
-- starts_at <= now() < expires_at), never core.tenant_entitlements, so the plan row and the grant are written
-- together and the screen cannot say enabled while the authorization model says module_not_entitled.
--
-- The function keeps the empty search_path 202612150043 gave it: a create or replace here that named
-- public, pg_temp again would quietly undo that hardening, and the security catalog check refuses a definer
-- routine with a non-empty path. Every table and helper below is schema-qualified for the same reason.
begin;

create or replace function api.platform_entitlement_patch(
  p_tenant uuid, p_entitlement uuid, p_state text, p_duration_days integer, p_expires_date date,
  p_module_key text default null
) returns jsonb language plpgsql security definer set search_path = '' as $$
declare v core.tenant_entitlements%rowtype; v_ent uuid; v_n integer; v_key text; v_days integer;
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
    v_key := btrim(p_module_key);
    -- The live row for the module wins over an older row for the same module.
    select count(*), (array_agg(id))[1] into v_n, v_ent from core.tenant_entitlements
     where tenant_id = p_tenant and module_key = v_key and state = 'enabled';
    if v_n = 0 then
      select count(*), (array_agg(id))[1] into v_n, v_ent from core.tenant_entitlements
       where tenant_id = p_tenant and module_key = v_key;
    end if;
    if v_n > 1 then raise exception 'ambiguous_entitlement' using errcode='22023'; end if;
    if v_n = 0 then
      -- A company that holds no row for the module has nothing to switch off, so only an enable creates.
      if p_state is distinct from 'enabled' then
        raise exception 'entitlement_not_found' using errcode='P0002';
      end if;
      if not exists (select 1 from core.modules m where m.module_key = v_key and m.enabled) then
        raise exception 'module_not_found' using errcode='22023';
      end if;
      v_days := coalesce(p_duration_days, 365);
      insert into core.tenant_entitlements(tenant_id, module_key, status, state, duration_days,
                                           granted_date, expires_date, changed_by)
      values (p_tenant, v_key, 'active', 'enabled', v_days, current_date,
              coalesce(p_expires_date, current_date + v_days), auth.uid())
      returning * into v;
      v_ent := v.id;
    end if;
  end if;
  if v.id is null then
    update core.tenant_entitlements set
      state = coalesce(p_state, state),
      duration_days = coalesce(p_duration_days, duration_days),
      expires_date = coalesce(p_expires_date, expires_date),
      status = case when coalesce(p_state, state) = 'enabled' then 'active' else 'suspended' end,
      changed_by = auth.uid()
     where id = v_ent and tenant_id = p_tenant
     returning * into v;
    if not found then raise exception 'not_found' using errcode='P0002'; end if;
  end if;
  -- Switching a module on has to switch the access on too. core.tenant_entitlements is the plan record;
  -- private.has_module_entitlement reads core.entitlement_grants, and the HSE plan row is keyed 'hse_core'
  -- while its grant is keyed 'hse'. The grant always ends: the plan row's expiry plus a day, or the one-year
  -- default when the row carries none.
  if v.state = 'enabled' then
    update core.entitlement_grants g
       set status = 'active',
           starts_at = least(g.starts_at, now()),
           expires_at = (coalesce(v.expires_date, current_date + coalesce(v.duration_days, 365)) + 1)::timestamptz
     where g.tenant_id = v.tenant_id and g.membership_id is null and g.revoked_at is null
       and g.source_kind = 'platform'
       and g.module_key = case when v.module_key = 'hse_core' then 'hse' else v.module_key end;
    if not found then
      insert into core.entitlement_grants(tenant_id, module_key, starts_at, expires_at, granted_by,
                                          reason, billing_treatment, source_kind, status, can_use, can_delegate)
      select v.tenant_id, case when v.module_key = 'hse_core' then 'hse' else v.module_key end,
             now(), (coalesce(v.expires_date, current_date + coalesce(v.duration_days, 365)) + 1)::timestamptz,
             auth.uid(), 'Enabled from the platform module switch', 'complimentary', 'platform', 'active', true, false
       where not exists (select 1 from core.entitlement_grants g
                          where g.tenant_id = v.tenant_id and g.membership_id is null and g.revoked_at is null
                            and g.module_key = case when v.module_key = 'hse_core' then 'hse' else v.module_key end);
    end if;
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

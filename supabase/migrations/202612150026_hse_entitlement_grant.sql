-- A provisioned company could not use HSE.
--
-- core.tenant_entitlements is the module availability table the journey's
-- screens read; it grants nothing. The authorization model reads
-- core.entitlement_grants (private.has_module_entitlement), and on the module
-- key 'hse', not 'hse_core'. Provisioning wrote only the first table, so a new
-- tenant had no HSE access at all.
--
-- Fix: provisioning writes both - the entitlement grant on 'hse' that the
-- authorization model reads, and the tenant_entitlements row the journey shows
-- - and every existing tenant whose hse_core row is live gets the matching
-- grant backfilled, so this repairs companies already provisioned rather than
-- only new ones.
begin;

insert into core.entitlement_grants
  (tenant_id, module_key, starts_at, expires_at, granted_by, reason, billing_treatment,
   source_kind, legacy_entitlement_id, status, can_use, can_delegate)
select e.tenant_id, 'hse',
       coalesce(e.granted_date::timestamptz, e.created_at),
       case when e.expires_date is null then null else (e.expires_date + 1)::timestamptz end,
       e.changed_by, 'Backfilled from the hse_core entitlement row', 'complimentary',
       'legacy_backfill', e.id, 'active', true, false
  from core.tenant_entitlements e
 where e.module_key = 'hse_core'
   and e.state = 'enabled'
   and not exists (select 1 from core.entitlement_grants g
                    where g.tenant_id = e.tenant_id and g.module_key = 'hse'
                      and g.membership_id is null and g.revoked_at is null);

create or replace function api.platform_company_provision(
  p_name text,
  p_name_ar text,
  p_code text,
  p_industry text,
  p_region text,
  p_superadmin_name text,
  p_superadmin_email text,
  p_client_request_id uuid
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare
  v_prior jsonb;
  v_tenant uuid;
  v_entitlement uuid;
  v_invitation uuid;
  v_grant uuid;
  v_actor uuid := auth.uid();
begin
  if not private.is_platform_operator() then
    raise exception 'capability_denied' using errcode = '42501';
  end if;
  if p_client_request_id is null then
    raise exception 'validation_failed' using errcode = '22023', detail = 'p_client_request_id is required';
  end if;

  select result into v_prior from iam.platform_request_keys
   where operation = 'platform_company_provision' and request_key = p_client_request_id;
  if v_prior is not null then
    return v_prior;
  end if;

  if exists (select 1 from core.tenants where lower(code) = lower(btrim(p_code))) then
    raise exception 'code_taken' using errcode = '23505';
  end if;

  insert into core.tenants (name, name_ar, code, industry_label, region, created_by,
                            profile_complete, timezone, active_since)
  values (btrim(p_name), nullif(btrim(p_name_ar), ''), upper(btrim(p_code)), p_industry, p_region, v_actor,
          true, 'Asia/Riyadh', to_char(current_date, 'YYYY-MM'))
  returning id into v_tenant;

  insert into core.tenant_entitlements (tenant_id, module_key, status, state, duration_days,
                                        granted_date, expires_date, changed_by)
  values (v_tenant, 'hse_core', 'active', 'enabled', 365,
          current_date, current_date + 365, v_actor)
  returning id into v_entitlement;

  -- The grant the authorization model actually reads. Without this the tenant
  -- exists but every HSE call fails closed.
  insert into core.entitlement_grants
    (tenant_id, module_key, starts_at, expires_at, granted_by, reason, billing_treatment,
     source_kind, legacy_entitlement_id, status, can_use, can_delegate)
  values (v_tenant, 'hse', now(), (current_date + 365)::timestamptz, v_actor,
          'Provisioned with hse_core', 'complimentary', 'platform', null,
          'active', true, false)
  returning id into v_grant;

  insert into iam.platform_invitations (recipient_name, email, tenant_id, role_scope,
                                        issued_at, expires_at, status, created_by)
  values (btrim(p_superadmin_name), lower(btrim(p_superadmin_email)), v_tenant, 'company_superadmin',
          current_date, current_date + 14, 'pending', v_actor)
  returning id into v_invitation;

  v_prior := jsonb_build_object('id', v_tenant, 'code', upper(btrim(p_code)),
                                'entitlementId', v_entitlement, 'invitationId', v_invitation,
                                'grantId', v_grant);

  insert into iam.platform_request_keys (operation, request_key, tenant_id, result)
  values ('platform_company_provision', p_client_request_id, v_tenant, v_prior);

  insert into audit.events (tenant_id, actor_user_id, action_key, record_type, record_id, summary, scope_kind)
  values (v_tenant, v_actor, 'platform.company.provision', 'tenant', v_tenant,
          jsonb_build_object('code', upper(btrim(p_code))), 'tenant');

  return v_prior;
end $$;

revoke all on function api.platform_company_provision(text, text, text, text, text, text, text, uuid) from public;
grant execute on function api.platform_company_provision(text, text, text, text, text, text, text, uuid) to authenticated;

commit;

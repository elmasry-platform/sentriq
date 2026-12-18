-- What the platform control plane was not telling the truth about, and one piece of history worth writing down.
--
-- 1. The Superadmin invitation provisioning claims to write is missing on staging. Repository file
--    202612150026 inserts it into iam.platform_invitations right before it returns; the deployed function on
--    staging created the tenant and the entitlement but wrote no invitation, which is why a company created from
--    the product's own screen has no invitee anywhere. The file was amended after staging applied it, and an
--    applied migration must never be edited: from this migration on, a change is a new file. This restates the
--    function as the repository has it, and records the invitee on the tenant so the company screen can name them.
--
--    There is no honest backfill for companies already provisioned this way: the deployed body discarded the
--    Superadmin's address, so the address is not stored anywhere to invite. Those companies need an invitation
--    issued from the Platform Invitations screen, which writes a real pending row.
--
-- 2. api.v_company_entitlements is a security_invoker view over core.tenant_entitlements, so a platform operator
--    - who by design holds no membership - reads no rows and every company screen shows no modules at all. The
--    company register was moved to a definer RPC for the same reason (api.platform_list_companies); this adds
--    the matching read for entitlements, gated on the platform operator and on the tenant it is asked about.
begin;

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

  -- The company screen names its Superadmin from this column; no path ever wrote it, so every company
  -- showed an em dash even when it held a live invitation.
  update core.tenants set primary_superadmin_email = lower(btrim(p_superadmin_email)) where id = v_tenant;

  v_prior := jsonb_build_object('id', v_tenant, 'code', upper(btrim(p_code)),
                                'entitlementId', v_entitlement, 'invitationId', v_invitation,
                                'grantId', v_grant);

  insert into iam.platform_request_keys (operation, request_key, tenant_id, result)
  values ('platform_company_provision', p_client_request_id, v_tenant, v_prior);

  insert into audit.events (tenant_id, actor_user_id, action_key, record_type, record_id, summary, scope_kind)
  values (v_tenant, v_actor, 'platform.company.provision', 'tenant', v_tenant,
          jsonb_build_object('code', upper(btrim(p_code)), 'superadminEmail', lower(btrim(p_superadmin_email))), 'tenant');

  return v_prior;
end $$;

revoke all on function api.platform_company_provision(text, text, text, text, text, text, text, uuid) from public;
grant execute on function api.platform_company_provision(text, text, text, text, text, text, text, uuid) to authenticated;

-- Entitlements for one company, as the platform register shows them. Reads are open to any active operator,
-- exactly like the register itself; the caller must name the company.
create or replace function api.platform_list_company_entitlements(p_tenant uuid)
returns table (
  id uuid,
  tenant_id uuid,
  module_key text,
  name text,
  name_ar text,
  state text,
  duration_days integer,
  granted_date date,
  expires_date date
)
language plpgsql
stable
security definer
set search_path = ''
as $fn$
begin
  if not private.is_platform_operator() then
    raise exception 'capability_denied' using errcode = '42501';
  end if;
  if p_tenant is null then
    raise exception 'validation_failed' using errcode = '22023', detail = 'p_tenant is required';
  end if;
  if not exists (select 1 from core.tenants t where t.id = p_tenant) then
    raise exception 'not_found' using errcode = 'P0002';
  end if;

  return query
  select e.id, e.tenant_id, e.module_key, m.label, coalesce(m.label_ar, m.label),
         e.state, e.duration_days, e.granted_date, e.expires_date
    from core.tenant_entitlements e
    left join core.modules m on m.module_key = e.module_key
   where e.tenant_id = p_tenant
   order by e.module_key;
end
$fn$;

revoke all on function api.platform_list_company_entitlements(uuid) from public;
revoke all on function api.platform_list_company_entitlements(uuid) from anon;
grant execute on function api.platform_list_company_entitlements(uuid) to authenticated;

commit;

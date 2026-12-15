-- Idempotency for the two platform creates. Every create call carries an
-- Idempotency-Key, and without a stored key the header is decorative: a retried
-- provision would create a second company. The key is recorded in the same
-- transaction as the row it produced, under a unique constraint, so a repeat
-- returns the original result instead of creating anything.
begin;

create table if not exists iam.platform_request_keys (
  id uuid primary key default gen_random_uuid(),
  operation text not null,
  request_key uuid not null,
  tenant_id uuid references core.tenants(id) on delete restrict,
  result jsonb not null,
  created_at timestamptz not null default now(),
  unique (operation, request_key)
);

alter table iam.platform_request_keys enable row level security;
revoke insert, update, delete, truncate on iam.platform_request_keys from authenticated, anon;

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

  insert into iam.platform_invitations (recipient_name, email, tenant_id, role_scope,
                                        issued_at, expires_at, status, created_by)
  values (btrim(p_superadmin_name), lower(btrim(p_superadmin_email)), v_tenant, 'company_superadmin',
          current_date, current_date + 14, 'pending', v_actor)
  returning id into v_invitation;

  v_prior := jsonb_build_object('id', v_tenant, 'code', upper(btrim(p_code)),
                                'entitlementId', v_entitlement, 'invitationId', v_invitation);

  insert into iam.platform_request_keys (operation, request_key, tenant_id, result)
  values ('platform_company_provision', p_client_request_id, v_tenant, v_prior);

  insert into audit.events (tenant_id, actor_user_id, action_key, record_type, record_id, summary, scope_kind)
  values (v_tenant, v_actor, 'platform.company.provision', 'tenant', v_tenant,
          jsonb_build_object('code', upper(btrim(p_code))), 'tenant');

  return v_prior;
end $$;

create or replace function api.platform_invitation_issue(
  p_recipient_name text,
  p_email text,
  p_tenant uuid,
  p_role_scope text,
  p_client_request_id uuid
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare
  v_prior jsonb;
  v_id uuid;
  v_actor uuid := auth.uid();
begin
  if not private.is_platform_operator() then
    raise exception 'capability_denied' using errcode = '42501';
  end if;
  if p_client_request_id is null then
    raise exception 'validation_failed' using errcode = '22023', detail = 'p_client_request_id is required';
  end if;

  select result into v_prior from iam.platform_request_keys
   where operation = 'platform_invitation_issue' and request_key = p_client_request_id;
  if v_prior is not null then
    return v_prior;
  end if;

  if not exists (select 1 from core.tenants where id = p_tenant) then
    raise exception 'company_not_found' using errcode = 'P0002';
  end if;

  insert into iam.platform_invitations (recipient_name, email, tenant_id, role_scope,
                                        issued_at, expires_at, status, created_by)
  values (btrim(p_recipient_name), lower(btrim(p_email)), p_tenant, p_role_scope,
          current_date, current_date + 14, 'pending', v_actor)
  returning id into v_id;

  v_prior := jsonb_build_object('id', v_id, 'tenantId', p_tenant,
                                'recipientName', btrim(p_recipient_name),
                                'email', lower(btrim(p_email)),
                                'roleScope', p_role_scope,
                                'issuedAt', current_date,
                                'expiresAt', current_date + 14,
                                'status', 'pending');

  insert into iam.platform_request_keys (operation, request_key, tenant_id, result)
  values ('platform_invitation_issue', p_client_request_id, p_tenant, v_prior);

  return v_prior;
end $$;

revoke all on function api.platform_company_provision(text, text, text, text, text, text, text, uuid) from public;
revoke all on function api.platform_invitation_issue(text, text, uuid, text, uuid) from public;
grant execute on function api.platform_company_provision(text, text, text, text, text, text, text, uuid) to authenticated;
grant execute on function api.platform_invitation_issue(text, text, uuid, text, uuid) to authenticated;

commit;

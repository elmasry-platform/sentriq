-- A provisioned company's invitation was written where nobody could see it or accept it.
--
-- api.platform_company_provision still wrote iam.platform_invitations, the table 202612150059 retired: it has no token
-- column, nothing accepts from it, and the platform register reads iam.invitations. So a company created from the
-- product's own screen got an invitation row that the Platform Invitations screen never showed and no invitee could
-- ever accept - which is exactly what an owner sees as "the invitation never came out".
--
-- This routes provisioning through private.insert_invitation, the one function that mints a token and writes the live
-- table (origin 'platform'), exactly as api.platform_invitation_issue already does. The company, its entitlement, its
-- grant, the invitee recorded on the tenant and the audit event are unchanged.
--
-- It also copies forward the invitations that are stranded in the dead table, conservatively: only for a company that
-- holds no platform invitation in the live table at all, only where the old row carries a real address, and each one
-- recorded with a reason that says where it came from. A company that already has one is never given a second.
--
-- The expiry is the old row's own, never a fresh window. Each carried invitation keeps the moment it was already due
-- to expire: the time-to-live handed over is that row's expires_at minus now, floored at zero. So an invitation that
-- had already expired arrives expired - it shows in the register as expired and cannot be accepted - and one that was
-- still open keeps only the days it had left. A migration must never hand anybody extra time to accept an invitation.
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
) returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v_prior jsonb;
  v_tenant uuid;
  v_entitlement uuid;
  v_invitation uuid;
  v_inserted record;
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

  -- The invitation has to be the kind that can be accepted, so it is minted by the one function that mints a token
  -- and writes iam.invitations (origin 'platform'). iam.platform_invitations has no token column and nothing accepts
  -- from it, so a row written there was an invitation nobody could see in the register and nobody could use.
  select * into v_inserted from private.insert_invitation(
    v_tenant, lower(btrim(p_superadmin_email)), btrim(p_superadmin_name), 'company_superadmin',
    interval '14 days', '[]'::jsonb, 'Provisioned with the company', 'platform', v_actor);
  v_invitation := v_inserted.invitation_id;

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

-- The stranded rows: one platform invitation per company that has none in the live table.
do $$
declare
  r record;
  v_created integer := 0;
  v_skipped integer := 0;
begin
  for r in
    select distinct on (p.tenant_id) p.tenant_id, p.email, p.recipient_name, p.role_scope, p.expires_at, t.created_by
      from iam.platform_invitations p
      join core.tenants t on t.id = p.tenant_id
     where nullif(btrim(p.email), '') is not null
       and not exists (select 1 from iam.invitations i
                        where i.tenant_id = p.tenant_id and i.origin = 'platform')
     order by p.tenant_id, p.issued_at desc
  loop
    begin
      perform private.insert_invitation(
        r.tenant_id, lower(btrim(r.email)), coalesce(nullif(btrim(r.recipient_name), ''), r.email),
        coalesce(r.role_scope, 'company_superadmin'),
        greatest(r.expires_at::timestamptz - now(), interval '0'), '[]'::jsonb,
        'Carried forward from the retired platform invitation table', 'platform', coalesce(auth.uid(), r.created_by));
      v_created := v_created + 1;
    exception when others then
      v_skipped := v_skipped + 1;
      raise notice 'invitation not carried forward for tenant % (%): %', r.tenant_id, r.email, sqlerrm;
    end;
  end loop;
  raise notice 'platform invitations carried forward: %, skipped: %', v_created, v_skipped;
end
$$;

revoke all on function api.platform_company_provision(text, text, text, text, text, text, text, uuid) from public;
grant execute on function api.platform_company_provision(text, text, text, text, text, text, text, uuid) to authenticated;

commit;

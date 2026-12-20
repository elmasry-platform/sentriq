-- 115: a platform subowner may enter a company too.
--
-- api.platform_enter_company (099) admitted only private.is_platform_owner(), so every other operator role was refused
-- with 42501 from a route that had already passed its own operator guard. Measured on staging: the platform_subowner
-- account answered POST /v1/platform/companies/{id}/enter with 403 capability_denied while GET /v1/me said
-- platformRole "platform_subowner" and the console's own operator reads worked. The owner's decision is that any active
-- platform operator may enter a company read-only.
--
-- The gate becomes private.is_platform_operator(). Everything else is unchanged: the same iam.platform_owner_sessions
-- row and eight-hour expiry, the same refusal for an unknown or an inactive company, the same platform.company.enter
-- audit event, and the same separation that keeps an operator out of company membership (private.is_platform_owner and
-- private.guard_operator_membership_separation are not touched). The event now carries the operator's role, so a
-- subowner's entry is as attributable as an owner's.
begin;

create or replace function api.platform_enter_company(p_tenant uuid)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $fn$
declare
  v_actor uuid := auth.uid();
  v_tenant core.tenants%rowtype;
  v_expires_at timestamptz;
  v_role text;
begin
  if not private.is_platform_operator() then
    raise exception 'capability_denied' using errcode = '42501';
  end if;
  select p.operator_role into v_role
    from iam.platform_operators p
   where p.user_id = v_actor and p.active
   limit 1;
  if p_tenant is null then
    raise exception 'validation_failed' using errcode = '22023', detail = 'p_tenant is required';
  end if;

  select * into v_tenant from core.tenants t where t.id = p_tenant;
  if v_tenant.id is null then
    raise exception 'not_found' using errcode = 'P0002';
  end if;
  if v_tenant.status <> 'active' then
    raise exception 'company_not_active' using errcode = '22023', detail = 'only an active company can be entered';
  end if;

  -- The grant, then the record of it. The session is what api.authorize and api.my_capabilities read; the audit
  -- event is what says who entered, and in which operator role. Both in the same transaction, so an entry cannot be
  -- recorded without granting and cannot grant without being recorded.
  insert into iam.platform_owner_sessions (operator_user_id, tenant_id, entered_at, expires_at)
  values (v_actor, p_tenant, now(), now() + interval '8 hours')
  returning expires_at into v_expires_at;

  insert into audit.events (tenant_id, actor_user_id, action_key, record_type, record_id, summary, scope_kind)
  values (p_tenant, v_actor, 'platform.company.enter', 'tenant', p_tenant,
          jsonb_build_object('access', 'platform_owner_read_only', 'code', v_tenant.code,
                             'session_expires_at', v_expires_at, 'operator_role', coalesce(v_role, 'unknown')),
          'tenant');

  return jsonb_build_object('tenantId', v_tenant.id, 'name', v_tenant.name, 'code', v_tenant.code,
                            'access', 'platform_owner_read_only', 'enteredAt', now(),
                            'expiresAt', v_expires_at);
end
$fn$;

revoke all on function api.platform_enter_company(uuid) from public;
revoke all on function api.platform_enter_company(uuid) from anon;
grant execute on function api.platform_enter_company(uuid) to authenticated;

commit;

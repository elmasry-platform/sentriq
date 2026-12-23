-- SEC-06: require company entry and module entitlement for platform reads.
begin;

create or replace function api.assert_tenant_id(p_tenant uuid)
returns void language plpgsql stable security definer set search_path = '' as $f$
begin
  if private.can_access_tenant(p_tenant) is not true then
    raise exception 'capability_denied' using errcode = '42501';
  end if;
end $f$;

create or replace function private.hse_company_wide(p_tenant uuid)
returns boolean language sql stable security definer set search_path = '' as $f$
  select (private.is_platform_operator() and private.can_access_tenant(p_tenant)) or exists (
    select 1 from iam.memberships m join core.tenants t on t.id = m.tenant_id
     where m.tenant_id = p_tenant and m.user_id = auth.uid() and m.status = 'active' and t.status = 'active'
       and m.member_role = 'company_superadmin')
$f$;

create or replace function private.hse_dashboard_sites(p_tenant uuid)
returns uuid[] language plpgsql stable security definer set search_path = '' as $f$
declare v_sites uuid[] := private.hse_accessible_sites(p_tenant); v_out uuid[];
begin
  if private.is_platform_operator() then
    if api.authorize(p_tenant, 'hse.dashboard.read', 'read') is not true then
      raise exception 'capability_denied' using errcode = '42501', detail = 'hse.dashboard.read';
    end if;
    return v_sites;
  end if;
  if private.hse_company_wide(p_tenant) then return v_sites; end if;
  v_out := array(select s.id from core.sites s
                  where s.tenant_id = p_tenant and s.id = any (v_sites)
                    and private.people_scope_allowed(p_tenant, private.current_membership_id(p_tenant), s.id, s.org_unit_id));
  return v_out || private.hse_sites_allowed(p_tenant, array['hse.dashboard.read', 'hse.findings.read', 'hse.inspections.read', 'hse.actions.read'], v_out);
end $f$;

create or replace function private.hse_report_sites(p_tenant uuid)
returns uuid[] language plpgsql stable security definer set search_path = '' as $f$
declare v_sites uuid[];
begin
  perform api.assert_tenant_id(p_tenant);
  if private.is_platform_operator() then
    if api.authorize(p_tenant, 'hse.reports.read', 'read') is not true then
      raise exception 'capability_denied' using errcode = '42501', detail = 'hse.reports.read';
    end if;
    return private.hse_accessible_sites(p_tenant);
  end if;
  v_sites := private.hse_sites_allowed(p_tenant, array['hse.reports.read']);
  if cardinality(v_sites) = 0
     and not private.can_access_hse(p_tenant, 'hse.reports.read', null::uuid, false, null::text, null::uuid) then
    raise exception 'capability_denied' using errcode = '42501', detail = 'hse.reports.read';
  end if;
  return v_sites;
end $f$;

create or replace function private.assert_hse_dashboard(p_tenant uuid)
returns void language plpgsql stable security definer set search_path = '' as $f$
begin
  if private.is_platform_operator() then
    if api.authorize(p_tenant, 'hse.dashboard.read', 'read') is true then return; end if;
    raise exception 'capability_denied' using errcode = '42501', detail = 'hse.dashboard.read';
  end if;
  if private.can_access_hse(p_tenant, 'hse.dashboard.read', null::uuid, false, null::text, null::uuid)
     or coalesce((select r.allowed from api.route_authorize(p_tenant, private.current_membership_id(p_tenant), 'hse.dashboard.read', 'read') r limit 1), false)
     or cardinality(private.hse_sites_allowed(p_tenant, array['hse.dashboard.read'])) > 0 then
    return;
  end if;
  raise exception 'capability_denied' using errcode = '42501', detail = 'hse.dashboard.read';
end $f$;

commit;

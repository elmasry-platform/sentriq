-- 202612230001: the company's status, and its entitlement, decide a superadmin's capability too.
--
-- private.journey_can decides every journey RPC - sites, org units, people, engagements, access rules,
-- member lifecycle, forms and inspections. It resolved the caller like this:
--
--   select m.id, m.member_role from iam.memberships m
--    where m.tenant_id = p_tenant and m.user_id = auth.uid() and m.status = 'active' limit 1;
--   if v_membership is null then return false; end if;
--   if v_role = 'company_superadmin' then return true; end if;      -- <-- returned here
--   return coalesce(private.phase1_permission_allowed(...), false);
--
-- Two defects in that one shortcut, both measured on a disposable tenant, not inferred:
--
-- 1. It never asked whether the company is open. The membership lookup does not join core.tenants, and the
--    superadmin line returns before phase1_permission_allowed - which is the only status-gated arm in the
--    function. So an employee of a suspended company was refused correctly while the superadmin, the one
--    member who can do everything, kept access: api.site_create and api.org_unit_create both succeeded as
--    a suspended company's superadmin, and core.org_units stayed readable through phase1_org_select's
--    private.can_manage_structure arm. Those RPCs are SECURITY DEFINER, so the RLS policies that do refuse
--    a suspended company never ran for them.
--
-- 2. It never asked whether the company is ENTITLED to what was being asked. His 24 Nov rule is that a
--    superadmin's default access is full access to all COMPANY-ENTITLED capabilities; the shortcut granted
--    access to every capability, including the ones the company does not buy.
--
-- The shortcut itself is not a privilege bug and it is not deleted here. private.phase1_permission_allowed
-- builds its catalog lookup with a hard filter - `where pc.module_key = 'hse'` - so it answers false for
-- core.structure.manage (module 'core'), iam.access_rules.manage and iam.members.lifecycle (module 'iam')
-- for every caller, superadmin or not, in a perfectly healthy company. Deleting the shortcut would take
-- site creation, org units, access rules and member lifecycle away from every company admin on the
-- platform. So the shortcut stays, and gains both conditions explicitly.
--
-- What is deliberately unchanged: the platform-operator arm at the top (the control plane is not a company
-- member and must keep managing the company), and the phase-1 arm at the bottom, which already asks for
-- both the tenant status and the module entitlement.
--
-- Structural modules ('core', 'iam') stay held by definition. Nothing in the product grants or withholds
-- them, there is no 'iam' module row in core.modules at all, and requiring an entitlement for them would
-- deny access rules and member lifecycle to every company that has ever existed - the same outage in the
-- other direction. A sellable module is the one that appears in core.modules, and that one must be held.
--
-- An unknown permission key fails closed: a typo must not become a permission.
--
-- The function keeps `set search_path = ''` (202612150043 set it, and a create-or-replace that names a path would
-- silently undo it); every reference below is schema-qualified for that reason.
--
-- Rollback: supabase/rollbacks/202612230001_journey_can_tenant_status_and_entitlement.rollback.sql
begin;

create or replace function private.journey_can(p_tenant uuid, p_key text, p_site uuid default null)
returns boolean language plpgsql stable security definer set search_path = '' as $$
declare
  v_membership uuid;
  v_role text;
  v_module text;
begin
  if private.is_platform_operator() then return true; end if;

  -- The company must be open: this join is the whole of defect 1.
  select m.id, m.member_role into v_membership, v_role
    from iam.memberships m
    join core.tenants t on t.id = m.tenant_id and t.status = 'active'
   where m.tenant_id = p_tenant and m.user_id = auth.uid() and m.status = 'active'
   limit 1;
  if v_membership is null then return false; end if;

  if v_role = 'company_superadmin' then
    -- Defect 2: a superadmin holds what the COMPANY is entitled to, not everything.
    select pc.module_key into v_module
      from iam.permission_catalog pc
     where pc.permission_key = p_key and pc.enabled;
    if v_module is null then return false; end if;                        -- unknown key fails closed
    if v_module in ('core', 'iam')                                        -- structural: held by definition
       or not exists (select 1 from core.modules cm where cm.module_key = v_module) then
      return true;
    end if;
    return private.has_module_entitlement(p_tenant, v_module);
  end if;

  return coalesce(private.phase1_permission_allowed(p_tenant, p_key, p_site, null, true, null, null), false);
end $$;

revoke all on function private.journey_can(uuid, text, uuid) from public;
revoke all on function private.journey_can(uuid, text, uuid) from anon;

commit;

-- 114: reading the org-unit tree mirrors the permission that writes it.
--
-- phase1_org_select (20261122174242) asks
--   private.phase1_permission_allowed(tenant_id,'view_all',null,id,false)
-- and the fourth argument is the row's own id, so it lands in p_org_unit_id. Inside, private.people_scope_allowed then
-- requires an active iam.org_unit_access row for that exact unit. Nothing in the product creates those rows, so a
-- company_admin who can create and edit units - the write path gates on private.journey_can(tenant,'core.structure.manage'),
-- a different check - reads an empty tree while the units exist. Measured on staging: the same session created units
-- (409 code_taken for the five that exist) and read {"items":[]}, while the sites list returned rows because site_access
-- is provisioned.
--
-- The policy keeps both of its existing predicates unchanged and ORs the check the write path already uses. Whoever can
-- create or edit the tree can see it; no member gains a row they could not see before, and a member scoped to one unit
-- still sees only what their grants and their scope allow. No other policy, function, grant or row is touched.
--
-- The write check cannot be referenced from a policy as it stands: every function created in schema private has EXECUTE
-- revoked from authenticated by the default privileges set in 20261122174229, and private.journey_can carries no grant
-- of its own, so a policy naming it fails the read for every caller with 42501. private.can_manage_structure below asks
-- that one question and nothing else, security definer, executable by authenticated and no other API role, so the
-- evaluator itself is not handed to API callers.
begin;

create or replace function private.can_manage_structure(p_tenant_id uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce(private.journey_can(p_tenant_id, 'core.structure.manage'), false)
$$;

revoke all on function private.can_manage_structure(uuid) from public, anon, service_role;
grant execute on function private.can_manage_structure(uuid) to authenticated;

drop policy if exists phase1_org_select on core.org_units;
create policy phase1_org_select on core.org_units for select to authenticated
 using(private.phase1_permission_allowed(tenant_id,'view_all',null,id,false)
    or private.phase1_permission_allowed(tenant_id,'scope_assign',null,id,true)
    or private.can_manage_structure(tenant_id));

commit;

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
begin;

drop policy if exists phase1_org_select on core.org_units;
create policy phase1_org_select on core.org_units for select to authenticated
 using(private.phase1_permission_allowed(tenant_id,'view_all',null,id,false)
    or private.phase1_permission_allowed(tenant_id,'scope_assign',null,id,true)
    or private.journey_can(tenant_id,'core.structure.manage'));

commit;

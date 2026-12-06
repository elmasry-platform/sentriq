-- 202612060001 (security P0): platform permission checks become default-deny.
--
-- Before: migration 202611250031 made private.platform_permission_allowed default-ALLOW for Sub-owners
-- (no row = allowed; only an explicit granted=false row withdrew a power). That was the Owner's recorded
-- product decision of 2026-11-24, but it means a permission key that has no row for a Sub-owner is open to
-- that Sub-owner. On recovera (read-only catalog check, 2026-12-06): 19 catalog keys, 14 explicit granted=true
-- rows, 0 deny rows, so delegation.review, delegation.revoke, member.entitlements, member.permissions and
-- superadmin.capability were effectively held by the Sub-owner without ever being granted.
--
-- After: a Sub-owner holds a key only while an explicit granted=true row exists for (user, key) AND the key is
-- in iam.platform_permission_catalog. A missing row, a granted=false row, a NULL key, an unknown key and an
-- inactive operator are all denied. Owner stays allowed for every catalog key.
-- The AAL (MFA) clause is carried over unchanged from migration 057.
--
-- Data: NO rows are inserted, updated or deleted. Existing explicit grants keep working exactly as they do now.
-- The five ungranted keys are NOT granted here. Whether a Sub-owner should hold them is an Owner decision
-- (the Owner can grant any of them through api.set_subowner_platform_permission).
--
-- Not changed on purpose: private.initialize_subowner_permissions() still seeds only company.lifecycle for a
-- NEW Sub-owner. Under default-deny a newly created Sub-owner therefore starts with company.lifecycle only and
-- the Owner grants the rest. Changing that seed list is an Owner decision.

create or replace function private.platform_permission_allowed(p_key text, p_actor uuid default null::uuid)
 returns boolean
 language sql
 stable security definer
 set search_path to ''
as $function$
 select p_key is not null
   and exists(select 1 from iam.platform_permission_catalog c where c.permission_key=p_key)
   and exists(select 1 from iam.platform_operators o where o.user_id=coalesce(p_actor,private.request_actor_id()) and o.active
  and (o.operator_role='owner'
   or (o.operator_role='subowner' and exists(select 1 from iam.platform_permission_grants g
        where g.user_id=o.user_id and g.permission_key=p_key and g.granted is true))))
   and (p_actor is distinct from private.request_actor_id() and p_actor is not null or private.platform_aal_ok())
$function$;

revoke all on function private.platform_permission_allowed(text,uuid) from public, anon, authenticated, service_role;

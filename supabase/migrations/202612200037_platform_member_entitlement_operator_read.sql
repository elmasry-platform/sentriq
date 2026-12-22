-- 153: a platform operator holding member.entitlements can read the memberships it has to name.
--
-- His 24 Nov spec puts individual entitlement exceptions in the platform's hands: the Owner, or a Subowner
-- granted member.entitlements, names one membership and gives it a module or a feature the company does not
-- subscribe to. api.platform_set_member_entitlement and api.platform_revoke_member_entitlement resolve that
-- membership with a plain read of iam.memberships.
--
-- iam.memberships has row level security forced, so the read is filtered for the table owner too, and the
-- current policy (202611250054_admin_sees_lower_members) admits only the member themselves, a company manager,
-- or a company admin reading an employee. A platform operator is by design none of those, so inside those
-- SECURITY DEFINER functions the target row is invisible: v_target comes back null and every call raises
-- platform_member_entitlement_target_invalid. The feature has never been usable by the only people allowed to
-- use it. The same filtered read also makes api.platform_list_companies report member_count 0 for every
-- company, silently.
--
-- The earlier policy (20261122174208) did admit private.is_platform_operator(); 20261122174252 rewrote the
-- policy without that arm. This restores the ability, but narrower than before: not every operator, only one
-- who actually holds member.entitlements - the Owner, or a Subowner the Owner has granted it to - and only for
-- reading. No write path is added: writes still go through the RPCs, which keep their own guards and audit.
--
-- The arm cannot call private.platform_permission_allowed directly. RLS predicates are evaluated as the
-- querying role, and that function is revoked from authenticated (202611250028 line 69, and a create-or-replace
-- keeps the revocation). Called raw in the policy it raised permission denied for every member whose query
-- reached a row the first arms did not match - own-row reads short-circuited and survived, roster reads aborted.
-- The wrapper below takes no arguments, so it can answer only about the caller and nothing about anyone else,
-- which is what makes granting it to authenticated safe.
begin;

create or replace function private.is_entitlement_operator()
returns boolean language sql stable security definer set search_path = '' as $fn$
  select private.is_platform_operator() and private.platform_permission_allowed('member.entitlements')
$fn$;

revoke all on function private.is_entitlement_operator() from public, anon, service_role;
grant execute on function private.is_entitlement_operator() to authenticated;

drop policy if exists membership_read on iam.memberships;
create policy membership_read on iam.memberships for select to authenticated
 using ((user_id = (select auth.uid()))
        or private.can_manage_tenant(tenant_id)
        or (member_role = 'employee' and private.is_active_company_admin(tenant_id))
        or private.is_entitlement_operator());

commit;

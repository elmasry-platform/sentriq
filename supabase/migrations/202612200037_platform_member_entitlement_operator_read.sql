-- 153: a platform operator holding member.entitlements can read the memberships it has to name.
--
-- His 24 Nov spec puts individual entitlement exceptions in the platform's hands: the Owner, or a Subowner
-- granted member.entitlements, names one membership and gives it a module or a feature the company does not
-- subscribe to. api.platform_set_member_entitlement and api.platform_revoke_member_entitlement resolve that
-- membership with a plain read of iam.memberships inside a SECURITY DEFINER function.
--
-- iam.memberships has row level security forced, and membership_read (202611250054) is "for select to
-- authenticated". A SECURITY DEFINER function runs as its owner - postgres - and a role-targeted policy does not
-- apply to postgres at all, so with RLS forced the read matches no policy and returns zero rows however the
-- USING clause is written. That is why v_target comes back null and every call raises
-- platform_member_entitlement_target_invalid: the feature has never been usable by the only people allowed to
-- use it, and api.platform_list_companies reports member_count 0 for every company, silently.
--
-- So the arm cannot live in membership_read. It goes in a second policy addressed "to public", which does reach
-- the definer's role. Policies are OR'ed, so the member, manager and company-admin arms are untouched and no
-- member's roster read changes: this adds a way in for one operator and removes nothing from anyone else.
--
-- The predicate takes no arguments, so it can answer only about the caller and never about another operator's
-- powers, which is what makes granting it to authenticated safe. Read-only: writes still go through the RPCs,
-- which keep their own guards and audit.
begin;

create or replace function private.is_entitlement_operator()
returns boolean language sql stable security definer set search_path = '' as $fn$
  select private.is_platform_operator() and private.platform_permission_allowed('member.entitlements')
$fn$;

revoke all on function private.is_entitlement_operator() from public, anon, service_role;
grant execute on function private.is_entitlement_operator() to authenticated;

drop policy if exists membership_read_platform_operator on iam.memberships;
create policy membership_read_platform_operator on iam.memberships for select to public
 using (private.is_entitlement_operator());

commit;

-- The TEST owner auth user has no membership in any company, so the app has nothing to open for
-- it: /v1/me has no person, /v1/me/tenants has no company. Nothing in the chain creates a
-- membership when an auth user appears (there is no trigger on auth.users), and membership rows
-- only come from invitation acceptance or a tenant-creation RPC, so an account that was created
-- without an accepted invitation lands with nothing attached. This attaches the account the way an
-- accepted Superadmin invitation would have.
--
-- TEST project only, by construction: the tenant and the user are the TEST ones. It grants no
-- platform role, so the account is a company Superadmin and nothing more.
begin;

insert into iam.memberships(tenant_id, user_id, member_role, status, email, display_name)
select 'c9c55555-2c22-437d-b285-718f02e16ead', 'ccbd624d-2176-4c16-b173-b9f8de9c02ee',
       'company_superadmin', 'active', 'mohamed.owner@sentriq-test.invalid', 'Mohamed Elmasry'
 where exists (select 1 from core.tenants t where t.id = 'c9c55555-2c22-437d-b285-718f02e16ead')
   and exists (select 1 from auth.users u where u.id = 'ccbd624d-2176-4c16-b173-b9f8de9c02ee')
on conflict (tenant_id, user_id) do update
  set member_role = 'company_superadmin', status = 'active',
      email = coalesce(iam.memberships.email, excluded.email),
      display_name = coalesce(iam.memberships.display_name, excluded.display_name),
      updated_at = now()
  where iam.memberships.status <> 'active' or iam.memberships.member_role <> 'company_superadmin';

commit;

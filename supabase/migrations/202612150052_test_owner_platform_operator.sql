-- The TEST owner account mohamed.owner@sentriq-test.invalid is meant to hold platform authority
-- over every company, not membership of one. A platform operator is a row in
-- iam.platform_operators: private.is_platform_operator() is that row with active = true plus the
-- AAL check, and it is the only thing api.platform_list_companies and the other platform RPCs ask
-- for. private.platform_permission_allowed() then treats an owner as allowed everywhere and a
-- subowner as allowed unless a grant row denies the key, so a subowner with no grants reads and
-- manages through the platform surface.
--
-- The single active owner is taken: the unique index platform_single_active_owner allows one, and
-- the check constraint (operator_role = 'owner') = (created_by is null) means a subowner must carry
-- a creator. So this adds the account as an active subowner, created by the current active owner,
-- and grants no company membership.
--
-- TEST only, by construction: the user id is the TEST account's, and the insert does nothing if
-- that user does not exist.
begin;

insert into iam.platform_operators(user_id, operator_role, active, created_by, name, email, mfa_status)
select 'ccbd624d-2176-4c16-b173-b9f8de9c02ee', 'subowner', true,
       (select o.user_id from iam.platform_operators o
         where o.operator_role = 'owner' and o.active order by o.created_at limit 1),
       'Mohamed Elmasry', 'mohamed.owner@sentriq-test.invalid', 'verified_aal2'
 where exists (select 1 from auth.users u where u.id = 'ccbd624d-2176-4c16-b173-b9f8de9c02ee')
   and exists (select 1 from iam.platform_operators o where o.operator_role = 'owner' and o.active)
on conflict (user_id) do update
  set operator_role = 'subowner', active = true, deactivated_at = null,
      name = coalesce(iam.platform_operators.name, excluded.name),
      email = coalesce(iam.platform_operators.email, excluded.email),
      mfa_status = excluded.mfa_status
  where iam.platform_operators.operator_role <> 'subowner' or not iam.platform_operators.active;

commit;

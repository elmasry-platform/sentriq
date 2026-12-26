-- The TEST owner account mohamed.owner@sentriq-test.invalid is the platform owner: it operates
-- over every company rather than belonging to one, and it holds the owner role, not a subowner.
--
-- A platform operator is a row in iam.platform_operators. private.is_platform_operator() is that
-- row with active = true plus the AAL check, and it is the only thing api.platform_list_companies
-- and the other platform RPCs ask for. private.platform_permission_allowed() then allows an owner
-- everywhere and a subowner everywhere except keys a iam.platform_permission_grants row denies.
--
-- The unique index platform_single_active_owner allows one active owner and the check constraint
-- (operator_role = 'owner') = (created_by is null) requires a subowner to carry a creator, so the
-- two rows are swapped in one transaction: the current owner becomes an active subowner created by
-- this account, then this account becomes the owner. Nobody loses access; only the role flips.
--
-- TEST only, by construction: the ids are the TEST ones and the whole block does nothing if the
-- account does not exist or there is no active owner to demote.
begin;

-- 1. the current owner steps down, attributed to the incoming owner
update iam.platform_operators o
   set operator_role = 'subowner', created_by = 'ccbd624d-2176-4c16-b173-b9f8de9c02ee'
 where o.operator_role = 'owner' and o.active
   and exists (select 1 from auth.users u where u.id = 'ccbd624d-2176-4c16-b173-b9f8de9c02ee');

-- 2. the account becomes the single active owner
insert into iam.platform_operators(user_id, operator_role, active, created_by, name, email, mfa_status)
select 'ccbd624d-2176-4c16-b173-b9f8de9c02ee', 'owner', true, null,
       'Mohamed Elmasry', 'mohamed.owner@sentriq-test.invalid', 'verified_aal2'
 where exists (select 1 from auth.users u where u.id = 'ccbd624d-2176-4c16-b173-b9f8de9c02ee')
on conflict (user_id) do update
  set operator_role = 'owner', active = true, created_by = null, deactivated_at = null,
      name = coalesce(iam.platform_operators.name, excluded.name),
      email = coalesce(iam.platform_operators.email, excluded.email),
      mfa_status = excluded.mfa_status
  where iam.platform_operators.operator_role <> 'owner' or not iam.platform_operators.active
     or iam.platform_operators.created_by is not null;

commit;

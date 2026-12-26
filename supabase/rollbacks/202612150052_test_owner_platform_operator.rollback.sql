-- rollback for 202612150052: the previous owner takes the owner role back and the row this
-- migration created for the TEST account is removed.
--
-- The account that stepped down is the subowner this migration attributed to the TEST account, so
-- it is found by that attribution. The grants the subowner trigger seeded for the TEST account are
-- removed first, because they reference the operator row.
begin;

update iam.platform_operators o
   set operator_role = 'owner', created_by = null
 where o.operator_role = 'subowner' and o.active
   and o.created_by = 'ccbd624d-2176-4c16-b173-b9f8de9c02ee'
   and not exists (select 1 from iam.platform_operators x where x.operator_role = 'owner' and x.active);

delete from iam.platform_permission_grants where user_id = 'ccbd624d-2176-4c16-b173-b9f8de9c02ee';
delete from iam.platform_operators where user_id = 'ccbd624d-2176-4c16-b173-b9f8de9c02ee';

commit;

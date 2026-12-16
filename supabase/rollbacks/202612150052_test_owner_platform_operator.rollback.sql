-- rollback for 202612150052: remove the platform operator row for that account.
--
-- The account had no platform_operators row before, and the migration only ever brings that row to
-- active subowner, so removing it is the exact previous state.
-- The subowner_default_permissions trigger seeded iam.platform_permission_grants for the new
-- operator, and those rows reference platform_operators, so they go first.
begin;

delete from iam.platform_permission_grants where user_id = 'ccbd624d-2176-4c16-b173-b9f8de9c02ee';
delete from iam.platform_operators where user_id = 'ccbd624d-2176-4c16-b173-b9f8de9c02ee';

commit;

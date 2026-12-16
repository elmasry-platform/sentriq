-- rollback for 202612150051: detach the TEST owner account again.
--
-- It removes the membership row for that one account and company. If the row predated this
-- migration it is still removed: the migration only ever brings that pair to active
-- company_superadmin, so there is no earlier state to restore.
begin;

delete from iam.memberships
 where tenant_id = 'c9c55555-2c22-437d-b285-718f02e16ead'
   and user_id = 'ccbd624d-2176-4c16-b173-b9f8de9c02ee';

commit;

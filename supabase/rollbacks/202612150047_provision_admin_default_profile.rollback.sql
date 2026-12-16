-- rollback for 202612150047: stop seeding the admin-family default profile at Superadmin acceptance.
--
-- It removes the trigger and the two functions. Profiles already seeded stay: they are grants
-- that companies are using, and deleting them would take access away from people mid-run.
begin;

drop trigger if exists company_admin_default_profile on iam.invitations;
drop function if exists private.seed_company_admin_default_profile();
drop function if exists private.seed_default_admin_profile(uuid, uuid);

commit;

-- rollback for 202612150031: drop the snapshot function.
begin;
drop function if exists api.catalog_snapshot();
commit;

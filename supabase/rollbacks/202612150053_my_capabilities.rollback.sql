-- rollback for 202612150053. The function is additive and reads nothing new, so dropping it restores the
-- previous surface exactly; no row was written and no grant or policy is touched.
begin;
drop function if exists api.my_capabilities(uuid, uuid, uuid, text, uuid);
commit;

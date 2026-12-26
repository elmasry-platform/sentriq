-- rollback for 202612150019.
begin;
drop function if exists api.hse_action_transition(uuid, text, text, text, boolean, integer);
commit;

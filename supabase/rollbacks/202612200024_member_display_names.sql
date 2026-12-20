-- Rollback for 124: drop the display-name read surface. Nothing else depends on it.
begin;
drop function if exists api.member_display_names(uuid, uuid[]);
commit;

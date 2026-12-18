-- Rollback for 202612180097: drop the composed route question. Nothing else changes; the guard's two calls are still
-- there and still authoritative.
begin;
drop function if exists api.route_authorize(uuid, uuid, text, text);
commit;

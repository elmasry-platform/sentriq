-- ROLLBACK of DRAFT_100. Drops the routing predicate. Run after nothing depends on it (the client falls back to the normal list).
drop function if exists api.is_assigned_only_inspection_reader(uuid);

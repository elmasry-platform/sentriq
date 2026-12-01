-- ROLLBACK of 098b DRAFT. Drops the two functions. Assumes TEST has NO older api.list_assigned_inspections (097) and no older private.assigned_inspection_ids; confirm on TEST first.
drop function if exists api.list_assigned_inspections(uuid, integer, timestamptz, uuid);
drop function if exists private.assigned_inspection_ids(uuid, integer, timestamptz, uuid);

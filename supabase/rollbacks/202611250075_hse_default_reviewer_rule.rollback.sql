drop trigger if exists inspection_update_reviewer_075 on hse.inspections;
drop function if exists private.guard_inspection_default_reviewer();
drop function if exists private.has_default_reviewer(uuid, uuid, uuid, uuid[]);
drop function if exists private.eligible_default_reviewer_count(uuid, uuid, uuid, uuid[]);
drop function if exists private.eligible_default_reviewers(uuid, uuid, uuid, uuid[], integer);

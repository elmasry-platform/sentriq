-- 093a rollback: drops the two indexes.
drop index if exists hse.inspections_review_queue_idx;
drop index if exists hse.inspection_occurrences_tenant_duedate_id_idx;

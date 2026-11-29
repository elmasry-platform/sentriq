-- 093a DRAFT (HSE M04/M07): list speed, two indexes only. No change to RLS, grants, function bodies, COST or iam data.
-- Why: the review queue and the occurrence list scan every row and run the policy per row, then sort (about 3.7 ms/row, measured on a local copy).
--   An index in sort order lets the planner stop after 50 (queue) or 200 (occurrences) allowed rows with no other change.
-- Locks: CREATE INDEX (without CONCURRENTLY) takes a SHARE lock on the table, so writes wait while it builds. Use only on small tables or in a quiet window.
--   For a large production table run the two CREATE INDEX statements by hand with CONCURRENTLY, outside a transaction, then record the migration.
-- After applying: run ANALYZE on hse.inspections, hse.inspection_occurrences, hse.form_versions, hse.form_templates, iam.memberships (runbook step; not done in the migration).
-- Role: the migration runner (owner of the hse tables).
create index if not exists inspections_review_queue_idx on hse.inspections (tenant_id, submitted_at, id) where status in ('submitted', 'in_review');
create index if not exists inspection_occurrences_tenant_duedate_id_idx on hse.inspection_occurrences (tenant_id, due_date, id);

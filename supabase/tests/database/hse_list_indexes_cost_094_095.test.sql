-- 094 and 095 catalog test (HSE M04/M07): list indexes exist with the expected names and columns, 095 sets COST 10000, the migrations run no ANALYZE or VACUUM, the rollbacks drop them and restore COST 100. No data rows.
-- The four embedded copies below are the committed 094/095 migration and rollback files; they are run inside this transaction, which is rolled back.
begin;
select extensions.plan(23);
select extensions.is(((select count(*) from pg_indexes where schemaname='hse' and indexname in ('inspections_review_queue_idx','inspection_occurrences_tenant_duedate_id_idx','inspections_tenant_updated_idx'))::text),'3','C1 the three list indexes exist in schema hse');
select extensions.ok(((select indexdef from pg_indexes where schemaname='hse' and indexname='inspections_review_queue_idx') like '%USING btree (tenant_id, submitted_at, id)%' and (select indexdef from pg_indexes where schemaname='hse' and indexname='inspections_review_queue_idx') like '%WHERE%submitted%in_review%'),'C2 094 review queue index: columns (tenant_id, submitted_at, id), partial on submitted and in_review');
select extensions.ok(((select indexdef from pg_indexes where schemaname='hse' and indexname='inspection_occurrences_tenant_duedate_id_idx') like '%ON hse.inspection_occurrences USING btree (tenant_id, due_date, id)%' and (select indexdef from pg_indexes where schemaname='hse' and indexname='inspection_occurrences_tenant_duedate_id_idx') not like '%WHERE%'),'C3 094 occurrences index: columns (tenant_id, due_date, id), not partial');
select extensions.ok(((select indexdef from pg_indexes where schemaname='hse' and indexname='inspections_tenant_updated_idx') like '%ON hse.inspections USING btree (tenant_id, updated_at DESC, id DESC)%' and (select indexdef from pg_indexes where schemaname='hse' and indexname='inspections_tenant_updated_idx') not like '%WHERE%'),'C4 095 list index: columns (tenant_id, updated_at desc, id desc), not partial');
select extensions.is((select procost::text from pg_proc where oid='private.can_access_hse(uuid,text,uuid,boolean,text,uuid)'::regprocedure),'10000','C5 095 private.can_access_hse has COST 10000 in pg_proc.procost');
select extensions.is((select (select count(*) from pg_index i join pg_class c on c.oid=i.indexrelid where c.relname in ('inspections_review_queue_idx','inspection_occurrences_tenant_duedate_id_idx','inspections_tenant_updated_idx') and i.indisvalid and i.indisready)::text),'3','C6 the three indexes are valid and ready');
select set_config('t9495.m94',$e$-- 094 DRAFT (HSE M04/M07): list speed, two indexes only. No change to RLS, grants, function bodies, COST or iam data.
-- Why: the review queue and the occurrence list scan every row and run the policy per row, then sort (about 3.7 ms/row, measured on a local copy).
--   An index in sort order lets the planner stop after 50 (queue) or 200 (occurrences) allowed rows with no other change.
-- Locks: CREATE INDEX (without CONCURRENTLY) takes a SHARE lock on the table, so writes wait while it builds. Use only on small tables or in a quiet window.
--   For a large production table run the two CREATE INDEX statements by hand with CONCURRENTLY, outside a transaction, then record the migration.
-- After applying: run ANALYZE on hse.inspections, hse.inspection_occurrences, hse.form_versions, hse.form_templates, iam.memberships (runbook step; not done in the migration).
-- Role: the migration runner (owner of the hse tables).
create index if not exists inspections_review_queue_idx on hse.inspections (tenant_id, submitted_at, id) where status in ('submitted', 'in_review');
create index if not exists inspection_occurrences_tenant_duedate_id_idx on hse.inspection_occurrences (tenant_id, due_date, id);$e$,true), set_config('t9495.m95',$e$-- 095 DRAFT (HSE M03): inspection list speed. One index and the planner COST of private.can_access_hse set to 10000. Function body, ACL, RLS, grants and iam data are not changed.
-- Why: the list orders by updated_at desc, id desc. The index (tenant_id, updated_at desc, id desc) lets the planner stop after 50 allowed rows, but it picks that plan only when the policy function is costed high.
--   Measured locally: inspection list 21.9 s -> 0.2 s at 5,061 rows, with fresh statistics on all tables (without statistics on hse.form_versions the planner can fall back to the slow plan).
-- Risk: every query that calls the function may get another plan. Held until the plan and time of the other policies are measured (COST 100 vs 10000).
-- Locks: CREATE INDEX (without CONCURRENTLY) takes a SHARE lock on hse.inspections; for a large production table create it by hand with CONCURRENTLY, outside a transaction. ALTER FUNCTION takes a brief lock on the function row.
-- After applying: ANALYZE hse.inspections, hse.form_versions, hse.form_templates, iam.memberships (runbook step), then recheck the list route plan.
-- Role: the migration runner (owner of private.can_access_hse and of the hse tables).
create index if not exists inspections_tenant_updated_idx on hse.inspections (tenant_id, updated_at desc, id desc);
alter function private.can_access_hse(uuid, text, uuid, boolean, text, uuid) cost 10000;$e$,true), set_config('t9495.r94',$e$-- 094 rollback: drops the two indexes.
drop index if exists hse.inspections_review_queue_idx;
drop index if exists hse.inspection_occurrences_tenant_duedate_id_idx;$e$,true), set_config('t9495.r95',$e$-- 095 rollback: restores the planner default COST (100) and drops the index.
alter function private.can_access_hse(uuid, text, uuid, boolean, text, uuid) cost 100;
drop index if exists hse.inspections_tenant_updated_idx;$e$,true);
select extensions.ok(('analyze hse.inspections;' ~* '\yanalyze\y'),'N0 positive control: the no-ANALYZE regex matches a real ANALYZE statement');
select extensions.ok((regexp_replace(current_setting('t9495.m94'),'^--.*$','','gm') !~* '\y(analyze|vacuum)\y'),'N1 the 094 migration runs no ANALYZE or VACUUM (comment lines ignored)');
select extensions.ok((regexp_replace(current_setting('t9495.m95'),'^--.*$','','gm') !~* '\y(analyze|vacuum)\y'),'N2 the 095 migration runs no ANALYZE or VACUUM (comment lines ignored)');
select extensions.ok((current_setting('t9495.m94') ~* 'analyze' and current_setting('t9495.m95') ~* 'analyze'),'N3 control: the raw migration text does mention ANALYZE in comments, so N1 and N2 depend on the comment strip');
select extensions.ok((regexp_replace(current_setting('t9495.m94'),'^--.*$','','gm') ~* 'create index if not exists' and regexp_replace(current_setting('t9495.m95'),'^--.*$','','gm') ~* 'alter function private.can_access_hse'),'N4 control: the stripped migration text still holds the real statements');
select extensions.lives_ok($e$-- 095 rollback: restores the planner default COST (100) and drops the index.
alter function private.can_access_hse(uuid, text, uuid, boolean, text, uuid) cost 100;
drop index if exists hse.inspections_tenant_updated_idx;$e$,'R1 the 095 rollback runs');
select extensions.is((select count(*)::text from pg_indexes where schemaname='hse' and indexname='inspections_tenant_updated_idx'),'0','R2 the 095 rollback drops the list index');
select extensions.is((select procost::text from pg_proc where oid='private.can_access_hse(uuid,text,uuid,boolean,text,uuid)'::regprocedure),'100','R3 the 095 rollback restores COST 100');
select extensions.lives_ok($e$-- 094 rollback: drops the two indexes.
drop index if exists hse.inspections_review_queue_idx;
drop index if exists hse.inspection_occurrences_tenant_duedate_id_idx;$e$,'R4 the 094 rollback runs');
select extensions.is((select count(*)::text from pg_indexes where schemaname='hse' and indexname in ('inspections_review_queue_idx','inspection_occurrences_tenant_duedate_id_idx')),'0','R5 the 094 rollback drops both indexes');
select extensions.is(((select count(*) from pg_indexes where schemaname='hse' and indexname in ('inspections_review_queue_idx','inspection_occurrences_tenant_duedate_id_idx','inspections_tenant_updated_idx'))::text),'0','R6 none of the three indexes is left after both rollbacks');
select extensions.lives_ok($e$-- 094 DRAFT (HSE M04/M07): list speed, two indexes only. No change to RLS, grants, function bodies, COST or iam data.
-- Why: the review queue and the occurrence list scan every row and run the policy per row, then sort (about 3.7 ms/row, measured on a local copy).
--   An index in sort order lets the planner stop after 50 (queue) or 200 (occurrences) allowed rows with no other change.
-- Locks: CREATE INDEX (without CONCURRENTLY) takes a SHARE lock on the table, so writes wait while it builds. Use only on small tables or in a quiet window.
--   For a large production table run the two CREATE INDEX statements by hand with CONCURRENTLY, outside a transaction, then record the migration.
-- After applying: run ANALYZE on hse.inspections, hse.inspection_occurrences, hse.form_versions, hse.form_templates, iam.memberships (runbook step; not done in the migration).
-- Role: the migration runner (owner of the hse tables).
create index if not exists inspections_review_queue_idx on hse.inspections (tenant_id, submitted_at, id) where status in ('submitted', 'in_review');
create index if not exists inspection_occurrences_tenant_duedate_id_idx on hse.inspection_occurrences (tenant_id, due_date, id);$e$,'M1 the 094 migration runs again after its rollback');
select extensions.lives_ok($e$-- 095 DRAFT (HSE M03): inspection list speed. One index and the planner COST of private.can_access_hse set to 10000. Function body, ACL, RLS, grants and iam data are not changed.
-- Why: the list orders by updated_at desc, id desc. The index (tenant_id, updated_at desc, id desc) lets the planner stop after 50 allowed rows, but it picks that plan only when the policy function is costed high.
--   Measured locally: inspection list 21.9 s -> 0.2 s at 5,061 rows, with fresh statistics on all tables (without statistics on hse.form_versions the planner can fall back to the slow plan).
-- Risk: every query that calls the function may get another plan. Held until the plan and time of the other policies are measured (COST 100 vs 10000).
-- Locks: CREATE INDEX (without CONCURRENTLY) takes a SHARE lock on hse.inspections; for a large production table create it by hand with CONCURRENTLY, outside a transaction. ALTER FUNCTION takes a brief lock on the function row.
-- After applying: ANALYZE hse.inspections, hse.form_versions, hse.form_templates, iam.memberships (runbook step), then recheck the list route plan.
-- Role: the migration runner (owner of private.can_access_hse and of the hse tables).
create index if not exists inspections_tenant_updated_idx on hse.inspections (tenant_id, updated_at desc, id desc);
alter function private.can_access_hse(uuid, text, uuid, boolean, text, uuid) cost 10000;$e$,'M2 the 095 migration runs again after its rollback');
select extensions.is(((select count(*) from pg_indexes where schemaname='hse' and indexname in ('inspections_review_queue_idx','inspection_occurrences_tenant_duedate_id_idx','inspections_tenant_updated_idx'))::text),'3','M3 the three indexes are back after re-applying 094 and 095');
select extensions.is((select procost::text from pg_proc where oid='private.can_access_hse(uuid,text,uuid,boolean,text,uuid)'::regprocedure),'10000','M4 COST is 10000 again after re-applying 095');
select extensions.lives_ok($e$-- 094 DRAFT (HSE M04/M07): list speed, two indexes only. No change to RLS, grants, function bodies, COST or iam data.
-- Why: the review queue and the occurrence list scan every row and run the policy per row, then sort (about 3.7 ms/row, measured on a local copy).
--   An index in sort order lets the planner stop after 50 (queue) or 200 (occurrences) allowed rows with no other change.
-- Locks: CREATE INDEX (without CONCURRENTLY) takes a SHARE lock on the table, so writes wait while it builds. Use only on small tables or in a quiet window.
--   For a large production table run the two CREATE INDEX statements by hand with CONCURRENTLY, outside a transaction, then record the migration.
-- After applying: run ANALYZE on hse.inspections, hse.inspection_occurrences, hse.form_versions, hse.form_templates, iam.memberships (runbook step; not done in the migration).
-- Role: the migration runner (owner of the hse tables).
create index if not exists inspections_review_queue_idx on hse.inspections (tenant_id, submitted_at, id) where status in ('submitted', 'in_review');
create index if not exists inspection_occurrences_tenant_duedate_id_idx on hse.inspection_occurrences (tenant_id, due_date, id);$e$,'M5 the 094 migration is idempotent (second run)');
select extensions.lives_ok($e$-- 095 DRAFT (HSE M03): inspection list speed. One index and the planner COST of private.can_access_hse set to 10000. Function body, ACL, RLS, grants and iam data are not changed.
-- Why: the list orders by updated_at desc, id desc. The index (tenant_id, updated_at desc, id desc) lets the planner stop after 50 allowed rows, but it picks that plan only when the policy function is costed high.
--   Measured locally: inspection list 21.9 s -> 0.2 s at 5,061 rows, with fresh statistics on all tables (without statistics on hse.form_versions the planner can fall back to the slow plan).
-- Risk: every query that calls the function may get another plan. Held until the plan and time of the other policies are measured (COST 100 vs 10000).
-- Locks: CREATE INDEX (without CONCURRENTLY) takes a SHARE lock on hse.inspections; for a large production table create it by hand with CONCURRENTLY, outside a transaction. ALTER FUNCTION takes a brief lock on the function row.
-- After applying: ANALYZE hse.inspections, hse.form_versions, hse.form_templates, iam.memberships (runbook step), then recheck the list route plan.
-- Role: the migration runner (owner of private.can_access_hse and of the hse tables).
create index if not exists inspections_tenant_updated_idx on hse.inspections (tenant_id, updated_at desc, id desc);
alter function private.can_access_hse(uuid, text, uuid, boolean, text, uuid) cost 10000;$e$,'M6 the 095 migration is idempotent (second run)');
select * from extensions.finish();
rollback;

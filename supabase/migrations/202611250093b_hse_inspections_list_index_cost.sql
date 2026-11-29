-- 093b DRAFT (HSE M03): inspection list speed. One index and the planner COST of private.can_access_hse set to 10000. Function body, ACL, RLS, grants and iam data are not changed.
-- Why: the list orders by updated_at desc, id desc. The index (tenant_id, updated_at desc, id desc) lets the planner stop after 50 allowed rows, but it picks that plan only when the policy function is costed high.
--   Measured locally: inspection list 21.9 s -> 0.2 s at 5,061 rows, with fresh statistics on all tables (without statistics on hse.form_versions the planner can fall back to the slow plan).
-- Risk: every query that calls the function may get another plan. Held until the plan and time of the other policies are measured (COST 100 vs 10000).
-- Locks: CREATE INDEX (without CONCURRENTLY) takes a SHARE lock on hse.inspections; for a large production table create it by hand with CONCURRENTLY, outside a transaction. ALTER FUNCTION takes a brief lock on the function row.
-- After applying: ANALYZE hse.inspections, hse.form_versions, hse.form_templates, iam.memberships (runbook step), then recheck the list route plan.
-- Role: the migration runner (owner of private.can_access_hse and of the hse tables).
create index if not exists inspections_tenant_updated_idx on hse.inspections (tenant_id, updated_at desc, id desc);
alter function private.can_access_hse(uuid, text, uuid, boolean, text, uuid) cost 10000;

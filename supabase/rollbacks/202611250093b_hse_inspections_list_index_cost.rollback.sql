-- 093b rollback: restores the planner default COST (100) and drops the index.
alter function private.can_access_hse(uuid, text, uuid, boolean, text, uuid) cost 100;
drop index if exists hse.inspections_tenant_updated_idx;

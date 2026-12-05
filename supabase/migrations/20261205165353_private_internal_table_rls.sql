-- These tables are internal state used only by postgres-owned SECURITY DEFINER
-- triggers/RPCs. Keep the API roles and evidence worker away from direct access;
-- PostgreSQL owners with BYPASSRLS continue to execute the authorized workflows.

alter table private.inspection_review_ok enable row level security;
alter table private.inspection_review_ok force row level security;
alter table private.inspection_reassign_ok enable row level security;
alter table private.inspection_reassign_ok force row level security;
alter table private.schedule_timezones enable row level security;
alter table private.schedule_timezones force row level security;

revoke all privileges on table
  private.inspection_review_ok,
  private.inspection_reassign_ok,
  private.schedule_timezones
from public, anon, authenticated, service_role, sentriq_evidence_worker;

-- Explicitly clear any column grants too; table-level REVOKE alone does not
-- remove independently granted column privileges.
revoke all privileges (inspection_id, txid)
  on table private.inspection_review_ok
  from public, anon, authenticated, service_role, sentriq_evidence_worker;
revoke all privileges (inspection_id, txid, new_membership)
  on table private.inspection_reassign_ok
  from public, anon, authenticated, service_role, sentriq_evidence_worker;
revoke all privileges (name)
  on table private.schedule_timezones
  from public, anon, authenticated, service_role, sentriq_evidence_worker;


-- Rollback for 202612040003_hse_draft_inspection_visibility_rls.sql. Restores the previous behavior: Drafts are again readable by every holder of
-- site-scoped hse.inspections.read (this re-opens the P0 confidentiality gap; use only to back out a regression). No data is touched.
-- Order: policies first (they call the functions), then the child helper, then the predicate it calls.
drop policy if exists evidence_files_draft_confidentiality on hse.evidence_files;
drop policy if exists findings_draft_confidentiality on hse.findings;
drop policy if exists inspections_draft_confidentiality on hse.inspections;
drop function if exists private.draft_inspection_readable(uuid, uuid);
drop function if exists private.can_view_draft_inspection(uuid, uuid, uuid);

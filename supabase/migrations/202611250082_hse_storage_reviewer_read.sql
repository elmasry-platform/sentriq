-- 082 (HSE M05, DRAFT, DE): the reviewer can read the evidence objects they may already see in hse.evidence_files (081).
-- Why: a signed download link is signed with the caller token, so storage.objects needs a SELECT policy for the reviewer too. Before this, only sentriq_evidence_read exists (needs hse.evidence.read or hse.evidence.upload).
-- Same predicate as 081 through private.evidence_review_visible: confirmed, not infected, scanned, not superseded, inspection submitted/in review/returned/approved, same company and site, caller holds the review key for the current stage.
-- The object key must have exactly three non-empty parts: <company>/<site>/<file> (the shape api.evidence_create_intent writes). Other shapes are denied, with no error.
-- SELECT only. No insert, update or delete. No change to the existing policies. Lookup uses the unique index on hse.evidence_files (tenant_id, storage_key).
-- Needs: the apply role must be allowed to create a policy on storage.objects (checked on the local copy; the hosted TEST check is a separate read-only step).
-- Rollback: 202611250082_hse_storage_reviewer_read.rollback.sql drops the policy.
drop policy if exists sentriq_evidence_read_reviewer on storage.objects;
create policy sentriq_evidence_read_reviewer on storage.objects for select to authenticated
  using (bucket_id = 'sentriq-hse-evidence' and objects.name ~ '^[^/]+/[^/]+/[^/]+$' and exists (
    select 1 from hse.evidence_files e
     where e.storage_key = objects.name
       and e.tenant_id = private.path_uuid(split_part(objects.name, '/', 1))
       and e.site_id = private.path_uuid(split_part(objects.name, '/', 2))
       and private.evidence_review_visible(e.tenant_id, e.site_id, e.inspection_id, e.status, e.scan_state, e.superseded_by)));

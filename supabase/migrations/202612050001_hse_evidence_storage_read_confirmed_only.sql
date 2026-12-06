-- 202612050001 hse_evidence_storage_read_confirmed_only (P2-01, Evidence Storage and signed URL protection).
--
-- Problem: the user SELECT policy sentriq_evidence_read on storage.objects (migration 084) lets the uploader read their OWN object while the evidence row is
--   still 'pending'. Storage creates a signed URL by looking the object up under the caller's role, so RLS SELECT decides whether a URL can be signed.
--   An uploader could therefore sign a link for a pending, never scanned file and hand it to anyone, around api.evidence_get_download, which refuses pending.
--
-- Change: for ordinary users (role authenticated) an object is readable, and a signed URL can be created for it, only while its evidence row is
--   status = 'confirmed' AND scan_state = 'clean'. This is the availability rule of api.evidence_get_download as it behaves today (private.evidence_allow_unscanned() is
--   'select false'), but the policy does NOT call that function: role authenticated has no EXECUTE on it, and a policy that calls it fails with 42501 "permission denied for
--   function evidence_allow_unscanned" on every read (found by the real Storage HTTP matrix, case C1). If the switch is ever turned on, Storage stays stricter than
--   api.evidence_get_download (an unscanned object is still not signable); that is the safe direction and needs its own migration to relax. The tenant, site, linked-record scope and the two permission keys
--   (hse.evidence.read, hse.evidence.upload) are exactly as in 084. Reviewer access (sentriq_evidence_read_reviewer, 082) and the worker policies
--   are not touched. Draft inspection confidentiality (202612040003, 202612040004) still applies, because the subquery on hse.evidence_files runs under the caller's RLS.
--   Upload (sentriq_evidence_upload, INSERT) is not touched.
--
-- What this does NOT do (read before relying on it):
--   * A signed URL is a bearer token. Whoever holds the URL can download the object until it expires, with no JWT and no RLS check.
--   * This migration only stops NEW URLs for objects that are not confirmed and clean. Every URL signed before the migration is applied, or while the
--     object was confirmed, stays valid until its own expiry, even after a later status change, a permission change or a membership change.
--   * A single signed URL cannot be revoked. The only ways to invalidate one are: move, rename or delete the underlying object, or (for all URLs of the project)
--     rotate the project's JWT signing key and revoke the previous key (Supabase docs: https://supabase.com/docs/guides/storage/serving/downloads).
--   * The expiry is chosen by the caller of Storage createSignedUrl, not by the database. The 600 seconds that api.evidence_get_download returns as
--     expiresInSeconds is advisory: the Backend (src/policy/policy.ts signedLinkTtlSeconds = 10 * 60) passes the same value to Storage, but the database cannot enforce it,
--     and any caller holding a valid session on a confirmed object can ask Storage for a longer expiry directly. See docs/P2_01_EVIDENCE_STORAGE_SIGNED_URL.md.
--   * The uploader can no longer read, preview, list or sign their own pending object through Storage. They keep api.evidence_get_pending and api.evidence_get_status.
--   * The worker policy (sentriq_evidence_worker_read) still reads every state by design.
--   * A confirmed + not_scanned object (possible only in data written before 084) stops being readable through Storage. Count such rows before applying to any other database.
--
-- Rollback: 202612050001_hse_evidence_storage_read_confirmed_only.rollback.sql restores the 084 policy and re-opens the pending-sign path.
drop policy if exists sentriq_evidence_read on storage.objects;
create policy sentriq_evidence_read on storage.objects for select to authenticated using (
  bucket_id='sentriq-hse-evidence' and exists (
    select 1 from hse.evidence_files e where e.storage_key=storage.objects.name
      and e.tenant_id=private.path_uuid(split_part(storage.objects.name,'/',1))
      and e.site_id=private.path_uuid(split_part(storage.objects.name,'/',2))
      and e.status='confirmed'
      and e.scan_state='clean'
      and (private.can_access_hse(e.tenant_id,'hse.evidence.read',e.site_id,false,e.linked_record_type,e.linked_record_id)
        or private.can_access_hse(e.tenant_id,'hse.evidence.upload',e.site_id,false,e.linked_record_type,e.linked_record_id))));

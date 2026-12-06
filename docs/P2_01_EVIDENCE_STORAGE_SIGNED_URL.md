# P2-01: Evidence Storage read and signed URLs (migration 202612050001)

Status: PR only. Not applied to TEST (`recovera`). Merging to main triggers the `deploy-migrations` job, which applies pending migrations to TEST, so merge only when that is intended.

## What changes
`sentriq_evidence_read` (user SELECT on `storage.objects`) now requires the evidence row to be `status='confirmed'` and `scan_state='clean'`. The policy deliberately does not call `private.evidence_allow_unscanned()`: role `authenticated` has no EXECUTE on it, so a policy that calls it fails with 42501 on every read (this was found by the real Storage HTTP matrix; the first version of the patch had this bug). Because that switch is false today, `clean` equals the download rule of `api.evidence_get_download`. If the switch is ever turned on, Storage stays stricter than the RPC until a new migration relaxes it. The uploader's old branch "pending and mine" is gone. Tenant, site, linked-record scope and the two keys (`hse.evidence.read`, `hse.evidence.upload`) are unchanged. Reviewer policy (082), worker policies, upload policy and the Draft confidentiality policies (202612040003/4) are unchanged.

Storage creates a signed URL by reading the object under the caller's role, so this SELECT policy decides whether a URL can be created. From the apply on, nobody but the worker can create a URL for a pending, rejected, infected, unscanned or orphan object.

## Signed URLs: what is and is not protected
- A signed URL is a bearer token. Whoever holds it downloads the object until it expires, with no JWT and no RLS check.
- This migration stops NEW URLs only. A URL signed before the apply, or while the object was confirmed, stays valid until its own expiry, even after the evidence row is rejected or the member loses access (matrix case X1).
- One URL cannot be revoked. To invalidate it, move, rename or delete the underlying object (case X2), or rotate the project's JWT signing key and revoke the old one (all URLs). Source: https://supabase.com/docs/guides/storage/serving/downloads
- Actual expiry used by the Backend: `signedLinkTtlSeconds = 10 * 60` = 600 s (`sentriq_backend` `src/policy/policy.ts`), passed as `expiresIn` by `src/supabase/storage.service.ts` using the caller's own token. `api.evidence_get_download` also returns `expiresInSeconds: 600`. That value is advisory: the database cannot enforce it, and any signed-in user who may read a confirmed object can ask Storage directly for a longer expiry (matrix case X3 records what Storage accepts).

## Effective SELECT semantics on `storage.objects` for `authenticated`
All policies on the table are PERMISSIVE (they are ORed); `pg_policies` is checked in pgTAP (E32, E33) so that no RESTRICTIVE SELECT policy and no additional SELECT policy matching the evidence or quarantine bucket appears unnoticed. One extra permissive SELECT policy matching a pending object would reopen the hole. `service_role` bypasses RLS.

## Upload path
Postgres applies SELECT policies to `INSERT ... RETURNING`. With the pending branch removed, the uploader cannot see their own new pending object, so an upload could fail if Storage's insert returns the row under the caller's role. This is tested over real HTTP (cases U1, U2) by `scripts/storage_http_matrix.sh` in `.github/workflows/storage-http.yml`. Pending SELECT must not be restored to make uploads work; if U1 fails the fix is a signed upload URL issued by the Backend.

## Tests
- pgTAP: `supabase/tests/database/storage_evidence_policies.test.sql` (36 assertions).
- HTTP: the matrix runs twice on a disposable local Supabase: BASELINE without this migration (must show the hole open) and AFTER with it.
- Not covered: Draft-inspection objects over HTTP (covered at policy level by 202612040003/4 tests), the S3-compatible endpoint, a worker JWT, hosted TEST, production data.

## Rollback
`supabase/rollbacks/202612050001_hse_evidence_storage_read_confirmed_only.rollback.sql` restores the 084 policy and re-opens the pending path.

## Before production
Count rows with `status='confirmed' and scan_state='not_scanned'` (they become unreadable through Storage; they are already refused by `api.evidence_get_download`). Confirm no UI or backend flow reads a pending object through Storage.

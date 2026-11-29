# Evidence RPCs (after migration 068, REVIEW 160 amend)
Flow: api.evidence_create_intent (with a client request id) -> client uploads to storage at storageKey -> the scanner path reads the stored bytes, computes sha256, sniffs the type, scans, and calls api.evidence_report_scan (service_role) -> the uploader calls api.evidence_confirm with the same sha256 -> api.evidence_get_download gives the 10 minute link rules.
The database cannot read bytes. sha256 and detected type come from the scanner path, not from the uploader. Confirm refuses when the uploader's sha256 differs from the scanner's, or the scanner's detected type differs from the declared type. A header-only sniff (first bytes) is enough for the detected type; the sha256 needs the full stream.

| Function | Who | Returns |
| --- | --- | --- |
| api.evidence_create_intent(p_tenant_id, p_linked_type, p_linked_id, p_file_name, p_mime_type, p_size_bytes, p_original_sha256 default null, p_supersedes default null, p_client_request_id default null) | uploader with hse.evidence.upload | jsonb {evidenceId, storageKey, fileName, mimeType, status} |
| api.evidence_confirm(p_tenant_id, p_evidence_id, p_sha256) | the uploader | void |
| api.evidence_discard(p_tenant_id, p_evidence_id) | the uploader, pending only | void |
| api.evidence_report_scan(...) | RETIRED in 084 (no role can run it). Replaced by api.evidence_worker_report_scan(p_tenant_id, p_evidence_id, p_state clean/infected/type_rejected, p_sha256, p_size_bytes, p_detected_mime, p_object_id, p_object_etag) | sentriq_evidence_worker only. Writes one append-only row in hse.evidence_scan_results; confirm trusts only that row. |
| api.evidence_worker_pending_scans(p_limit default 50) | sentriq_evidence_worker only | jsonb array of pending files with an object and no result yet |
| api.evidence_cleanup_expired() | RETIRED in 084. Replaced by api.evidence_worker_cleanup(p_dry_run default true, p_limit) and api.evidence_worker_cleanup_done(p_evidence_ids) (085) | sentriq_evidence_worker only. Retention numbers (24 h, +7 days) are DRAFT. |
| api.evidence_get_download(p_tenant_id, p_evidence_id) | reader or uploader | jsonb {evidenceId, storageKey, fileName, mimeType, sizeBytes, sha256, supersededBy, expiresInSeconds 600, disposition attachment} |
api.confirm_evidence (046) always refuses with evidence_confirm_moved_to_evidence_confirm. api.evidence_confirm changed from 4 to 3 arguments in this amend (no uploader detected type).

Retry: send the same p_client_request_id (a uuid the client makes per upload) and the same data. The same pending record comes back (also after discard or confirm, with its current status), even when the inspection is now full. Same id with other data: evidence_request_id_reused. The id is per uploader and tenant. Without an id, a retry makes a second pending row.

Limits (1 MB = 1,048,576 bytes): photo 10 MB, file 25 MB, 100 MB per inspection (inspection and its findings; the inspection id stays on the row, so a removed finding does not free space), 20 files per inspection (default, pending Mohamed). Pending uploads older than 24 hours do not count and cannot be confirmed. Rejected, discarded and superseded files do not count.
Allowed (the brief): photos jpg, jpeg, png, heic; files pdf only. webp, txt, csv and Office files come back only if Mohamed says so (one line in private.evidence_ext_class and the bucket list). Blocked: svg, html, scripts, executables, macro documents; archives are refused.
Unscanned files: confirm and download are refused. One switch, private.evidence_allow_unscanned() (default false), open point for Mohamed. With it on, confirm stores the uploader's hash and no detected type.

| Message | SQLSTATE | Meaning |
| --- | --- | --- |
| insufficient_privilege | 42501 | No permission, unknown record, or other tenant (one answer for all) |
| evidence_name_invalid, evidence_type_not_allowed, evidence_type_blocked, evidence_archive_refused, evidence_mime_mismatch, evidence_size_invalid | 22023 | File name or type rules |
| evidence_photo_too_large, evidence_file_too_large, evidence_inspection_full, evidence_inspection_bytes_exceeded | 22023 | Size and count limits |
| evidence_hash_invalid, evidence_hash_mismatch, evidence_content_mismatch, evidence_detected_mime_invalid, evidence_object_missing, evidence_object_mismatch | 22023 | Confirm and scan report checks |
| evidence_scan_required, evidence_infected, evidence_not_pending, evidence_pending_expired, evidence_not_found, evidence_scan_state_invalid, evidence_not_available | 22023 | Scan, expiry and state rules |
| evidence_request_id_reused | 22023 | Same client request id with other data |
| evidence_supersede_invalid | 22023 | Only a confirmed, not yet superseded record of the same link can be replaced |
| evidence_is_final, evidence_report_fields_are_set_by_the_service | 42501 | Direct update refused |
The message is the machine code. All use 22023 except the 42501 ones.

## Inspection lock (068, REVIEW 200)
The evidence intake takes FOR KEY SHARE on the inspection row and raises `evidence_target_missing` (22023) if the row is gone. Evidence has no foreign key to the inspection, so this lock makes a schedule cancel (which deletes an untouched draft) wait for an evidence insert, then see it and keep the draft.

-- Rollback of 082: drops the reviewer read policy on storage.objects. Nothing else changes.
drop policy if exists sentriq_evidence_read_reviewer on storage.objects;

-- Rollback of 083 (draft): drops the read function. No data change.
drop function if exists api.evidence_get_pending(uuid, uuid);

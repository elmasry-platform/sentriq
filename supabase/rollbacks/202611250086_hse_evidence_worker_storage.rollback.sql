-- Rollback 086: removes the Worker Storage policies and the registry. The Auth user itself is not touched (the Platform owner removes it).
drop policy if exists sentriq_evidence_worker_delete on storage.objects;
drop policy if exists sentriq_evidence_worker_quarantine_insert on storage.objects;
drop policy if exists sentriq_evidence_worker_move on storage.objects;
drop policy if exists sentriq_evidence_worker_read on storage.objects;
drop function if exists private.is_evidence_worker();
drop trigger if exists evidence_worker_user_guard on private.evidence_worker_users;
drop table if exists private.evidence_worker_users;
drop function if exists private.guard_evidence_worker_user();

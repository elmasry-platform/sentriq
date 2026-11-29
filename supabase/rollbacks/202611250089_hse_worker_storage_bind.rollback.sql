-- Rollback 089: restores the 086 texts of is_evidence_worker() and the delete and move policies, drops the two helpers.
drop policy if exists sentriq_evidence_worker_delete on storage.objects;
create policy sentriq_evidence_worker_delete on storage.objects for delete to authenticated
  using (bucket_id in ('sentriq-hse-evidence', 'sentriq-hse-quarantine') and private.is_evidence_worker());
drop policy if exists sentriq_evidence_worker_move on storage.objects;
create policy sentriq_evidence_worker_move on storage.objects for update to authenticated
  using (bucket_id = 'sentriq-hse-evidence' and private.is_evidence_worker())
  with check (bucket_id = 'sentriq-hse-quarantine' and private.is_evidence_worker());
drop function if exists private.worker_may_delete_object(text, text);
drop function if exists private.worker_may_move_object(text);
create or replace function private.is_evidence_worker() returns boolean language sql stable security definer set search_path = '' as $f$
  select exists (select 1 from private.evidence_worker_users w where w.user_id = auth.uid())
$f$;
revoke all on function private.is_evidence_worker() from public, anon;
grant execute on function private.is_evidence_worker() to authenticated;

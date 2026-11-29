-- 089 DRAFT (HSE M05): binds the Worker Storage policies of 086 to the DB cleanup predicates of 085, and makes the Worker check fail closed. New migration (086 is not edited). Local draft only, not applied. Needs 085 and 086.
-- 1) private.is_evidence_worker() now also returns false when the user has any iam.memberships row (fail closed; the registry trigger only checks at insert).
-- 2) Helpers (security definer, search_path empty) take bucket and object name and look the file up by hse.evidence_files.storage_key (unique since 084):
--      private.worker_may_delete_object(bucket, name): evidence bucket only if private.evidence_object_deletable(row), or (fallback for a refused Storage move: copy then delete) private.evidence_quarantine_due(row) AND an object with the same name already exists in the quarantine bucket; quarantine bucket only if private.evidence_infected_deletable(row); any other bucket false.
--      private.worker_may_move_object(name): only if private.evidence_quarantine_due(row).
-- 3) Policies sentriq_evidence_worker_delete and sentriq_evidence_worker_move are replaced to use them. Read and quarantine insert policies are unchanged. The Worker keeps read access on all tenants (Release list).
-- Rollback: supabase/rollbacks/202611250089_hse_worker_storage_bind.rollback.sql restores the 086 texts.

create or replace function private.is_evidence_worker() returns boolean language sql stable security definer set search_path = '' as $f$
  select exists (select 1 from private.evidence_worker_users w where w.user_id = auth.uid())
     and not exists (select 1 from iam.memberships m where m.user_id = auth.uid())
$f$;
revoke all on function private.is_evidence_worker() from public, anon;
grant execute on function private.is_evidence_worker() to authenticated;

create or replace function private.worker_may_delete_object(p_bucket text, p_name text) returns boolean language sql stable security definer set search_path = '' as $f$
  select private.is_evidence_worker() and exists (
    select 1 from hse.evidence_files e where e.storage_key = p_name and (
      (p_bucket = 'sentriq-hse-evidence' and (private.evidence_object_deletable(e)
         or (private.evidence_quarantine_due(e) and exists (select 1 from storage.objects o where o.bucket_id = private.evidence_quarantine_bucket() and o.name = p_name))))
      or (p_bucket = private.evidence_quarantine_bucket() and private.evidence_infected_deletable(e))))
$f$;
revoke all on function private.worker_may_delete_object(text, text) from public, anon;
grant execute on function private.worker_may_delete_object(text, text) to authenticated;

create or replace function private.worker_may_move_object(p_name text) returns boolean language sql stable security definer set search_path = '' as $f$
  select private.is_evidence_worker() and exists (select 1 from hse.evidence_files e where e.storage_key = p_name and private.evidence_quarantine_due(e))
$f$;
revoke all on function private.worker_may_move_object(text) from public, anon;
grant execute on function private.worker_may_move_object(text) to authenticated;

drop policy if exists sentriq_evidence_worker_delete on storage.objects;
create policy sentriq_evidence_worker_delete on storage.objects for delete to authenticated
  using (bucket_id in ('sentriq-hse-evidence', 'sentriq-hse-quarantine') and private.worker_may_delete_object(bucket_id, name));
drop policy if exists sentriq_evidence_worker_move on storage.objects;
create policy sentriq_evidence_worker_move on storage.objects for update to authenticated
  using (bucket_id = 'sentriq-hse-evidence' and private.worker_may_move_object(name))
  with check (bucket_id = 'sentriq-hse-quarantine' and private.worker_may_move_object(name));

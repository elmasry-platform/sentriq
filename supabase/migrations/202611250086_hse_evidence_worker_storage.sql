-- 086 DRAFT (HSE M05): Storage access for the Worker's dedicated Auth user. Local draft only, not applied. Needs 084 and 085. OPTIONAL step (24th): apply only with Mohamed's auth-write yes at that moment.
-- The Worker moves and deletes Storage objects through the Storage API as one dedicated Auth user (created by the Platform owner outside this file; no secret here).
-- That one user is registered in private.evidence_worker_users. Its rights on storage.objects:
--   sentriq-hse-evidence:   read, and move to quarantine (update that must end in the quarantine bucket), delete. No insert, no other update.
--   sentriq-hse-quarantine: read, insert (copy in), delete.
--   any other bucket:       nothing (no policy names it).
-- It has no tenant membership and no app role, so every tenant table and every api function refuses it (the registry trigger refuses a user that has a membership).
-- Normal users have no policy on the quarantine bucket at all (see the 084 read policy and the 082 reviewer policy: both are bound to the evidence bucket).
-- Roll back with supabase/rollbacks/202611250086_hse_evidence_worker_storage.rollback.sql.

create table if not exists private.evidence_worker_users (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  created_by text not null default session_user
);
alter table private.evidence_worker_users enable row level security;
alter table private.evidence_worker_users force row level security;
revoke all on private.evidence_worker_users from public, anon, authenticated, service_role;
-- exactly one Worker user at a time (to rotate: delete the row, register the new user)
create unique index if not exists evidence_worker_users_single_idx on private.evidence_worker_users ((true));

create or replace function private.guard_evidence_worker_user() returns trigger language plpgsql set search_path = '' as $f$
begin
  if exists (select 1 from iam.memberships m where m.user_id = new.user_id) then
    raise exception 'evidence_worker_user_has_membership' using errcode = '42501'; end if;
  return new;
end $f$;
revoke all on function private.guard_evidence_worker_user() from public, anon, authenticated;
drop trigger if exists evidence_worker_user_guard on private.evidence_worker_users;
create trigger evidence_worker_user_guard before insert or update on private.evidence_worker_users for each row execute function private.guard_evidence_worker_user();

create or replace function private.is_evidence_worker() returns boolean language sql stable security definer set search_path = '' as $f$
  select exists (select 1 from private.evidence_worker_users w where w.user_id = auth.uid())
$f$;
revoke all on function private.is_evidence_worker() from public, anon;
grant execute on function private.is_evidence_worker() to authenticated;

drop policy if exists sentriq_evidence_worker_read on storage.objects;
create policy sentriq_evidence_worker_read on storage.objects for select to authenticated
  using (bucket_id in ('sentriq-hse-evidence', 'sentriq-hse-quarantine') and private.is_evidence_worker());
drop policy if exists sentriq_evidence_worker_move on storage.objects;
create policy sentriq_evidence_worker_move on storage.objects for update to authenticated
  using (bucket_id = 'sentriq-hse-evidence' and private.is_evidence_worker())
  with check (bucket_id = 'sentriq-hse-quarantine' and private.is_evidence_worker());
drop policy if exists sentriq_evidence_worker_quarantine_insert on storage.objects;
create policy sentriq_evidence_worker_quarantine_insert on storage.objects for insert to authenticated
  with check (bucket_id = 'sentriq-hse-quarantine' and private.is_evidence_worker());
drop policy if exists sentriq_evidence_worker_delete on storage.objects;
create policy sentriq_evidence_worker_delete on storage.objects for delete to authenticated
  using (bucket_id in ('sentriq-hse-evidence', 'sentriq-hse-quarantine') and private.is_evidence_worker());

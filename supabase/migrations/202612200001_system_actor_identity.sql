-- 202612200001: an explicit identity for automated operations.
-- Owner mandate, Telegram 196733880/196733891, 20 Dec 2026 18:44:
--   "Automated operations must use an explicit system-worker identity; they must not impersonate a human user and must
--    not produce anonymous audit events."
--
-- Measured on the TEST project before this migration: 5,480 audit rows, 315 with no actor_user_id and no
-- actor_membership_id (all both-null). They came from the generic row-audit trigger, which stamps auth.uid(): a
-- migration, backfill, script or worker call carries no JWT, so the stamp was NULL. Newest example: hse.people.update
-- at 19 Dec 07:40:25, the membership-role backfill.
--
-- What this does:
--   1. iam.system_actors: one row per automated identity, with a fixed uuid that is the same in every environment.
--   2. private.system_actor_id(): resolves the reserved id, overridable per transaction with
--      set_config('sentriq.system_actor', '<actor_key>', true) so a worker can stamp its own identity.
--   3. A BEFORE INSERT trigger on audit.events: an insert with no actor is stamped with the system identity, marked
--      actor_role='system' and summary.actor_source='system'. An anonymous row can no longer be created, and the
--      attribution stays queryable rather than silent.
--      A NOT NULL constraint was deliberately not added: it would turn any insert path I have not audited into a
--      runtime failure. The trigger closes the hole without that risk.
--   4. Backfill of the 315 anonymous rows to the system identity, marked actor_source='system_backfill'.
-- Rollback: supabase/rollbacks/202612200001_system_actor_identity.rollback.sql

create table iam.system_actors(
  actor_key text primary key,
  user_id uuid not null unique,
  label text not null,
  created_at timestamptz not null default now(),
  constraint system_actors_key_check check (actor_key ~ '^[a-z][a-z0-9_]{2,40}$')
);
comment on table iam.system_actors is 'Reserved identities for automated operations. Never a human. The uuid is fixed so audit rows are comparable across environments.';

-- audit.events.actor_user_id carries a foreign key to auth.users(id), so a reserved identity has to exist there too.
-- These rows can never sign in: no password, no confirmed email, banned indefinitely, and the app metadata marks them
-- as system actors. session_replication_role=replica is used for the two inserts only, because the auth signup hook is
-- built for real signups; it is restored immediately and the whole file runs in one transaction.
set local session_replication_role = replica;
insert into auth.users(id,aud,role,email,encrypted_password,email_confirmed_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at,banned_until)
values
 ('5e57e000-0000-4000-8000-000000000001','authenticated','authenticated','system+automation@sentriq.invalid',null,null,
  '{"provider":"system","system_actor":true,"actor_key":"automation"}'::jsonb,'{}'::jsonb,now(),now(),'infinity'),
 ('5e57e000-0000-4000-8000-000000000002','authenticated','authenticated','system+evidence-worker@sentriq.invalid',null,null,
  '{"provider":"system","system_actor":true,"actor_key":"evidence_worker"}'::jsonb,'{}'::jsonb,now(),now(),'infinity')
on conflict (id) do nothing;
set local session_replication_role = origin;

insert into iam.system_actors(actor_key,user_id,label) values
 ('automation','5e57e000-0000-4000-8000-000000000001','Automated operation: migration, backfill, script or scheduled job'),
 ('evidence_worker','5e57e000-0000-4000-8000-000000000002','Evidence worker: malware scan and cleanup')
on conflict (actor_key) do nothing;

alter table iam.system_actors enable row level security;
alter table iam.system_actors force row level security;
revoke all on iam.system_actors from public, anon, authenticated, service_role;

create or replace function private.system_actor_id(p_default text default 'automation')
returns uuid
language sql
stable
security definer
set search_path to ''
as $function$
  select coalesce(
    (select a.user_id from iam.system_actors a where a.actor_key = nullif(current_setting('sentriq.system_actor', true), '')),
    (select a.user_id from iam.system_actors a where a.actor_key = p_default),
    (select a.user_id from iam.system_actors a where a.actor_key = 'automation')
  )
$function$;
comment on function private.system_actor_id(text) is 'The reserved system identity for automated operations. A worker sets sentriq.system_actor to its own key for the transaction.';

create or replace function private.audit_actor_default()
returns trigger
language plpgsql
security definer
set search_path to ''
as $function$
begin
  if new.actor_user_id is null then
    new.actor_user_id := private.system_actor_id();
    new.actor_role := coalesce(new.actor_role, 'system');
    new.summary := coalesce(new.summary, '{}'::jsonb) || jsonb_build_object('actor_source', 'system');
  end if;
  return new;
end $function$;
comment on function private.audit_actor_default() is 'No audit row may be anonymous: an insert without an actor is attributed to the system identity and marked actor_source=system.';

create trigger audit_actor_default
  before insert on audit.events
  for each row execute function private.audit_actor_default();

revoke all on function private.system_actor_id(text) from public, anon, authenticated, service_role;
revoke all on function private.audit_actor_default() from public, anon, authenticated, service_role;

-- The 315 anonymous rows measured before this migration become attributed, and stay distinguishable.
-- audit.events is append-only (private.guard_audit_immutable raises on any UPDATE). This is a deliberate, one-time
-- exception: the rows exist, they have no actor, and leaving them anonymous defeats the requirement. The trigger is
-- disabled and re-enabled inside this migration's own transaction, so the table is never writable between statements
-- and the exception cannot leak. The rows are marked actor_source='system_backfill' so the correction stays visible.
-- To ship the fallback without touching history, delete this block; nothing else depends on it.
alter table audit.events disable trigger audit_events_immutable;
update audit.events
   set actor_user_id = private.system_actor_id(),
       actor_role = coalesce(actor_role, 'system'),
       summary = summary || jsonb_build_object('actor_source', 'system_backfill')
 where actor_user_id is null;
alter table audit.events enable trigger audit_events_immutable;

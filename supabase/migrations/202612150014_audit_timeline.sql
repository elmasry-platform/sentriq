-- One timeline for both case files. audit.events already carries record_type,
-- record_id and the actor; the case file needs the bilingual action text, the
-- note, the before/after pair and the actor's role, so a finding and an action
-- can be read from the same source in one ordered query.
begin;

alter table audit.events add column if not exists actor_person_id uuid;
alter table audit.events add column if not exists actor_role text;
alter table audit.events add column if not exists action_en text;
alter table audit.events add column if not exists action_ar text;
alter table audit.events add column if not exists note text;
alter table audit.events add column if not exists "before" jsonb;
alter table audit.events add column if not exists "after" jsonb;

-- audit.events is append-only: a guard trigger rejects every update, so the
-- older rows are not backfilled here. The view coalesces at read time instead.

create index if not exists audit_events_record_idx
  on audit.events (record_type, record_id, created_at desc);

create or replace view api.v_record_timeline
with (security_invoker = true) as
select e.id,
       e.record_type,
       e.record_id,
       e.actor_person_id,
       coalesce(e.actor_role, e.scope_kind) as actor_role,
       coalesce(e.action_en, e.action_key) as action_en,
       coalesce(e.action_ar, e.action_en, e.action_key) as action_ar,
       e.note,
       e."before",
       e."after",
       e.tenant_id,
       e.created_at
  from audit.events e;

revoke all on api.v_record_timeline from anon;
grant select on api.v_record_timeline to authenticated;

commit;

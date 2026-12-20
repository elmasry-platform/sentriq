-- OPTIONAL, NOT APPLIED BY DEFAULT. Do not merge this file as part of the actor-identity change.
--
-- What it does: attributes the 315 audit rows that were written with no actor before 202612200001 to the reserved
-- system identity, marking each one summary.actor_source='system_backfill' so the correction stays visible.
--
-- Why it is separate: those rows are the historical record. The owner's requirement is that automated operations must
-- not produce anonymous events going forward, and 202612200001 achieves that with a trigger. Rewriting the past is a
-- different decision, and an audit trail that carries its own gaps and explains them is stronger evidence than one
-- rewritten to look complete. This file exists so the option is available if he ever wants it.
--
-- Measured before writing it (TEST, read-only): 5,480 audit rows, 315 anonymous (actor_user_id and actor_membership_id
-- both null). By day: 139 on 16 Dec, 63 on 18 Dec, 18 on 19 Dec, 0 on 20 Dec. Newest: hse.people.update at
-- 19 Dec 07:40:25, the membership-role backfill.
--
-- Requires 202612200001_system_actor_identity (the reserved identity must exist). Apply only by explicit decision.
-- Rollback: supabase/rollbacks/202612200003_audit_actor_backfill_optional.rollback.sql

do $$
begin
  if not exists (select 1 from iam.system_actors where actor_key = 'automation') then
    raise exception 'apply 202612200001_system_actor_identity first: the automation identity is missing';
  end if;
end $$;

-- audit.events is append-only (private.guard_audit_immutable raises on any UPDATE). This is a deliberate, one-time
-- exception, performed with the trigger disabled inside a single transaction so the table is never writable between
-- statements and the exception cannot leak.
alter table audit.events disable trigger audit_events_immutable;
update audit.events
   set actor_user_id = '5e57e000-0000-4000-8000-000000000001'::uuid,
       actor_role = coalesce(actor_role, 'system'),
       summary = summary || jsonb_build_object('actor_source', 'system_backfill')
 where actor_user_id is null;
alter table audit.events enable trigger audit_events_immutable;

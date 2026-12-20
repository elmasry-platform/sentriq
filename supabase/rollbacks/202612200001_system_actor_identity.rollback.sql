-- Rollback of 202612200001_system_actor_identity.
-- Drops the reserved identities and the audit fallback, and returns the backfilled rows to NULL so the pre-migration
-- state is exactly restored. Run only if the system-identity model is abandoned; it re-opens anonymous audit rows.
drop trigger if exists audit_actor_default on audit.events;
update audit.events
   set actor_user_id = null,
       actor_role = case when actor_role = 'system' then null else actor_role end,
       summary = summary - 'actor_source'
 where summary->>'actor_source' in ('system', 'system_backfill');
drop function if exists private.audit_actor_default();
drop function if exists private.system_actor_id(text);
drop table if exists iam.system_actors;
-- The reserved auth.users rows go last: audit.events references them.
delete from auth.users where id in ('5e57e000-0000-4000-8000-000000000001','5e57e000-0000-4000-8000-000000000002');

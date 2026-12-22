-- Rollback of 202612200028_system_actor_identity.
-- Drops the reserved identities and the audit fallback. Audit rows written while the trigger existed keep their system
-- attribution and their actor_source marker: they are history, and this rollback does not rewrite history. The 315 rows
-- that were anonymous before the migration were never touched.
drop trigger if exists audit_actor_default on audit.events;
drop function if exists private.audit_actor_default();
drop function if exists private.system_actor_id(text);
drop table if exists iam.system_actors;
-- The reserved auth.users rows are removed only when no audit row references them: audit.events is append-only, so a
-- row stamped with the system identity keeps its author, and the foreign key must stay satisfiable. If history exists,
-- the two identities stay in auth.users as inert, unloginable rows.
delete from auth.users u
 where u.id in ('5e57e000-0000-4000-8000-000000000001','5e57e000-0000-4000-8000-000000000002')
   and not exists (select 1 from audit.events e where e.actor_user_id = u.id);

-- Rollback of 202612200001_system_actor_identity.
-- Drops the reserved identities and the audit fallback. Audit rows written while the trigger existed keep their system
-- attribution and their actor_source marker: they are history, and this rollback does not rewrite history. The 315 rows
-- that were anonymous before the migration were never touched.
drop trigger if exists audit_actor_default on audit.events;
drop function if exists private.audit_actor_default();
drop function if exists private.system_actor_id(text);
drop table if exists iam.system_actors;
delete from auth.users where id in ('5e57e000-0000-4000-8000-000000000001','5e57e000-0000-4000-8000-000000000002');

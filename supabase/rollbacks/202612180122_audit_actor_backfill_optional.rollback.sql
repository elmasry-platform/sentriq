-- Rollback of 202612180122_audit_actor_backfill_optional: returns the backfilled rows to NULL.
alter table audit.events disable trigger audit_events_immutable;
update audit.events
   set actor_user_id = null,
       actor_role = case when actor_role = 'system' then null else actor_role end,
       summary = summary - 'actor_source'
 where summary->>'actor_source' = 'system_backfill';
alter table audit.events enable trigger audit_events_immutable;

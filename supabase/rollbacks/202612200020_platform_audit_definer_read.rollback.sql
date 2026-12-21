-- Rollback of 118. Drops the platform-plane read surface. audit.events is untouched either way.
begin;
drop view if exists api.v_platform_audit_events;
commit;

-- rollback for 202612150014.
begin;
drop view if exists api.v_record_timeline;
drop index if exists audit.audit_events_record_idx;
alter table audit.events drop column if exists "after";
alter table audit.events drop column if exists "before";
alter table audit.events drop column if exists note;
alter table audit.events drop column if exists action_ar;
alter table audit.events drop column if exists action_en;
alter table audit.events drop column if exists actor_role;
alter table audit.events drop column if exists actor_person_id;
commit;

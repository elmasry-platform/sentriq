-- Rollback of 069. Drops the schedule views, functions and tables. Data loss: all schedules and occurrences (generated draft inspections stay).
drop view if exists api.v_occurrences;
drop view if exists api.v_schedules;
drop function if exists api.schedule_upgrade(uuid, integer);
drop function if exists api.schedule_reassign(uuid, integer, uuid);
drop function if exists api.schedule_cancel(uuid, integer, text);
drop function if exists api.schedule_create(uuid, uuid, uuid, text, text, integer, date, date, text, integer, uuid, uuid);
drop function if exists api.schedule_generate_run(uuid);
drop function if exists private.schedule_generate(date, uuid);
drop function if exists private.schedule_draft_untouched(uuid, uuid);
drop function if exists private.schedule_dates(text, integer, date, date, date, date);
drop function if exists private.schedule_reason_ok(text);
drop table if exists hse.inspection_occurrences;
drop table if exists hse.inspection_schedules;

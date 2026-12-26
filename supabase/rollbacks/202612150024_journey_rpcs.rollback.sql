-- rollback for 202612150024.
begin;
drop function if exists api.hse_action_create(uuid,text,text,text,text,uuid,uuid,date);
drop function if exists api.hse_finding_set_status(uuid,text,text,integer);
drop function if exists api.hse_inspection_submit(uuid,jsonb,integer);
drop function if exists api.hse_inspection_save_responses(uuid,jsonb,integer);
drop function if exists api.hse_inspection_start(uuid,uuid,uuid,text,uuid,text);
drop function if exists api.hse_form_publish(uuid,integer);
drop function if exists api.hse_form_from_template(uuid,uuid,text,text);
commit;

-- rollback for 202612150009.
begin;
drop view if exists api.v_library_templates;
drop table if exists hse.public_form_templates;
commit;

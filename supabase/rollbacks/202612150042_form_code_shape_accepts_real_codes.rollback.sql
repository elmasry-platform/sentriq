-- rollback for 202612150042: put the FRM-NNN shape back on hse.form_templates.code.
begin;

alter table hse.form_templates drop constraint if exists form_templates_code_shape_check;
alter table hse.form_templates add constraint form_templates_code_shape_check
  check (code ~ '^[A-Z]{3}-[0-9]{3,}$');

commit;

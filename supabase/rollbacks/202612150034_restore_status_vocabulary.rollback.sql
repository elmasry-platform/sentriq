-- rollback for 202612150034: restore the narrower vocabulary and the unique indexes.
begin;
alter table hse.form_templates drop constraint if exists form_templates_status_check;
alter table hse.form_templates add constraint form_templates_status_check
  check (status in ('draft','submitted','in_review','returned','approved','published','archived'));
alter table hse.inspections drop constraint if exists inspections_status_check;
alter table hse.inspections add constraint inspections_status_check
  check (status in ('draft','submitted','in_review','returned','approved','queued','in_progress','completed'));
drop index if exists hse.inspections_code_idx;
create unique index if not exists inspections_code_key on hse.inspections (code);
drop index if exists hse.form_templates_tenant_code_revision_idx;
create unique index if not exists form_templates_tenant_code_revision_key
  on hse.form_templates (tenant_id, code, revision);
commit;

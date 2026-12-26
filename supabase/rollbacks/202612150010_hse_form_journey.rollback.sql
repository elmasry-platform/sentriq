-- rollback for 202612150010.
begin;
drop index if exists hse.form_versions_template_idx;
drop index if exists hse.form_templates_source_idx;
alter table hse.form_templates drop constraint if exists form_templates_status_check;
drop index if exists hse.form_templates_tenant_code_revision_key;
alter table hse.form_templates drop constraint if exists form_templates_code_shape_check;
alter table hse.form_templates drop column if exists owner_name;
alter table hse.form_templates drop column if exists summary_ar;
alter table hse.form_templates drop column if exists summary_en;
alter table hse.form_templates drop column if exists source_template_id;
alter table hse.form_templates drop column if exists code;
commit;

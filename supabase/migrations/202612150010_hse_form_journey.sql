-- Company form journey: the code the register shows, the template a copy came
-- from, the summary the register and the builder header render, and the owner
-- name snapshot.
--
-- hse.form_templates already carries tenant_id, title jsonb, definition,
-- revision and the approval-chain status, and hse.form_versions already
-- carries template_id, version, snapshot, published_at and published_by. Those
-- columns are the source and are not duplicated here: the bilingual titles are
-- read from title->>'en' / title->>'ar' by the API layer. Only what is missing
-- is added.
begin;

alter table hse.form_templates add column if not exists code text;
alter table hse.form_templates add column if not exists source_template_id uuid references hse.public_form_templates(id) on delete restrict;
alter table hse.form_templates add column if not exists summary_en text;
alter table hse.form_templates add column if not exists summary_ar text;
alter table hse.form_templates add column if not exists owner_name text;

update hse.form_templates f
   set code = 'FRM-' || lpad(((select count(*) from hse.form_templates g
                                where g.tenant_id = f.tenant_id
                                  and (g.created_at, g.id) <= (f.created_at, f.id)) + 100)::text, 3, '0')
 where f.code is null;

alter table hse.form_templates alter column code set not null;

alter table hse.form_templates drop constraint if exists form_templates_code_shape_check;
alter table hse.form_templates add constraint form_templates_code_shape_check
  check (code ~ '^[A-Z]{3}-[0-9]{3,}$');

create unique index if not exists form_templates_tenant_code_revision_key
  on hse.form_templates (tenant_id, code, revision);

-- Both vocabularies stay valid: the approval chain's five values and the
-- journey's four. Nothing that exists today is rejected, and no row is rewritten:
-- the deployed database holds templates in in_approval and retired, and the base
-- approval trigger still reads and writes in_approval, so a list that omits them
-- fails the whole migration on a populated database. A narrow list here was the
-- first statement this branch ever failed on outside CI, which only ever ran the
-- chain against an empty database.
alter table hse.form_templates drop constraint if exists form_templates_status_check;
alter table hse.form_templates add constraint form_templates_status_check
  check (status in ('draft','in_approval','submitted','in_review','returned','approved',
                    'published','retired','archived'));

create index if not exists form_templates_source_idx
  on hse.form_templates (source_template_id)
  where source_template_id is not null;

create index if not exists form_versions_template_idx
  on hse.form_versions (template_id, version desc);

commit;

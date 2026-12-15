-- Two things this branch got wrong, found by the suite it did not run.
--
-- 1. form_templates.status. The schema on main allowed draft, in_approval,
--    published, retired, archived. Migration 010 replaced that list with the
--    journey's approval chain and dropped in_approval and retired, so every row
--    and every insert that used them was refused: form_submit_for_approval could
--    not move a form into approval, and retiring a form failed. The vocabulary is
--    the union of both, which is what it should have been.
-- 2. inspections.status. The journey's list left out 'cancelled', which the
--    cancellation paths already use.
--
-- The two unique indexes below were also mine, and both forbid rows the product
-- already creates: a cloned inspection reuses a code, and a template revision can
-- share a code with an earlier revision of the same template. They become plain
-- indexes; the API still mints unique codes.
begin;

alter table hse.form_templates drop constraint if exists form_templates_status_check;
alter table hse.form_templates add constraint form_templates_status_check
  check (status in ('draft','in_approval','submitted','in_review','returned','approved',
                    'published','retired','archived'));

alter table hse.inspections drop constraint if exists inspections_status_check;
alter table hse.inspections add constraint inspections_status_check
  check (status in ('draft','queued','in_progress','completed','cancelled',
                    'submitted','in_review','returned','approved'));

drop index if exists hse.inspections_code_key;
create index if not exists inspections_code_idx on hse.inspections (code);

drop index if exists hse.form_templates_tenant_code_revision_key;
create index if not exists form_templates_tenant_code_revision_idx
  on hse.form_templates (tenant_id, code, revision);

commit;

-- Inspection journey. The runner needs a code, the facility area, a form
-- snapshot that never moves when the form is revised later, the inspector
-- name, the response array the field worker writes, the derived finding ids
-- and the cohort flag the completion metric counts.
--
-- Existing columns stay the source where they already carry the fact:
-- template_id is the form, inspector_membership_id is the inspector, title is
-- the English title (title_ar is added), and answers is kept written for
-- backward compatibility while responses becomes the read path.
begin;

alter table hse.inspections add column if not exists code text;
alter table hse.inspections add column if not exists facility_area text;
alter table hse.inspections add column if not exists facility_area_ar text;
alter table hse.inspections add column if not exists form_code text;
alter table hse.inspections add column if not exists form_title_en text;
alter table hse.inspections add column if not exists form_title_ar text;
alter table hse.inspections add column if not exists form_revision integer;
alter table hse.inspections add column if not exists inspector_name text;
alter table hse.inspections add column if not exists title_ar text;
alter table hse.inspections add column if not exists in_current_cohort boolean not null default true;
alter table hse.inspections add column if not exists scheduled_date date;
alter table hse.inspections add column if not exists completed_date date;
alter table hse.inspections add column if not exists responses jsonb not null default '[]'::jsonb;
alter table hse.inspections add column if not exists derived_finding_ids uuid[] not null default '{}';
alter table hse.inspections add column if not exists review_note text;

-- The backfills below write rows that already exist, and a data migration has no
-- signed-in actor for the update guard. They run with triggers off, the way the
-- suite's fixtures do; the constraints still apply.
set local session_replication_role = replica;

update hse.inspections i
   set code = 'INS-' || to_char(coalesce(i.created_at, now()), 'YYYY') || '-'
              || lpad(((select count(*) from hse.inspections j
                         where j.tenant_id = i.tenant_id
                           and (j.created_at, j.id) <= (i.created_at, i.id)) + 100)::text, 3, '0')
 where i.code is null;

update hse.inspections set scheduled_date = (created_at at time zone 'UTC')::date
 where scheduled_date is null;
update hse.inspections set completed_date = (submitted_at at time zone 'UTC')::date
 where completed_date is null and submitted_at is not null;
update hse.inspections set responses = answers
 where responses = '[]'::jsonb and answers is not null and answers <> '[]'::jsonb;

update hse.inspections i
   set form_code = f.code,
       form_title_en = coalesce(f.title->>'en', f.title->>'en-US', i.title),
       form_title_ar = coalesce(f.title->>'ar', f.title->>'en', i.title),
       form_revision = coalesce(i.form_revision, f.revision)
  from hse.form_templates f
 where f.id = i.template_id
   and (i.form_code is null or i.form_title_en is null or i.form_revision is null);

update hse.inspections i
   set inspector_name = m.display_name
  from iam.memberships m
 where m.id = i.inspector_membership_id
   and i.inspector_name is null;

set local session_replication_role = origin;

alter table hse.inspections alter column code set not null;

-- A code is numbered per tenant, so its uniqueness is per tenant too: the shape
-- sites, org_units and people already use. Unique on code alone fails the moment a
-- second tenant's numbering reaches the same number.
create unique index if not exists inspections_code_key on hse.inspections (tenant_id, code);

-- Old and new vocabularies both stay valid; the mapping from the approval
-- chain's values to the journey's is done by the API layer, not by rejecting
-- rows that exist.
alter table hse.inspections drop constraint if exists inspections_status_check;
alter table hse.inspections add constraint inspections_status_check
  check (status in ('draft','submitted','in_review','returned','approved',
                    'queued','in_progress','completed'));

create index if not exists inspections_tenant_status_idx
  on hse.inspections (tenant_id, status, scheduled_date desc);
create index if not exists inspections_cohort_idx
  on hse.inspections (tenant_id, in_current_cohort, status);

commit;

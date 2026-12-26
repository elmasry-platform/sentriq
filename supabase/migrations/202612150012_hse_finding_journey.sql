-- Finding journey: the case file needs a code, severity, an owner and a due
-- date, and the full traceability chain from the inspection down to the answer
-- that raised it.
--
-- Existing columns stay the source: title is the English title, description is
-- the English description, inspection_id is the source inspection, question_id
-- is the source question code, and priority stays as the deprecated alias of
-- severity, backfilled and no longer read.
begin;

alter table hse.findings add column if not exists code text;
alter table hse.findings add column if not exists facility_area text;
alter table hse.findings add column if not exists facility_area_ar text;
alter table hse.findings add column if not exists title_ar text;
alter table hse.findings add column if not exists description_ar text;
alter table hse.findings add column if not exists severity text;
alter table hse.findings add column if not exists owner_id uuid;
alter table hse.findings add column if not exists owner_name text;
alter table hse.findings add column if not exists raised_date date;
alter table hse.findings add column if not exists due_date date;
alter table hse.findings add column if not exists closed_date date;
alter table hse.findings add column if not exists source_inspection_code text;
alter table hse.findings add column if not exists source_form_revision integer;
alter table hse.findings add column if not exists source_section_en text;
alter table hse.findings add column if not exists source_section_ar text;
alter table hse.findings add column if not exists source_question_en text;
alter table hse.findings add column if not exists source_question_ar text;
alter table hse.findings add column if not exists source_answer text;
alter table hse.findings add column if not exists linked_action_ids uuid[] not null default '{}';

-- A data migration has no signed-in actor for the row guard; the backfills run
-- with triggers off, the way the suite's fixtures do.
set local session_replication_role = replica;

with base as (
  select distinct tenant_id, private.code_sequence('finding', tenant_id) as b
    from hse.findings where code is null
), numbered as (
  select r.id, b.b + row_number() over (partition by r.tenant_id order by r.created_at, r.id) as n
    from hse.findings r join base b on b.tenant_id = r.tenant_id
   where r.code is null
)
update hse.findings r set code = private.format_code('finding', numbered.n::int)
  from numbered where numbered.id = r.id;

update hse.findings set severity = priority where severity is null;
update hse.findings set raised_date = (created_at at time zone 'UTC')::date where raised_date is null;
update hse.findings set due_date = raised_date + 7 where due_date is null;
update hse.findings set closed_date = (updated_at at time zone 'UTC')::date
 where closed_date is null and status in ('resolved','closed');

update hse.findings f
   set source_inspection_code = i.code,
       source_form_revision = i.form_revision
  from hse.inspections i
 where i.id = f.inspection_id
   and (f.source_inspection_code is null or f.source_form_revision is null);

set local session_replication_role = origin;

alter table hse.findings alter column code set not null;
alter table hse.findings alter column severity set not null;
alter table hse.findings alter column raised_date set not null;

create unique index if not exists findings_code_key on hse.findings (tenant_id, code);

alter table hse.findings drop constraint if exists findings_severity_check;
alter table hse.findings add constraint findings_severity_check
  check (severity in ('critical','high','medium','low'));

-- Both vocabularies stay valid. 'action_created' and 'resolved' are what the
-- rows carry today; 'under_review' and 'closed' are the journey's.
alter table hse.findings drop constraint if exists findings_status_check;
alter table hse.findings add constraint findings_status_check
  check (status in ('open','action_created','resolved','under_review','closed'));

create index if not exists findings_tenant_status_idx
  on hse.findings (tenant_id, status, severity, due_date);
create index if not exists findings_site_idx on hse.findings (site_id, status);
create index if not exists findings_owner_idx
  on hse.findings (owner_id) where owner_id is not null;

commit;

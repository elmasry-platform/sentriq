-- Corrective action journey. The case file needs a code, an assignee and an
-- independent reviewer, a scope, the dates the SLA labels read, the return
-- reason and the origin chain.
--
-- Existing columns stay the source: title and description are the English
-- title and scope, finding_id and inspection_id are the origin,
-- owner_membership_id is the deprecated alias of assignee_id and plan_due_at of
-- due_date. Both are backfilled and no longer read.
begin;

alter table hse.corrective_actions add column if not exists code text;
alter table hse.corrective_actions add column if not exists facility_area text;
alter table hse.corrective_actions add column if not exists facility_area_ar text;
alter table hse.corrective_actions add column if not exists title_ar text;
alter table hse.corrective_actions add column if not exists scope_description_ar text;
alter table hse.corrective_actions add column if not exists assignee_id uuid;
alter table hse.corrective_actions add column if not exists assignee_name text;
alter table hse.corrective_actions add column if not exists reviewer_id uuid;
alter table hse.corrective_actions add column if not exists reviewer_name text;
alter table hse.corrective_actions add column if not exists created_date date;
alter table hse.corrective_actions add column if not exists response_due_date date;
alter table hse.corrective_actions add column if not exists due_date date;
alter table hse.corrective_actions add column if not exists closed_date date;
alter table hse.corrective_actions add column if not exists last_return_reason text;
alter table hse.corrective_actions add column if not exists source_finding_code text;
alter table hse.corrective_actions add column if not exists source_inspection_code text;

-- A data migration has no signed-in actor for the row guard; the backfills run
-- with triggers off, the way the suite's fixtures do.
set local session_replication_role = replica;

with base as (
  select distinct tenant_id, private.code_sequence('action', tenant_id) as b
    from hse.corrective_actions where code is null
), numbered as (
  select r.id, b.b + row_number() over (partition by r.tenant_id order by r.created_at, r.id) as n
    from hse.corrective_actions r join base b on b.tenant_id = r.tenant_id
   where r.code is null
)
update hse.corrective_actions r set code = private.format_code('action', numbered.n::int)
  from numbered where numbered.id = r.id;

update hse.corrective_actions set assignee_id = owner_membership_id where assignee_id is null;
update hse.corrective_actions set created_date = (created_at at time zone 'UTC')::date where created_date is null;
update hse.corrective_actions set response_due_date = (response_due_at at time zone 'UTC')::date
 where response_due_date is null and response_due_at is not null;
update hse.corrective_actions set due_date = (plan_due_at at time zone 'UTC')::date
 where due_date is null and plan_due_at is not null;
update hse.corrective_actions set due_date = coalesce(response_due_date, created_date) + 7
 where due_date is null;
update hse.corrective_actions set closed_date = (updated_at at time zone 'UTC')::date
 where closed_date is null and status = 'closed';

update hse.corrective_actions a
   set source_finding_code = f.code
  from hse.findings f
 where f.id = a.finding_id and a.source_finding_code is null;

update hse.corrective_actions a
   set source_inspection_code = i.code
  from hse.inspections i
 where i.id = a.inspection_id and a.source_inspection_code is null;

set local session_replication_role = origin;

alter table hse.corrective_actions alter column code set not null;
alter table hse.corrective_actions alter column created_date set not null;

create unique index if not exists corrective_actions_code_key on hse.corrective_actions (tenant_id, code);

alter table hse.corrective_actions drop constraint if exists corrective_actions_priority_check;
alter table hse.corrective_actions add constraint corrective_actions_priority_check
  check (priority in ('critical','high','medium','low'));

-- Separation of duties is a database constraint, not a service convention.
-- Rows that predate the rule have no reviewer yet, so the check is skipped for
-- them rather than failing the migration; every new row is covered.
alter table hse.corrective_actions drop constraint if exists corrective_actions_separation_of_duties;
alter table hse.corrective_actions add constraint corrective_actions_separation_of_duties
  check (reviewer_id is null or assignee_id is null or assignee_id <> reviewer_id);

create index if not exists corrective_actions_tenant_status_idx
  on hse.corrective_actions (tenant_id, status, due_date);
create index if not exists corrective_actions_assignee_idx
  on hse.corrective_actions (assignee_id, status);
create index if not exists corrective_actions_reviewer_idx
  on hse.corrective_actions (reviewer_id, status);

commit;

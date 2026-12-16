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

-- One code scheme for every record that carries a human code, in one place, so a
-- backfilled row and a row created tomorrow can never mint the same code.
--
-- The old backfill numbered by row count and padded to a fixed width of three, so
-- once a tenant passed 999 rows lpad cut the number back: 1060 became 106 and
-- collided with the row that was really 106. A tenant with 1023 inspections lost
-- 13 codes that way. The width is now the wider of three and the number itself, so
-- a code can only get longer, never shorter.
create or replace function private.code_sequence(p_kind text, p_tenant uuid)
returns int language plpgsql stable security definer set search_path = '' as $$
declare v_max int;
begin
  if p_kind = 'inspection' then
    select max(regexp_replace(code, '^INS-[0-9]{4}-', '')::int) into v_max
      from hse.inspections
     where tenant_id = p_tenant and code ~ '^INS-[0-9]{4}-[0-9]+$'
       and regexp_replace(code, '^INS-[0-9]{4}-', '')::bigint < 1000000;
  elsif p_kind = 'finding' then
    select max(regexp_replace(code, '^FND-', '')::int) into v_max
      from hse.findings
     where tenant_id = p_tenant and code ~ '^FND-[0-9]+$'
       and regexp_replace(code, '^FND-', '')::bigint < 1000000;
  elsif p_kind = 'action' then
    select max(regexp_replace(code, '^ACT-', '')::int) into v_max
      from hse.corrective_actions
     where tenant_id = p_tenant and code ~ '^ACT-[0-9]+$'
       and regexp_replace(code, '^ACT-', '')::bigint < 1000000;
  elsif p_kind = 'template' then
    select max(regexp_replace(code, '^FRM-', '')::int) into v_max
      from hse.form_templates
     where tenant_id = p_tenant and code ~ '^FRM-[0-9]+$'
       and regexp_replace(code, '^FRM-', '')::bigint < 1000000;
  else
    raise exception 'unknown code kind %', p_kind using errcode = '22023';
  end if;
  return coalesce(v_max, case when p_kind = 'template' then 0 else 99 end);
end $$;

create or replace function private.format_code(p_kind text, p_n int)
returns text language sql stable set search_path = '' as $$
  select case p_kind
    when 'inspection' then 'INS-' || to_char(current_date, 'YYYY') || '-' ||
                              lpad(p_n::text, greatest(3, length(p_n::text)), '0')
    when 'finding' then 'FND-' || lpad(p_n::text, greatest(3, length(p_n::text)), '0')
    when 'action' then 'ACT-' || lpad(p_n::text, greatest(3, length(p_n::text)), '0')
    when 'template' then 'FRM-' || lpad(p_n::text, greatest(3, length(p_n::text)), '0')
  end $$;

-- The next code for a new row: one past the highest this tenant already holds.
-- Placeholder codes live above this ceiling and are ignored when the next code is
-- computed, so a fixture row never pushes a tenant's numbering into the reserved range.
-- The code a row gets when the trigger cannot run (a fixture insert with triggers
-- off, which is how the suite seeds rows) is drawn from a reserved high range, so it
-- can never collide with a tenant's own numbering, which starts at 100.
create sequence if not exists private.code_placeholder start with 1000000;

create or replace function private.next_code(p_kind text, p_tenant uuid)
returns text language sql stable security definer set search_path = '' as $$
  select private.format_code(p_kind, private.code_sequence(p_kind, p_tenant) + 1) $$;

revoke all on function private.code_sequence(text, uuid), private.format_code(text, int), private.next_code(text, uuid) from public, anon, authenticated;



-- The backfill numbers each tenant's rows in the same scheme the generator uses:
-- it starts one past the highest code the tenant already holds, so a row created
-- after the migration cannot land on a backfilled one.
with base as (
  select distinct tenant_id, private.code_sequence('inspection', tenant_id) as b
    from hse.inspections where code is null
), numbered as (
  select i.id, b.b + row_number() over (partition by i.tenant_id order by i.created_at, i.id) as n
    from hse.inspections i join base b on b.tenant_id = i.tenant_id
   where i.code is null
)
update hse.inspections i set code = private.format_code('inspection', numbered.n::int)
  from numbered where numbered.id = i.id;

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

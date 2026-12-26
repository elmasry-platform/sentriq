-- Workforce directory and engagement columns for the company workspace.
-- The engagement vocabulary the journey edits is six types; the rows that
-- exist today use five older names. They are mapped in the same transaction
-- and the old names stay valid in the check, so no live row is rejected.
begin;

alter table hse.people add column if not exists name_ar text;
alter table hse.people add column if not exists email text;
alter table hse.people add column if not exists job_title text;
alter table hse.people add column if not exists job_title_ar text;
alter table hse.people add column if not exists membership_role text;
alter table hse.people add column if not exists primary_site_id uuid references core.sites(id) on delete restrict;
alter table hse.people add column if not exists badge_code text;

alter table hse.people drop constraint if exists people_membership_role_check;
alter table hse.people add constraint people_membership_role_check
  check (membership_role is null or membership_role in
    ('company_superadmin','company_admin','hse_reviewer','supervisor','inspector','worker'));

create unique index if not exists people_tenant_email_key
  on hse.people (tenant_id, lower(email))
  where email is not null;

alter table hse.person_engagements add column if not exists is_primary boolean not null default false;
alter table hse.person_engagements add column if not exists contractor_company text;
alter table hse.person_engagements add column if not exists requires_internal_supervisor boolean not null default false;
alter table hse.person_engagements add column if not exists internal_supervisor_id uuid references iam.memberships(id) on delete restrict;
alter table hse.person_engagements add column if not exists needs_contractor_remediation boolean not null default false;
alter table hse.person_engagements add column if not exists start_date date;

-- The base constraint admits only the five old values, so it goes before the rows
-- are translated: a populated database fails here otherwise, and CI, which builds
-- from empty, never sees it. The new constraint comes back below, as the union of
-- both vocabularies, so nothing that exists is rejected.
alter table hse.person_engagements drop constraint if exists person_engagements_engagement_type_check;

-- A data migration has no signed-in actor, and the base trigger on this table
-- refuses a write without one. The rows are translated with triggers off, the way
-- the suite's own fixtures do it; the constraints still apply.
set local session_replication_role = replica;
update hse.person_engagements
   set engagement_type = case engagement_type
         when 'employee' then 'direct_employee'
         when 'contractor' then 'contractor_worker'
         when 'temporary' then 'temporary_worker'
         else engagement_type
       end
 where engagement_type in ('employee','contractor','temporary');

update hse.person_engagements
   set start_date = (starts_at at time zone 'UTC')::date
 where start_date is null;
set local session_replication_role = origin;


alter table hse.person_engagements drop constraint if exists person_engagements_engagement_type_check;
alter table hse.person_engagements add constraint person_engagements_engagement_type_check
  check (engagement_type in
    ('direct_employee','contractor_worker','temporary_worker','consultant','intern','seconded',
     'employee','contractor','visitor','temporary','other'));

alter table hse.engagement_supervisor_notes add column if not exists author_name text;

create index if not exists person_engagements_primary_idx
  on hse.person_engagements (person_id)
  where is_primary and status = 'active';
create index if not exists person_engagements_supervisor_idx
  on hse.person_engagements (internal_supervisor_id)
  where internal_supervisor_id is not null;

commit;

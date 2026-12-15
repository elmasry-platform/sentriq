-- rollback for 202612150003. The vocabulary mapping is not reversed; the
-- rollback refuses to run while mapped rows still use the new names instead of
-- corrupting them.
begin;
do $$
begin
  if exists (select 1 from hse.person_engagements
              where engagement_type in ('direct_employee','contractor_worker','temporary_worker',
                                        'consultant','intern','seconded')) then
    raise exception 'rollback refused: engagement_type rows use the new vocabulary';
  end if;
end $$;
drop index if exists hse.person_engagements_supervisor_idx;
drop index if exists hse.person_engagements_primary_idx;
alter table hse.engagement_supervisor_notes drop column if exists author_name;
alter table hse.person_engagements drop constraint if exists person_engagements_engagement_type_check;
alter table hse.person_engagements add constraint person_engagements_engagement_type_check
  check (engagement_type in ('employee','contractor','visitor','temporary','other'));
alter table hse.person_engagements drop column if exists start_date;
alter table hse.person_engagements drop column if exists needs_contractor_remediation;
alter table hse.person_engagements drop column if exists internal_supervisor_id;
alter table hse.person_engagements drop column if exists requires_internal_supervisor;
alter table hse.person_engagements drop column if exists contractor_company;
alter table hse.person_engagements drop column if exists is_primary;
drop index if exists hse.people_tenant_email_key;
alter table hse.people drop constraint if exists people_membership_role_check;
alter table hse.people drop column if exists badge_code;
alter table hse.people drop column if exists primary_site_id;
alter table hse.people drop column if exists membership_role;
alter table hse.people drop column if exists job_title_ar;
alter table hse.people drop column if exists job_title;
alter table hse.people drop column if exists email;
alter table hse.people drop column if exists name_ar;
commit;

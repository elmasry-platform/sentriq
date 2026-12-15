-- The engagement invariants the company workspace promises are enforced here,
-- in the database, not only in the backend or the UI: one primary engagement
-- per person, a contractor company exactly when the engagement is a contractor
-- engagement, and an org unit that actually belongs to the site.
-- The delegation revoke on engagement end already exists as trigger
-- delegation_engagement_end (migration 202611240002) and is asserted, not
-- recreated.
begin;

create or replace function private.guard_engagement_single_primary() returns trigger
language plpgsql security definer set search_path='' as $$
begin
  if new.is_primary and new.status = 'active' then
    update hse.person_engagements e
       set is_primary = false
     where e.person_id = new.person_id
       and e.id is distinct from new.id
       and e.status = 'active'
       and e.is_primary;
  end if;
  return new;
end $$;

drop trigger if exists engagement_single_primary on hse.person_engagements;
create trigger engagement_single_primary
  before insert or update of is_primary, status on hse.person_engagements
  for each row execute function private.guard_engagement_single_primary();

create or replace function private.guard_engagement_contractor_company() returns trigger
language plpgsql security definer set search_path='' as $$
begin
  if new.engagement_type = 'contractor_worker' then
    if new.contractor_company is null or length(btrim(new.contractor_company)) = 0 then
      raise exception 'contractor_company_required' using errcode = '23514';
    end if;
  else
    new.contractor_company := null;
  end if;
  return new;
end $$;

drop trigger if exists engagement_contractor_company on hse.person_engagements;
create trigger engagement_contractor_company
  before insert or update of engagement_type, contractor_company on hse.person_engagements
  for each row execute function private.guard_engagement_contractor_company();

create or replace function private.guard_engagement_site_org_unit() returns trigger
language plpgsql security definer set search_path='' as $$
begin
  if new.org_unit_id is not null and new.site_id is not null then
    if not exists (select 1 from core.site_org_units l
                    where l.site_id = new.site_id and l.org_unit_id = new.org_unit_id) then
      raise exception 'org_unit_site_mismatch' using errcode = '23514';
    end if;
  end if;
  return new;
end $$;

drop trigger if exists engagement_site_org_unit on hse.person_engagements;
create trigger engagement_site_org_unit
  before insert or update of site_id, org_unit_id on hse.person_engagements
  for each row execute function private.guard_engagement_site_org_unit();

do $$
begin
  if not exists (select 1 from pg_trigger t join pg_class c on c.oid = t.tgrelid
                  where c.relname = 'person_engagements'
                    and t.tgname = 'delegation_engagement_end') then
    raise exception 'delegation_engagement_end trigger is missing from hse.person_engagements';
  end if;
end $$;

commit;

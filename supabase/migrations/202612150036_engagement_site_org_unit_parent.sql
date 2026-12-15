-- A site's own org unit is a valid unit for its engagements.
--
-- The engagement guard only accepted a unit linked through core.site_org_units,
-- so a site that carries its unit on core.sites.org_unit_id - the ordinary shape
-- the company structure uses - refused every engagement placed in that unit. The
-- guard accepts both: the site's own unit, or a unit linked to the site.
begin;

create or replace function private.guard_engagement_site_org_unit() returns trigger
language plpgsql security definer set search_path='' as $$
begin
  if new.org_unit_id is not null and new.site_id is not null then
    if not exists (select 1 from core.sites s
                    where s.id = new.site_id and s.org_unit_id = new.org_unit_id)
       and not exists (select 1 from core.site_org_units l
                        where l.site_id = new.site_id and l.org_unit_id = new.org_unit_id) then
      raise exception 'org_unit_site_mismatch' using errcode = '23514';
    end if;
  end if;
  return new;
end $$;

commit;

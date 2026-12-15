-- rollback for 202612150036: back to the link-table-only rule.
begin;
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
commit;

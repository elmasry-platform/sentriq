-- rollback for 202612150023.
begin;
drop function if exists api.company_invitation_resend(uuid,uuid);
drop function if exists api.company_invitation_create(uuid,text,text,text,text);
drop function if exists api.set_company_access_rule(uuid,text,text);
drop function if exists api.engagement_note_add(uuid,uuid,text);
drop function if exists api.engagement_update(uuid,uuid,integer,text,boolean,uuid,uuid,text,boolean,uuid,date,date,text);
drop function if exists api.engagement_create(uuid,uuid,text,boolean,uuid,uuid,text,boolean,uuid,date,date);
drop function if exists api.person_set_status(uuid,uuid,text);
drop function if exists api.person_create(uuid,text,text,text,text,text,text,text,uuid);
drop function if exists api.org_unit_set_sites(uuid,uuid,uuid[]);
drop function if exists api.org_unit_update(uuid,uuid,text,text,text,text,text,uuid[]);
drop function if exists api.org_unit_create(uuid,text,text,text,text,text,uuid[]);
drop function if exists api.site_update(uuid,uuid,text,text,text,text,text,text,text);
drop function if exists api.site_create(uuid,text,text,text,text,text,text,text);
drop function if exists private.journey_can(uuid,text,uuid);
alter table hse.person_engagements drop column if exists revision;
create or replace function private.guard_person_engagement_site_org() returns trigger
language plpgsql security definer set search_path='' as $$
declare v_site_org uuid;
begin
 if new.site_id is null then return new; end if;
 select s.org_unit_id into v_site_org from core.sites s
  where s.tenant_id=new.tenant_id and s.id=new.site_id for update;
 if not found then raise exception 'engagement_site_not_found' using errcode='23503'; end if;
 if new.org_unit_id is distinct from v_site_org then
   raise exception 'engagement_site_org_mismatch' using errcode='23514';
 end if;
 return new;
end $$;
commit;

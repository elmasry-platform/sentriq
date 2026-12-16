-- The journey's own columns are required, and the existing suite and CI fixtures
-- insert these rows the way the product did before the columns existed. They stay
-- required; they get the value the product would have written.
--
-- codes: the RPCs mint FRM-/INS-/FND-/ACT- codes, and a row inserted directly
-- needs one too. form_templates.code has a shape check, so its default follows it.
-- findings.severity: the journey derives it from the question and falls back to
-- 'medium'; raised_date and corrective_actions.created_date are the day the row
-- appears. A finding created today by an inspector with no severity stated is a
-- medium finding raised today, not a null.
-- iam.role_version_permissions.tenant_id: it scopes the row, and it is always the
-- tenant of the role version it belongs to, so it is filled from there.
begin;

alter table hse.form_templates alter column code
  set default ('FRM-' || (1000000 + floor(random() * 8000000)::int)::text);
alter table hse.inspections alter column code
  set default ('INS-' || to_char(current_date,'YYYY') || '-' || (1000000 + floor(random() * 8000000)::int)::text);
alter table hse.findings alter column code
  set default ('FND-' || (1000000 + floor(random() * 8000000)::int)::text);
alter table hse.corrective_actions alter column code
  set default ('ACT-' || (1000000 + floor(random() * 8000000)::int)::text);
-- A default cannot see the row's tenant, and a code is unique within one, so the
-- tenant's own code is minted by a before-insert trigger. The default still fires
-- first, in a reserved high range that a tenant's numbering (from 100) never
-- reaches, because a fixture insert with triggers off has no trigger to run and the
-- column is not null. The trigger replaces anything in that range.
create or replace function private.assign_code() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if new.code is null
     or coalesce(nullif(regexp_replace(new.code, '^[A-Z]+-([0-9]{4}-)?', ''), '')::bigint, 0) >= 1000000 then
    new.code := private.next_code(tg_argv[0], new.tenant_id);
  end if;
  return new;
end $$;
revoke all on function private.assign_code() from public, anon, authenticated;

drop trigger if exists a_assign_code on hse.form_templates;
create trigger a_assign_code before insert on hse.form_templates for each row execute function private.assign_code('template');
drop trigger if exists a_assign_code on hse.inspections;
create trigger a_assign_code before insert on hse.inspections for each row execute function private.assign_code('inspection');
drop trigger if exists a_assign_code on hse.findings;
create trigger a_assign_code before insert on hse.findings for each row execute function private.assign_code('finding');
drop trigger if exists a_assign_code on hse.corrective_actions;
create trigger a_assign_code before insert on hse.corrective_actions for each row execute function private.assign_code('action');

alter table hse.findings alter column severity set default 'medium';
alter table hse.findings alter column raised_date set default current_date;
alter table hse.corrective_actions alter column created_date set default current_date;

create or replace function private.fill_role_version_permission_tenant() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if new.tenant_id is null then
    select rv.tenant_id into new.tenant_id from iam.role_versions rv where rv.id = new.role_version_id;
  end if;
  return new;
end $$;

drop trigger if exists role_version_permissions_fill_tenant on iam.role_version_permissions;
create trigger role_version_permissions_fill_tenant
  before insert on iam.role_version_permissions
  for each row execute function private.fill_role_version_permission_tenant();

commit;

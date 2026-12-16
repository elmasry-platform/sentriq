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
  drop default;
alter table hse.inspections alter column code
  drop default;
alter table hse.findings alter column code
  drop default;
alter table hse.corrective_actions alter column code
  drop default;
-- The code columns have no default: a default cannot see the row's tenant, and a
-- code has to be unique within one. A before-insert trigger fills it from the one
-- generator instead, so a direct insert and an RPC mint the same scheme.
create or replace function private.assign_code() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if new.code is null then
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

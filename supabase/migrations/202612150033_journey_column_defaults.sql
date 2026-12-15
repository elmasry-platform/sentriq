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
  set default ('FRM-' || lpad((floor(random() * 1000000))::int::text, 6, '0'));
alter table hse.inspections alter column code
  set default ('INS-' || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 8)));
alter table hse.findings alter column code
  set default ('FND-' || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 8)));
alter table hse.corrective_actions alter column code
  set default ('ACT-' || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 8)));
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

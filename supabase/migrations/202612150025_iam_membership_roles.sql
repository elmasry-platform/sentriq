-- The company membership vocabulary the journey's screens name: the six roles
-- of the capability matrix. The table currently allows company_superadmin,
-- company_admin and employee; the check is extended, never narrowed, so
-- employee rows keep working.
begin;

alter table iam.memberships drop constraint if exists memberships_member_role_check;
alter table iam.memberships add constraint memberships_member_role_check
  check (member_role in ('company_superadmin','company_admin','hse_reviewer',
                         'supervisor','inspector','worker','employee'));

create index if not exists memberships_tenant_role_idx
  on iam.memberships (tenant_id, member_role) where status = 'active';

commit;

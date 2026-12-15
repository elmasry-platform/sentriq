-- rollback for 202612150025. Refuses while rows use a role the older check
-- would reject, instead of leaving the table in a state its constraint denies.
begin;
do $$
begin
  if exists (select 1 from iam.memberships
              where member_role in ('hse_reviewer','supervisor','inspector','worker')) then
    raise exception 'rollback refused: membership rows use a journey role';
  end if;
end $$;
drop index if exists iam.memberships_tenant_role_idx;
alter table iam.memberships drop constraint if exists memberships_member_role_check;
alter table iam.memberships add constraint memberships_member_role_check
  check (member_role in ('company_superadmin','company_admin','employee'));
commit;

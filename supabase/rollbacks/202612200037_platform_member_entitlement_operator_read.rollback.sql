-- Rollback for 202612200037: put the 202611250054 form of membership_read back verbatim, so a platform operator
-- again sees no membership rows it does not manage and the member-entitlement RPCs go back to answering
-- platform_member_entitlement_target_invalid. No data is touched: a policy is a rule, not a row.
begin;

drop policy if exists membership_read on iam.memberships;
create policy membership_read on iam.memberships for select to authenticated
 using ((user_id = (select auth.uid()))
        or private.can_manage_tenant(tenant_id)
        or (member_role = 'employee' and private.is_active_company_admin(tenant_id)));

drop function if exists private.is_entitlement_operator();

commit;

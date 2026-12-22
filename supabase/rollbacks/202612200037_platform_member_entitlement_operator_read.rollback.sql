-- Rollback for 202612200037: drop the additive policy and the predicate, so a platform operator again sees no
-- membership rows it does not manage and the member-entitlement RPCs go back to answering
-- platform_member_entitlement_target_invalid. membership_read itself is never touched by this migration or its
-- rollback. No data is touched: a policy is a rule, not a row.
begin;

drop policy if exists membership_read_platform_operator on iam.memberships;

drop function if exists private.is_entitlement_operator();

commit;

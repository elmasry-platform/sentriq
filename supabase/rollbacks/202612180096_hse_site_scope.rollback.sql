-- Rollback for 202612180096: put back the exact predicate the policy had before it (240001, as applied), then drop the
-- scope function. No data is touched: a policy is a rule, not a row.
begin;

drop policy if exists inspections_read on hse.inspections;
create policy inspections_read on hse.inspections for select to authenticated using (
  private.can_access_hse(tenant_id,'hse.inspections.read',site_id)
  or private.can_access_hse(tenant_id,'hse.inspections.review',site_id,false,'review',id)
  or private.can_access_hse(tenant_id,'hse.inspections.review.'||coalesce(current_stage,'reviewer_1'),site_id,false,'review',id)
  or (inspector_membership_id=private.current_membership_id(tenant_id)
    and private.can_access_hse(tenant_id,'hse.inspections.create',site_id,false))
  or private.can_access_hse(tenant_id,'hse.inspections.create',site_id,false,'inspection',id));

drop function if exists private.hse_site_scope(text);

commit;

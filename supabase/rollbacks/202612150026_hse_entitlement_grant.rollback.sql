-- rollback for 202612150026. Removes the backfilled grants and drops the
-- provisioning function this migration replaced.
begin;
delete from core.entitlement_grants
 where source_kind = 'legacy_backfill'
   and reason = 'Backfilled from the hse_core entitlement row';
drop function if exists api.platform_company_provision(text, text, text, text, text, text, text, uuid);
commit;

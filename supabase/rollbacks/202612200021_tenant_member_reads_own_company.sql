-- Rollback of 121. Drops the member read policy; core.tenants returns to the single tenant_read policy.
begin;
drop policy if exists tenant_read_own_company on core.tenants;
drop function if exists private.is_active_member_of(uuid);
commit;

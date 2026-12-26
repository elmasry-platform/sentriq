-- rollback for 202612150007.
begin;
delete from core.tenant_entitlements where state = 'planned';
drop index if exists core.tenant_entitlements_state_idx;
alter table core.tenant_entitlements drop constraint if exists tenant_entitlements_module_key_check;
alter table core.tenant_entitlements drop constraint if exists tenant_entitlements_duration_check;
alter table core.tenant_entitlements drop constraint if exists tenant_entitlements_state_check;
alter table core.tenant_entitlements drop column if exists expires_date;
alter table core.tenant_entitlements drop column if exists granted_date;
alter table core.tenant_entitlements drop column if exists duration_days;
alter table core.tenant_entitlements drop column if exists state;
commit;

-- rollback for 202612150032: remove the two defaults.
begin;
alter table core.tenants alter column code drop default;
alter table core.tenant_entitlements alter column state drop default;
commit;

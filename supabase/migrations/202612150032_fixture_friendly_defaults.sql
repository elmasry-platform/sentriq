-- Two columns this branch made required have no default, so every fixture that
-- inserts a tenant or a module availability row the way the product did before
-- now fails on a not-null violation. The columns stay required; they get the
-- value the product would have written.
--
-- core.tenants.code: a company created without an explicit code still needs the
-- human code the UI shows, in the shape tenants_code_shape_check requires.
-- core.tenant_entitlements.state: a row inserted with status 'active' and no
-- state is an enabled module; 'enabled' is the value the patch RPC derives.
begin;

alter table core.tenants alter column code
  set default ('TEN-' || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 8)));

alter table core.tenant_entitlements alter column state
  set default 'enabled';

commit;

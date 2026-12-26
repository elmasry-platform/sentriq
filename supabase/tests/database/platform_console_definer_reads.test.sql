-- 122: the platform read surfaces, proved both ways.
begin;
select extensions.plan(6);

grant usage on schema extensions to anon, authenticated, service_role;
insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
select ('b0000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','e-'||i||'@example.test',now(),now(),now()
from generate_series(1,2) i;
select private.bootstrap_platform_owner('b0000000-0000-0000-0000-000000000001');
insert into core.tenants(id,name,created_by,status) values ('b1000000-0000-0000-0000-00000000000a','Console Co','b0000000-0000-0000-0000-000000000001','active');
insert into iam.memberships(id,tenant_id,user_id,member_role,email,status) values
  ('b2000000-0000-0000-0000-000000000002','b1000000-0000-0000-0000-00000000000a','b0000000-0000-0000-0000-000000000002','company_admin','e-2@example.test','active');
insert into core.tenant_entitlements(tenant_id,module_key,state,granted_date,changed_by)
  values ('b1000000-0000-0000-0000-00000000000a','hse_core','enabled',current_date,'b0000000-0000-0000-0000-000000000001');

reset role; select set_config('request.jwt.claim.sub','b0000000-0000-0000-0000-000000000001',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select count(*) from api.v_platform_company_entitlements where tenant_id = 'b1000000-0000-0000-0000-00000000000a'), 1::bigint, 'an operator reads the company module row through the platform surface');
select extensions.is((select count(*) from api.v_platform_company_names where id = 'b1000000-0000-0000-0000-00000000000a'), 1::bigint, 'and reads the company name through the platform surface');
select extensions.is((select count(*) from api.v_company_entitlements), 0::bigint, 'while the tenant surface still returns the operator nothing');
select extensions.is((select count(*) from api.v_platform_companies), 0::bigint, 'and the tenant-bound companies view returns the operator nothing');

reset role; select set_config('request.jwt.claim.sub','b0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select count(*) from api.v_platform_company_entitlements), 0::bigint, 'a tenant member reads nothing through the platform surface');
select extensions.is((select count(*) from api.v_company_entitlements), 1::bigint, 'and still reads their own company entitlements the ordinary way');

select * from extensions.finish();
rollback;

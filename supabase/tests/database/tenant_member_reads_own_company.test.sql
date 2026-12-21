-- 121: a member sees their own suspended company's row, and nothing else opens.
begin;
select extensions.plan(4);

grant usage on schema extensions to anon, authenticated, service_role;
insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
select ('a0000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','s-'||i||'@example.test',now(),now(),now()
from generate_series(1,2) i;
insert into core.tenants(id,name,created_by,status) values
  ('a1000000-0000-0000-0000-00000000000a','Suspended Co','a0000000-0000-0000-0000-000000000001','suspended'),
  ('a1000000-0000-0000-0000-00000000000b','Other Co','a0000000-0000-0000-0000-000000000001','active');
insert into iam.memberships(id,tenant_id,user_id,member_role,email,status) values
  ('a2000000-0000-0000-0000-000000000002','a1000000-0000-0000-0000-00000000000a','a0000000-0000-0000-0000-000000000002','company_admin','s-2@example.test','active');

reset role; select set_config('request.jwt.claim.sub','a0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select status from core.tenants where id = 'a1000000-0000-0000-0000-00000000000a'), 'suspended'::text, 'a member reads the row of their own suspended company');
select extensions.is((select count(*) from core.tenants where id = 'a1000000-0000-0000-0000-00000000000b'), 0::bigint, 'and cannot read a company they do not belong to');
select extensions.is(private.can_access_tenant('a1000000-0000-0000-0000-00000000000a'), false, 'while the working access check still refuses the suspended company');
select extensions.is((select count(*) from api.v_my_tenants), 1::bigint, 'so the member list names the suspended company instead of returning nothing');

select * from extensions.finish();
rollback;

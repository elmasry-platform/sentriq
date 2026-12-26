-- 124: the display-name read surface, proved both ways.
begin;
select extensions.plan(4);

grant usage on schema extensions to anon, authenticated, service_role;
insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
select ('d0000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','h-'||i||'@example.test',now(),now(),now()
from generate_series(1,3) i;
insert into core.tenants(id,name,created_by,status) values
  ('d1000000-0000-0000-0000-00000000000a','Names Co','d0000000-0000-0000-0000-000000000001','active'),
  ('d1000000-0000-0000-0000-00000000000b','Other Co','d0000000-0000-0000-0000-000000000001','active');
insert into iam.memberships(id,tenant_id,user_id,member_role,email,display_name,status) values
  ('d2000000-0000-0000-0000-000000000001','d1000000-0000-0000-0000-00000000000a','d0000000-0000-0000-0000-000000000001','company_admin','h-1@example.test','Admin One','active'),
  ('d2000000-0000-0000-0000-000000000002','d1000000-0000-0000-0000-00000000000a','d0000000-0000-0000-0000-000000000002','employee','h-2@example.test','Worker Two','active'),
  ('d2000000-0000-0000-0000-000000000003','d1000000-0000-0000-0000-00000000000b','d0000000-0000-0000-0000-000000000003','company_admin','h-3@example.test','Other Admin','active');

-- A member of the company names a colleague.
reset role; select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000001',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select display_name from api.member_display_names('d1000000-0000-0000-0000-00000000000a', array['d2000000-0000-0000-0000-000000000002']::uuid[])), 'Worker Two', 'a member reads the display name of a colleague in their own company');
select extensions.is((select count(*) from api.member_display_names('d1000000-0000-0000-0000-00000000000a', array['d2000000-0000-0000-0000-000000000003']::uuid[])), 0::bigint, 'and nothing for a membership of another company, even by id');

-- A member of another company gets nothing for this one.
reset role; select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select count(*) from api.member_display_names('d1000000-0000-0000-0000-00000000000a', array['d2000000-0000-0000-0000-000000000002']::uuid[])), 0::bigint, 'a member of another company reads no names from this one');

-- Anonymous holds no grant at all.
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true); set local role anon;
select extensions.throws_ok('select * from api.member_display_names(''d1000000-0000-0000-0000-00000000000a'', array[''d2000000-0000-0000-0000-000000000002'']::uuid[])', '42501', null, 'an unauthenticated caller cannot execute the function');

select * from extensions.finish();
rollback;

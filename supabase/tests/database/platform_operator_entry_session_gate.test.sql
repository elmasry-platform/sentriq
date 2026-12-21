-- 123: an operator reads a company only through a live entry session, and never writes through one.
begin;
select extensions.plan(6);

grant usage on schema extensions to anon, authenticated, service_role;
insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
select ('c0000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','g-'||i||'@example.test',now(),now(),now()
from generate_series(1,3) i;
select private.bootstrap_platform_owner('c0000000-0000-0000-0000-000000000001');
insert into iam.platform_operators(user_id,operator_role,active,created_by)
  values ('c0000000-0000-0000-0000-000000000002','subowner',true,'c0000000-0000-0000-0000-000000000001');
insert into core.tenants(id,name,created_by,status)
  values ('c1000000-0000-0000-0000-00000000000a','Gate Co','c0000000-0000-0000-0000-000000000001','active');
insert into iam.memberships(id,tenant_id,user_id,member_role,email,status) values
  ('c2000000-0000-0000-0000-000000000003','c1000000-0000-0000-0000-00000000000a','c0000000-0000-0000-0000-000000000003','company_superadmin','g-3@example.test','active');
insert into core.sites(id,tenant_id,name,code)
  values ('c3000000-0000-0000-0000-00000000000b','c1000000-0000-0000-0000-00000000000a','Gate Site','GATE-1');

-- The subowner, before entering anything: rank alone reaches nothing.
reset role; select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select count(*) from core.sites where tenant_id='c1000000-0000-0000-0000-00000000000a'), 0::bigint, 'a subowner with no entry session reads no site of a company');
-- A data-modifying CTE must be at the top level of the statement, so the update is the statement and the
-- assertion reads its row count; wrapped inside extensions.is() PostgreSQL rejects it outright.
with u as (update core.sites set name=name where tenant_id='c1000000-0000-0000-0000-00000000000a' returning 1) select extensions.is((select count(*)::int from u),0,'and cannot update one');

-- The same operator, with a live entry session for that company.
reset role;
insert into iam.platform_owner_sessions(operator_user_id,tenant_id,entered_at,expires_at)
  values ('c0000000-0000-0000-0000-000000000002','c1000000-0000-0000-0000-00000000000a',now(),now()+interval '1 hour');
select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select count(*) from core.sites where tenant_id='c1000000-0000-0000-0000-00000000000a'), 1::bigint, 'the same subowner reads the site while the entry session is live');
-- A data-modifying CTE must be at the top level of the statement, so the update is the statement and the
-- assertion reads its row count; wrapped inside extensions.is() PostgreSQL rejects it outright.
with u as (update core.sites set name=name where tenant_id='c1000000-0000-0000-0000-00000000000a' returning 1) select extensions.is((select count(*)::int from u),0,'and still cannot update it: an entry is a read');

-- The session runs out.
reset role; update iam.platform_owner_sessions set expires_at = now() - interval '1 minute'
  where operator_user_id='c0000000-0000-0000-0000-000000000002' and tenant_id='c1000000-0000-0000-0000-00000000000a';
select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select count(*) from core.sites where tenant_id='c1000000-0000-0000-0000-00000000000a'), 0::bigint, 'an expired entry closes the company again');

-- The company's own superadmin is untouched.
reset role; select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select count(*) from core.sites where tenant_id='c1000000-0000-0000-0000-00000000000a'), 1::bigint, 'and the company superadmin still reads their own site');

select * from extensions.finish();
rollback;

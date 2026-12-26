-- 123: an operator reads a company only through a live entry session, and never writes through one.
--
-- The entry is the audit-and-scope token, not a key to the tenant's tables. Tenant tables keep the restrictive
-- operator-excluding policy (202611250025) on purpose; what an entry opens is the read-only capability envelope and
-- the operator-gated definer surfaces the console reads. So these assertions are made where the product answers:
-- api.authorize for the envelope, and the company's own audit log for the record of the entry.
begin;
select extensions.plan(6);

grant usage on schema extensions to anon, authenticated, service_role;
insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
select ('c0000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','g-'||i||'@example.test',now(),now(),now()
from generate_series(1,3) i;
select private.bootstrap_platform_owner('c0000000-0000-0000-0000-000000000001');
insert into iam.platform_operators(user_id,operator_role,active,created_by)
  values ('c0000000-0000-0000-0000-000000000002','subowner',true,'c0000000-0000-0000-0000-000000000001');
insert into core.tenants(id,name,created_by,status) values
  ('c1000000-0000-0000-0000-00000000000a','Gate Co','c0000000-0000-0000-0000-000000000001','active'),
  ('c1000000-0000-0000-0000-00000000000b','Other Gate Co','c0000000-0000-0000-0000-000000000001','active');
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment)
values ('c1000000-0000-0000-0000-00000000000a','hse',now()-interval '1 day',now()+interval '30 days','c0000000-0000-0000-0000-000000000001','Gate probe','complimentary'),
       ('c1000000-0000-0000-0000-00000000000b','hse',now()-interval '1 day',now()+interval '30 days','c0000000-0000-0000-0000-000000000001','Gate probe','complimentary');
insert into iam.memberships(id,tenant_id,user_id,member_role,email,status) values
  ('c2000000-0000-0000-0000-000000000003','c1000000-0000-0000-0000-00000000000a','c0000000-0000-0000-0000-000000000003','company_superadmin','g-3@example.test','active');

-- The subowner, before entering anything: rank alone reaches nothing.
reset role; select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(api.authorize('c1000000-0000-0000-0000-00000000000a','hse.dashboard.read','read'), false, 'a subowner with no entry session reaches nothing in a company');

-- The same operator enters the company through the real path: the grant, then the record of it.
reset role;
select extensions.is((api.platform_enter_company('c1000000-0000-0000-0000-00000000000a') ->> 'tenantId')::uuid, 'c1000000-0000-0000-0000-00000000000a'::uuid, 'entering returns the company it entered');
select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(api.authorize('c1000000-0000-0000-0000-00000000000a','hse.dashboard.read','read'), true, 'the same subowner reads the company while the entry session is live');
select extensions.is(api.authorize('c1000000-0000-0000-0000-00000000000a','hse.dashboard.read','write'), false, 'and never writes through it: an entry is a read');
reset role;
select extensions.is((select count(*) from audit.events where tenant_id='c1000000-0000-0000-0000-00000000000a' and action_key='platform.company.enter' and actor_user_id='c0000000-0000-0000-0000-000000000002'), 1::bigint, 'and the entry is recorded in the company''s own audit log');

-- An entry for another company, expired, answers nothing for this one or that one.
insert into iam.platform_owner_sessions(operator_user_id,tenant_id,entered_at,expires_at)
  values ('c0000000-0000-0000-0000-000000000002','c1000000-0000-0000-0000-00000000000b',now()-interval '9 hours',now()-interval '1 hour');
select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(api.authorize('c1000000-0000-0000-0000-00000000000b','hse.dashboard.read','read'), false, 'an expired entry closes that company again');

select * from extensions.finish();
rollback;

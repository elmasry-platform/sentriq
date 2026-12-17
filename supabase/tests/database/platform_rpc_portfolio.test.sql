-- The platform portfolio and operator roster answer the columns the contract promises.
--
-- Both reads are security-definer RPCs because the base tables are closed to the caller: the audit-boundary
-- policy on core.tenants hides it from platform operators and iam.platform_operators has RLS with no SELECT
-- policy, so the invoker-side views answer nothing. A screen served from a reduced row would show blank
-- codes, timezones, superadmin emails, module counts and operator names.
begin;
select extensions.plan(9);
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at) values
 ('e0000000-0000-0000-0000-000000000001','authenticated','authenticated','pc-owner@example.test',now(),now(),now()),
 ('e0000000-0000-0000-0000-000000000002','authenticated','authenticated','pc-plain@example.test',now(),now(),now());
select private.bootstrap_platform_owner('e0000000-0000-0000-0000-000000000001');

insert into core.tenants(id,code,name,created_by,timezone,primary_superadmin_email,profile_complete)
values ('e1000000-0000-0000-0000-00000000000a','PC-01','Portfolio probe','e0000000-0000-0000-0000-000000000001','Africa/Cairo','sa@example.test',true);
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment)
values ('e1000000-0000-0000-0000-00000000000a','hse',now()-interval '1 day',now()+interval '30 days',
        'e0000000-0000-0000-0000-000000000001','Portfolio probe','complimentary');

reset role;
select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000001',true);
set local role authenticated;

-- The company row carries every CompanyDto column.
select extensions.is((select r ? 'code' from jsonb_array_elements(api.platform_list_companies(100,0)->'rows') r where r->>'id'='e1000000-0000-0000-0000-00000000000a'), true, 'T01 the portfolio row carries the code');
select extensions.is((select r->>'code' from jsonb_array_elements(api.platform_list_companies(100,0)->'rows') r where r->>'id'='e1000000-0000-0000-0000-00000000000a'), 'PC-01', 'T02 the code is the company''s own');
select extensions.is((select r ? 'timezone' from jsonb_array_elements(api.platform_list_companies(100,0)->'rows') r where r->>'id'='e1000000-0000-0000-0000-00000000000a'), true, 'T03 the portfolio row carries the timezone');
select extensions.is((select r ? 'primary_superadmin_email' from jsonb_array_elements(api.platform_list_companies(100,0)->'rows') r where r->>'id'='e1000000-0000-0000-0000-00000000000a'), true, 'T04 the portfolio row carries the superadmin email');
select extensions.is((select r ? 'active_module_count' from jsonb_array_elements(api.platform_list_companies(100,0)->'rows') r where r->>'id'='e1000000-0000-0000-0000-00000000000a'), true, 'T05 the portfolio row carries the active module count');
select extensions.is((select (r->>'member_count')::int from jsonb_array_elements(api.platform_list_companies(100,0)->'rows') r where r->>'id'='e1000000-0000-0000-0000-00000000000a'), 0, 'T06 member_count still counts active memberships');

-- The roster row carries the OperatorDto columns.
select extensions.is((select r ? 'name' from jsonb_array_elements(api.platform_operator_roster(100,0)->'rows') r where r->>'user_id'='e0000000-0000-0000-0000-000000000001'), true, 'T07 the roster row carries the operator name');
select extensions.is((select r ? 'mfa_status' from jsonb_array_elements(api.platform_operator_roster(100,0)->'rows') r where r->>'user_id'='e0000000-0000-0000-0000-000000000001'), true, 'T08 the roster row carries the mfa status');

-- Someone who is not an operator is still refused.
reset role;
select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true);
set local role authenticated;
select extensions.throws_ok('select api.platform_list_companies(100,0)', '42501', 'platform_read_not_authorized', 'T09 a non-operator is refused');

select * from extensions.finish();
rollback;

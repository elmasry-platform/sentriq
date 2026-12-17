-- 062: the tenantless platform envelope. The owner holds the four platform keys, a subowner holds three of them,
-- and a caller with no operator row is refused rather than given an empty envelope.
begin;
select extensions.plan(9);
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
select ('f6200000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','p62-'||i||'@example.test',now(),now(),now()
  from generate_series(1,3) i;
select private.bootstrap_platform_owner('f6200000-0000-0000-0000-000000000001');
reset role; select set_config('request.jwt.claim.sub','f6200000-0000-0000-0000-000000000001',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.manage_subowner('f6200000-0000-0000-0000-000000000002',true);

-- The owner: all four keys, each answered by api.authorize's platform branch.
select extensions.is((select count(*)::int from api.my_platform_capabilities()), 4, 'T01 the platform envelope answers the four platform keys');
select extensions.is((select count(*)::int from api.my_platform_capabilities() where effective = 'allowed'), 4, 'T02 the owner holds all four');
select extensions.is((select effective from api.my_platform_capabilities() where capability_key = 'platform.operators.manage'), 'allowed', 'T03 the owner manages operators');
select extensions.is((select scope_type from api.my_platform_capabilities() where capability_key = 'platform.invitations.manage'), 'platform', 'T04 the scope is the platform, not a tenant');
select extensions.is((select can_write from api.my_platform_capabilities() where capability_key = 'platform.invitations.manage'), true, 'T05 the invitations key is a write, so the issue control can be shown');

-- A subowner: three of the four, and never the operator register.
reset role; select set_config('request.jwt.claim.sub','f6200000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select effective from api.my_platform_capabilities() where capability_key = 'platform.invitations.manage'), 'allowed', 'T06 a subowner manages invitations');
select extensions.is((select effective from api.my_platform_capabilities() where capability_key = 'platform.operators.manage'), 'denied', 'T07 a subowner does not manage operators');

-- A signed-in person with no operator row: refused, not an empty envelope.
reset role; select set_config('request.jwt.claim.sub','f6200000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok('select * from api.my_platform_capabilities()', '42501', 'capability_denied', 'T08 a caller with no operator row is refused');
reset role;
select extensions.is(has_function_privilege('anon','api.my_platform_capabilities()','execute'), false, 'T09 anon cannot call the platform envelope');
select extensions.finish();
rollback;

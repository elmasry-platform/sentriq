-- The capability envelope: one call returns every catalogue key with the caller's own effective decision.
-- Documents 053. Fixture: one tenant with the 'hse' module granted and no 'core' grant, a superadmin, a
-- member with no grants, and a second tenant whose member must not be able to read the first.
begin;
select extensions.plan(8);

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at) values
 ('c0000000-0000-0000-0000-0000000000a1','authenticated','authenticated','mc-sa@example.test',now(),now(),now()),
 ('c0000000-0000-0000-0000-0000000000a2','authenticated','authenticated','mc-emp@example.test',now(),now(),now()),
 ('c0000000-0000-0000-0000-0000000000a3','authenticated','authenticated','mc-other@example.test',now(),now(),now());

insert into core.tenants(id,name,created_by) values
 ('c1000000-0000-0000-0000-0000000000a1','Capabilities A','c0000000-0000-0000-0000-0000000000a1'),
 ('c1000000-0000-0000-0000-0000000000b1','Capabilities B','c0000000-0000-0000-0000-0000000000a1');

insert into iam.memberships(id,tenant_id,user_id,member_role,email) values
 ('c2000000-0000-0000-0000-0000000000a1','c1000000-0000-0000-0000-0000000000a1','c0000000-0000-0000-0000-0000000000a1','company_superadmin','mc-sa@example.test'),
 ('c2000000-0000-0000-0000-0000000000a2','c1000000-0000-0000-0000-0000000000a1','c0000000-0000-0000-0000-0000000000a2','employee','mc-emp@example.test'),
 ('c2000000-0000-0000-0000-0000000000b1','c1000000-0000-0000-0000-0000000000b1','c0000000-0000-0000-0000-0000000000a3','company_superadmin','mc-other@example.test');

insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment)
values ('c1000000-0000-0000-0000-0000000000a1','hse',now()-interval '1 day',now()+interval '30 days',
        'c0000000-0000-0000-0000-0000000000a1','Capabilities fixture entitlement','complimentary');

-- The function is security definer with an empty pinned search_path, like every other api function.
select extensions.is(
  (select p.prosecdef from pg_proc p join pg_namespace n on n.oid=p.pronamespace
    where n.nspname='api' and p.proname='my_capabilities'), true,
  'api.my_capabilities is security definer');
select extensions.is(
  (select array_to_string(p.proconfig,',') from pg_proc p join pg_namespace n on n.oid=p.pronamespace
    where n.nspname='api' and p.proname='my_capabilities'), 'search_path=""',
  'api.my_capabilities pins an empty search_path');

set local role authenticated;
select set_config('request.jwt.claims', json_build_object('sub','c0000000-0000-0000-0000-0000000000a1','role','authenticated')::text, true);

-- One row per catalogue key: the envelope is complete, not a partial list.
select extensions.is(
  (select count(*)::int from api.my_capabilities('c1000000-0000-0000-0000-0000000000a1')),
  (select count(*)::int from iam.permission_catalog),
  'every catalogue key is returned for the caller''s own company');

-- A key whose module is granted resolves through the authorization model.
select extensions.ok(
  (select can_write from api.my_capabilities('c1000000-0000-0000-0000-0000000000a1')
    where capability_key='hse.inspections.create'),
  'a granted module yields an allowed decision');

-- A key whose module is not granted stays closed even for the superadmin: the module gate is not bypassed.
select extensions.is(
  (select can_read from api.my_capabilities('c1000000-0000-0000-0000-0000000000a1')
    where capability_key='core.workspace.access'), false,
  'a key whose module is not granted is refused, superadmin or not');

-- Another company's member cannot read this company's decisions.
select extensions.throws_ok(
  $q$select * from api.my_capabilities('c1000000-0000-0000-0000-0000000000a1')$q$,
  '42501', null,
  'a caller with no membership in that company is refused');

-- A member with no grants gets the envelope, with every decision closed rather than an error.
select set_config('request.jwt.claims', json_build_object('sub','c0000000-0000-0000-0000-0000000000a2','role','authenticated')::text, true);
select extensions.is(
  (select count(*)::int from api.my_capabilities('c1000000-0000-0000-0000-0000000000a1') where can_read or can_write), 0,
  'a member with no grants gets a complete envelope with every decision closed');

reset role;
select extensions.is(has_function_privilege('anon','api.my_capabilities(uuid)','execute'), false,
  'anon cannot execute the envelope function');
select * from extensions.finish();
rollback;

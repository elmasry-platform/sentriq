-- The company workspace door is inherent to the two company admin member_roles, and to nothing else.
-- Documents 055. Uses api.my_capabilities (053) as the caller-facing surface, so the test covers the
-- envelope and the resolver rule together.
begin;
select extensions.plan(8);

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
select ('c0000000-0000-0000-0000-0000000000e'||i)::uuid,'authenticated','authenticated','aw-'||i||'@example.test',now(),now(),now()
  from generate_series(1,6) i;
insert into core.tenants(id,name,created_by) values
 ('c1000000-0000-0000-0000-0000000000e1','Admin Workspace','c0000000-0000-0000-0000-0000000000e1');
-- e6 holds only a suspended membership, so it is the caller with no active membership in the company.
insert into iam.memberships(id,tenant_id,user_id,member_role,status,email) values
 ('c2000000-0000-0000-0000-0000000000e6','c1000000-0000-0000-0000-0000000000e1','c0000000-0000-0000-0000-0000000000e6','company_admin','suspended','aw-6@example.test');
insert into iam.memberships(id,tenant_id,user_id,member_role,email) values
 ('c2000000-0000-0000-0000-0000000000e1','c1000000-0000-0000-0000-0000000000e1','c0000000-0000-0000-0000-0000000000e1','company_admin','aw-1@example.test'),
 ('c2000000-0000-0000-0000-0000000000e2','c1000000-0000-0000-0000-0000000000e1','c0000000-0000-0000-0000-0000000000e2','company_superadmin','aw-2@example.test'),
 ('c2000000-0000-0000-0000-0000000000e3','c1000000-0000-0000-0000-0000000000e1','c0000000-0000-0000-0000-0000000000e3','inspector','aw-3@example.test'),
 ('c2000000-0000-0000-0000-0000000000e4','c1000000-0000-0000-0000-0000000000e1','c0000000-0000-0000-0000-0000000000e4','employee','aw-4@example.test'),
 ('c2000000-0000-0000-0000-0000000000e5','c1000000-0000-0000-0000-0000000000e1','c0000000-0000-0000-0000-0000000000e5','supervisor','aw-5@example.test');
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment)
select 'c1000000-0000-0000-0000-0000000000e1',k,now()-interval '1 day',now()+interval '30 days',
       'c0000000-0000-0000-0000-0000000000e1','Admin workspace fixture entitlement','complimentary'
  from unnest(array['core','hse']) k;

set local role authenticated;

select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-0000000000e1',true);
select extensions.is(
  (select count(*)::int from api.my_capabilities('c1000000-0000-0000-0000-0000000000e1')),
  (select count(*)::int from iam.permission_catalog where enabled),
  'the envelope returns every enabled catalogue key, so the workspace key is still listed');
select extensions.is(
  (select can_write from api.my_capabilities('c1000000-0000-0000-0000-0000000000e1') where capability_key='core.workspace.access'),
  true, 'a company_admin can write the workspace');
select extensions.is(
  (select can_read from api.my_capabilities('c1000000-0000-0000-0000-0000000000e1') where capability_key='core.workspace.access'),
  true, 'a company_admin can read the workspace');
select extensions.is(
  (select effective from api.my_capabilities('c1000000-0000-0000-0000-0000000000e1') where capability_key='hse.inspections.create'),
  'denied', 'the resolver change does not hand the admin any other key');

select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-0000000000e2',true);
select extensions.is(
  (select can_write from api.my_capabilities('c1000000-0000-0000-0000-0000000000e1') where capability_key='core.workspace.access'),
  true, 'a company_superadmin keeps the workspace');

select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-0000000000e3',true);
select extensions.is(
  (select can_write from api.my_capabilities('c1000000-0000-0000-0000-0000000000e1') where capability_key='core.workspace.access'),
  false, 'an inspector does not inherit the workspace door');

select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-0000000000e5',true);
select extensions.is(
  (select can_write from api.my_capabilities('c1000000-0000-0000-0000-0000000000e1') where capability_key='core.workspace.access'),
  false, 'a supervisor does not inherit the workspace door');

-- A caller with no active membership in the company gets an error, never an empty list that reads as
-- "no capabilities" and hides the difference between a bug and a closed door.
select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-0000000000e6',true);
select extensions.throws_ok(
  $q$select * from api.my_capabilities('c1000000-0000-0000-0000-0000000000e1')$q$,
  '42501', null, 'a suspended membership is refused rather than answered with an empty envelope');

select * from extensions.finish();
rollback;

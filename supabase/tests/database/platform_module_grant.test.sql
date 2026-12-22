-- The module switch can give a module to a company that holds no plan row, and the access it writes ends.
--
-- The defect this covers: a company provisioned before any module selection held zero core.tenant_entitlements
-- rows, and api.platform_entitlement_patch resolved the module key only against those rows, so PATCH
-- .../entitlements/hse answered 404 entitlement_not_found for every module and the Module Availability screen
-- could never be filled in. The negative case stays negative: switching OFF a module the company does not hold
-- is still entitlement_not_found, not a silent insert.
--
-- It also pins the two faults in the same statement: the grant the authorization model reads must always carry
-- an end (expires_at is NOT NULL), and switching a module off and back on must restore access rather than leave
-- a suspended grant behind.
begin;
select extensions.plan(16);
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at) values
 ('e0000000-0000-0000-0000-000000000021','authenticated','authenticated','mg-owner@example.test',now(),now(),now()),
 ('e0000000-0000-0000-0000-000000000022','authenticated','authenticated','mg-plain@example.test',now(),now(),now());
select private.bootstrap_platform_owner('e0000000-0000-0000-0000-000000000021');

insert into core.tenants(id,code,name,created_by,timezone,primary_superadmin_email,profile_complete)
values ('e1000000-0000-0000-0000-00000000002c','MG-01','Module grant probe','e0000000-0000-0000-0000-000000000021','Africa/Cairo','sa@example.test',true);

reset role;
select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000021',true);
set local role authenticated;

-- T01 the negative case: nothing to switch off, so still a miss rather than a silent insert.
select extensions.throws_ok(
  $$select api.platform_entitlement_patch('e1000000-0000-0000-0000-00000000002c',null,'disabled',null,null,'hse')$$,
  'P0002','entitlement_not_found','T01 switching off a module the company never held is still entitlement_not_found');

-- T02 the enable that used to be impossible.
select extensions.is(
  api.platform_entitlement_patch('e1000000-0000-0000-0000-00000000002c',null,'enabled',null,null,'hse')->>'state',
  'enabled','T02 the module switch turns a module on for a company that held no plan row');

reset role;
-- T03 one plan row, at the catalogue key the operator named.
select extensions.is(
  (select count(*) from core.tenant_entitlements where tenant_id='e1000000-0000-0000-0000-00000000002c'),
  1::bigint,'T03 exactly one plan row exists for the company');
-- T04 the one-year free default.
select extensions.is(
  (select duration_days from core.tenant_entitlements where tenant_id='e1000000-0000-0000-0000-00000000002c' and module_key='hse'),
  365,'T04 the plan row carries the one-year default when no duration was given');
select extensions.is(
  (select expires_date from core.tenant_entitlements where tenant_id='e1000000-0000-0000-0000-00000000002c' and module_key='hse'),
  current_date + 365,'T05 the plan row expires one year out');
-- T06/T07 the access grant the authorization model reads, keyed 'hse', with a real end.
select extensions.is(
  (select count(*) from core.entitlement_grants where tenant_id='e1000000-0000-0000-0000-00000000002c'
     and membership_id is null and module_key='hse'),
  1::bigint,'T06 exactly one tenant-level grant is written for the module');
select extensions.ok(
  exists(select 1 from core.entitlement_grants where tenant_id='e1000000-0000-0000-0000-00000000002c'
           and membership_id is null and module_key='hse' and status='active' and revoked_at is null
           and starts_at <= now() and now() < expires_at),
  'T07 the grant is active, unrevoked and inside its own dates');
-- T08 the module gate now opens.
select extensions.ok(
  private.has_module_entitlement('e1000000-0000-0000-0000-00000000002c','hse'),
  'T08 has_module_entitlement reads the grant as access');

reset role;
select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000021',true);
set local role authenticated;

-- T09 a second enable is idempotent: one row, no duplicate.
select extensions.is(
  api.platform_entitlement_patch('e1000000-0000-0000-0000-00000000002c',null,'enabled',null,null,'hse')->>'state',
  'enabled','T09 a second enable answers enabled');
reset role;
select extensions.is(
  (select count(*) from core.tenant_entitlements where tenant_id='e1000000-0000-0000-0000-00000000002c'),
  1::bigint,'T10 a second enable does not create a second plan row');

select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000021',true);
set local role authenticated;

-- T11/T12 switching off closes the gate.
select extensions.is(
  api.platform_entitlement_patch('e1000000-0000-0000-0000-00000000002c',null,'disabled',null,null,'hse')->>'state',
  'disabled','T11 the switch turns the module off');
reset role;
select extensions.ok(
  not private.has_module_entitlement('e1000000-0000-0000-0000-00000000002c','hse'),
  'T12 a disabled module stops reading as access');

select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000021',true);
set local role authenticated;

-- T13/T14 and switching it back on restores access instead of leaving a suspended grant behind.
select extensions.is(
  api.platform_entitlement_patch('e1000000-0000-0000-0000-00000000002c',null,'enabled',null,null,'hse')->>'state',
  'enabled','T13 the switch turns the module back on');
reset role;
select extensions.ok(
  private.has_module_entitlement('e1000000-0000-0000-0000-00000000002c','hse'),
  'T14 off-then-on restores access, so the suspended grant was reactivated');

select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000021',true);
set local role authenticated;

-- T15 a key that is not a module at all is refused, not invented.
select extensions.throws_ok(
  $$select api.platform_entitlement_patch('e1000000-0000-0000-0000-00000000002c',null,'enabled',null,null,'not_a_module')$$,
  '22023','module_not_found','T15 a key outside the module catalogue is refused');

-- A person who is not a platform operator still cannot reach the switch.
reset role;
select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000022',true);
set local role authenticated;
select extensions.throws_ok(
  $$select api.platform_entitlement_patch('e1000000-0000-0000-0000-00000000002c',null,'enabled',null,null,'hse')$$,
  '42501','capability_denied','T16 a non-operator is still refused');

select * from extensions.finish();
rollback;

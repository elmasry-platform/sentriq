-- The capability envelope: one call returns every enabled catalogue key with the caller's own effective
-- decision and the reason behind it. Documents 053. Fixture: one tenant entitled to 'core' and 'hse', a
-- company_admin, a company_superadmin, an inspector, a suspended membership, and two decisions (an expired
-- allow and an explicit deny) so all three effective values are exercised.
begin;
select extensions.plan(11);

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
select ('c0000000-0000-0000-0000-0000000000f'||i)::uuid,'authenticated','authenticated','mc-'||i||'@example.test',now(),now(),now()
  from generate_series(1,5) i;
insert into core.tenants(id,name,created_by) values
 ('c1000000-0000-0000-0000-0000000000f1','Envelope','c0000000-0000-0000-0000-0000000000f2');
-- f5 holds only a suspended membership, so it is the caller with no active membership in the company.
insert into iam.memberships(id,tenant_id,user_id,member_role,status,email) values
 ('c2000000-0000-0000-0000-0000000000f5','c1000000-0000-0000-0000-0000000000f1','c0000000-0000-0000-0000-0000000000f5','company_admin','suspended','mc-5@example.test');
insert into iam.memberships(id,tenant_id,user_id,member_role,email) values
 ('c2000000-0000-0000-0000-0000000000f1','c1000000-0000-0000-0000-0000000000f1','c0000000-0000-0000-0000-0000000000f1','company_admin','mc-1@example.test'),
 ('c2000000-0000-0000-0000-0000000000f2','c1000000-0000-0000-0000-0000000000f1','c0000000-0000-0000-0000-0000000000f2','company_superadmin','mc-2@example.test'),
 ('c2000000-0000-0000-0000-0000000000f3','c1000000-0000-0000-0000-0000000000f1','c0000000-0000-0000-0000-0000000000f3','inspector','mc-3@example.test'),
 ('c2000000-0000-0000-0000-0000000000f4','c1000000-0000-0000-0000-0000000000f1','c0000000-0000-0000-0000-0000000000f4','company_admin','mc-4@example.test');
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment)
select 'c1000000-0000-0000-0000-0000000000f1',k,now()-interval '1 day',now()+interval '30 days',
       'c0000000-0000-0000-0000-0000000000f2','Envelope fixture entitlement','complimentary'
  from unnest(array['core','hse']) k;

-- Fixture decisions, written with the guards bypassed: this test is about what the envelope reports, not
-- about whether a grantor may place these rows.
set local session_replication_role = replica;
insert into iam.member_permission_decisions(tenant_id,membership_id,permission_key,decision,scope_kind,can_read,can_write,status,starts_at,ends_at,reason,granted_by)
values ('c1000000-0000-0000-0000-0000000000f1','c2000000-0000-0000-0000-0000000000f1','hse.findings.read','allow','tenant',true,false,'active',now()-interval '30 days',now()-interval '1 day','expired grant','c0000000-0000-0000-0000-0000000000f2'),
       ('c1000000-0000-0000-0000-0000000000f1','c2000000-0000-0000-0000-0000000000f1','hse.forms.manage','deny','tenant',false,false,'active',now()-interval '1 day',null,'Segregation of duties','c0000000-0000-0000-0000-0000000000f2');
set local session_replication_role = origin;

select extensions.is(
  (select p.prosecdef from pg_proc p join pg_namespace n on n.oid=p.pronamespace
    where n.nspname='api' and p.proname='my_capabilities'), true,
  'api.my_capabilities is security definer');
select extensions.is(
  (select array_to_string(p.proconfig,',') from pg_proc p join pg_namespace n on n.oid=p.pronamespace
    where n.nspname='api' and p.proname='my_capabilities'), 'search_path=""',
  'api.my_capabilities pins an empty search_path');

set local role authenticated;

select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-0000000000f1',true);
select extensions.is(
  (select count(*)::int from api.my_capabilities('c1000000-0000-0000-0000-0000000000f1')),
  (select count(*)::int from iam.permission_catalog where enabled),
  'every enabled catalogue key comes back, so the envelope is complete');
select extensions.is(
  (select effective from api.my_capabilities('c1000000-0000-0000-0000-0000000000f1') where capability_key='core.workspace.access'),
  'allowed', 'a company_admin is allowed the workspace');
select extensions.is(
  (select reason_key from api.my_capabilities('c1000000-0000-0000-0000-0000000000f1') where capability_key='core.workspace.access'),
  'admin_inherent', 'and the envelope says why: it is inherent to the admin role');
select extensions.is(
  (select effective||'/'||reason_key from api.my_capabilities('c1000000-0000-0000-0000-0000000000f1') where capability_key='hse.inspections.create'),
  'denied/no_grant', 'a key the admin was never granted is denied with the honest reason');
select extensions.is(
  (select effective from api.my_capabilities('c1000000-0000-0000-0000-0000000000f1') where capability_key='hse.findings.read'),
  'expired', 'an allow whose window has passed reports expired, not denied');
select extensions.is(
  (select effective||'/'||reason_key from api.my_capabilities('c1000000-0000-0000-0000-0000000000f1') where capability_key='hse.forms.manage'),
  'denied/explicit_deny', 'an explicit deny is named as one');
select extensions.is(
  (select explicit_deny_reason from api.my_capabilities('c1000000-0000-0000-0000-0000000000f1') where capability_key='hse.forms.manage'),
  'Segregation of duties', 'the deny reason reaches the client, which is what the screen shows');

select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-0000000000f5',true);
select extensions.throws_ok(
  $q$select * from api.my_capabilities('c1000000-0000-0000-0000-0000000000f1')$q$,
  '42501', null, 'a suspended membership is refused rather than answered with an empty envelope');

reset role;
select extensions.is(has_function_privilege('anon','api.my_capabilities(uuid,uuid,uuid,text,uuid)','execute'), false,
  'anon cannot execute the envelope function');

select * from extensions.finish();
rollback;

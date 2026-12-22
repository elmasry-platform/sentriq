-- One named member gets Copilot while the company does not subscribe to it.
--
-- His 24 Nov spec, Scenario 4 "Different Access Within One Module": the company holds HSE, Copilot is licensed
-- separately, and one person is given it. That is a personal exception on the FEATURE hse.copilot, not a module
-- grant - there is no copilot module, and the point of the scenario is that the company subscription does not
-- move. The mechanism is core.entitlement_grants scoped to one membership (migration 202611250040, "Layer 2"),
-- written by api.platform_set_member_entitlement under the platform power member.entitlements.
--
-- This is the acceptance test for that mechanism, and it is also the tripwire: if anyone later makes the
-- entitlement gate require a company subscription for the feature, T07 and T08 fail loudly. It touches no real
-- company - the tenant, the memberships and the operator are all fixtures inside this transaction.
--
-- It also pins the fix from 202612200037: the platform operator who sets the exception is not a member of the
-- company, so before that migration the RPC could not see its own target and every call raised
-- platform_member_entitlement_target_invalid. T18-T20 hold the boundary - an operator WITHOUT member.entitlements
-- and a plain member still get nothing - and T21 pins the member_count the same filtered read was zeroing.
-- T22 and T23 prove the rest of the class: the other two RPCs that resolve a membership the same way come alive
-- with the same one-policy fix, asserted rather than assumed.
begin;
select extensions.plan(30);
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at) values
 ('f0000000-0000-0000-0000-000000000001','authenticated','authenticated','me-operator@example.test',now(),now(),now()),
 ('f0000000-0000-0000-0000-000000000002','authenticated','authenticated','me-exception@example.test',now(),now(),now()),
 ('f0000000-0000-0000-0000-000000000003','authenticated','authenticated','me-colleague@example.test',now(),now(),now()),
 ('f0000000-0000-0000-0000-000000000004','authenticated','authenticated','me-subowner@example.test',now(),now(),now());
select private.bootstrap_platform_owner('f0000000-0000-0000-0000-000000000001');
-- A Subowner the Owner has NOT granted member.entitlements: the other half of the policy arm.
insert into iam.platform_operators(user_id,operator_role,created_by)
values ('f0000000-0000-0000-0000-000000000004','subowner','f0000000-0000-0000-0000-000000000001');

insert into core.tenants(id,code,name,created_by,timezone,primary_superadmin_email,profile_complete)
values ('f1000000-0000-0000-0000-00000000000a','ME-01','Member entitlement probe','f0000000-0000-0000-0000-000000000001','Africa/Cairo','sa@example.test',true);
insert into iam.memberships(tenant_id,user_id,member_role,status,display_name,email) values
 ('f1000000-0000-0000-0000-00000000000a','f0000000-0000-0000-0000-000000000002','company_superadmin','active','Mona Exception','me-exception@example.test'),
 ('f1000000-0000-0000-0000-00000000000a','f0000000-0000-0000-0000-000000000003','company_admin','active','Colleague','me-colleague@example.test');

-- The company subscribes to HSE and to nothing else: one tenant-level grant, no feature grant anywhere.
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment)
values ('f1000000-0000-0000-0000-00000000000a','hse',now()-interval '1 day',now()+interval '30 days',
        'f0000000-0000-0000-0000-000000000001','Company HSE subscription','complimentary');

-- T01 the company holds the module, so the feature gate is reachable for a member who is entitled to it.
select extensions.ok(
  private.has_module_entitlement('f1000000-0000-0000-0000-00000000000a','hse'),
  'T01 the company holds HSE');

-- T02 nobody holds Copilot yet: the feature is licensed separately and the company has not bought it.
select extensions.is(
  private.member_feature_state('f1000000-0000-0000-0000-00000000000a',
    (select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000002'),
    'hse.copilot'),
  'none','T02 Copilot is not held by anyone before the exception');

reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000002',true);
set local role authenticated;

-- T03 and the capability follows the entitlement: the member cannot use Copilot yet.
select extensions.is(
  (select effective from api.my_capabilities('f1000000-0000-0000-0000-00000000000a') where capability_key='hse.copilot.use'),
  'denied','T03 the member''s envelope denies hse.copilot.use before the exception');

reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000001',true);
set local role authenticated;

-- T04 the operator grants the feature exception to exactly one membership.
select extensions.ok(
  api.platform_set_member_entitlement(
    'f1000000-0000-0000-0000-00000000000a',
    (select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000002'),
    null,'hse.copilot','Scenario 4 probe: Copilot for one member',true,false,now()-interval '1 day',now()+interval '30 days') is not null,
  'T04 the operator can grant a feature exception to one membership');

reset role;
-- T05 the row has the shape the spec names: one membership, the feature only, usable, not delegable.
select extensions.is(
  (select count(*) from core.entitlement_grants
    where tenant_id='f1000000-0000-0000-0000-00000000000a' and feature_key='hse.copilot'
      and membership_id=(select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000002')
      and module_key is null and can_use and not can_delegate and revoked_at is null),
  1::bigint,'T05 the exception is one membership, the feature only, usable and not delegable');
-- T05b a grant that is not given an end date ends a year out: the RPC resolves the missing expiry itself,
-- and the NOT NULL column and the starts_at < expires_at check are left exactly as they are.
reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000001',true);
set local role authenticated;
select extensions.ok(
  api.platform_set_member_entitlement(
    'f1000000-0000-0000-0000-00000000000a',
    (select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000003'),
    null,'hse.copilot','Scenario 4 probe: default expiry',true,false,null,null) is not null,
  'T05b a grant with no end date is written');
select extensions.is(
  (select count(*) from core.entitlement_grants
    where tenant_id='f1000000-0000-0000-0000-00000000000a' and feature_key='hse.copilot'
      and membership_id=(select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000003')
      and revoked_at is null
      and starts_at < now() and expires_at > now()+interval '11 months' and expires_at < now()+interval '13 months'),
  1::bigint,'T05b the default end date is about a year out');
select extensions.is(
  api.platform_revoke_member_entitlement(
    (select id from core.entitlement_grants
      where tenant_id='f1000000-0000-0000-0000-00000000000a' and feature_key='hse.copilot'
        and membership_id=(select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000003')
        and revoked_at is null),
    'Scenario 4 probe: default expiry cleanup'),
  1,'T05c the default-expiry probe is cleaned up');
reset role;

-- T06 the member now reads a personal exception rather than company access.
select extensions.is(
  private.member_feature_state('f1000000-0000-0000-0000-00000000000a',
    (select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000002'),
    'hse.copilot'),
  'personal_exception','T06 the member reads a personal exception, not company access');
-- T07 the entitlement gate answers yes for that member without a company subscription to the feature.
select extensions.ok(
  private.has_feature_entitlement('f1000000-0000-0000-0000-00000000000a',
    (select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000002'),
    'hse.copilot'),
  'T07 has_feature_entitlement accepts the personal exception');

select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000002',true);
set local role authenticated;

-- T08 the member can use Copilot now.
select extensions.is(
  (select effective from api.my_capabilities('f1000000-0000-0000-0000-00000000000a') where capability_key='hse.copilot.use'),
  'allowed','T08 the member''s envelope allows hse.copilot.use after the exception');

reset role;
-- T09 nobody else gains it.
select extensions.ok(
  not private.has_feature_entitlement('f1000000-0000-0000-0000-00000000000a',
    (select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000003'),
    'hse.copilot'),
  'T09 the colleague gains nothing');
select extensions.is(
  private.member_feature_state('f1000000-0000-0000-0000-00000000000a',
    (select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000003'),
    'hse.copilot'),
  'none','T10 the colleague reads none, not a shared exception');

-- T11/T12 the company subscription is untouched: no tenant-level row for the feature, and still exactly the
-- one tenant-level module row the company started with.
select extensions.is(
  (select count(*) from core.entitlement_grants
    where tenant_id='f1000000-0000-0000-0000-00000000000a' and membership_id is null and feature_key='hse.copilot'),
  0::bigint,'T11 no tenant-level row was created for the feature');
select extensions.is(
  (select count(*) from core.entitlement_grants
    where tenant_id='f1000000-0000-0000-0000-00000000000a' and membership_id is null),
  1::bigint,'T12 the company still holds exactly its one module grant');

-- T13 delegation is off by default, so the holder cannot hand Copilot on. The two ids are read here as the
-- migration runner and carried in session settings, so the call itself runs as the member without her needing
-- to read the grants or the roster.
select set_config('me.grant_id',(select id::text from core.entitlement_grants
  where tenant_id='f1000000-0000-0000-0000-00000000000a' and feature_key='hse.copilot' and revoked_at is null),true);
select set_config('me.colleague_id',(select id::text from iam.memberships
  where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000003'),true);
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000002',true);
set local role authenticated;
select extensions.throws_ok(
  format($$select api.delegate_member_entitlement(%L,%L,%L,'hand it on')$$,
    'f1000000-0000-0000-0000-00000000000a', current_setting('me.grant_id'), current_setting('me.colleague_id')),
  '42501','entitlement_delegation_not_authorized','T13 a non-delegable exception cannot be handed on');

reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000001',true);
set local role authenticated;

-- T14 revoke takes it away.
select extensions.is(
  api.platform_revoke_member_entitlement(
    (select id from core.entitlement_grants where tenant_id='f1000000-0000-0000-0000-00000000000a' and feature_key='hse.copilot' and revoked_at is null),
    'Scenario 4 probe: revoke'),
  1,'T14 the operator revokes the exception');

reset role;
-- T15 after revoke the member reads none again.
select extensions.is(
  private.member_feature_state('f1000000-0000-0000-0000-00000000000a',
    (select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000002'),
    'hse.copilot'),
  'none','T15 a revoked exception reads none');

select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000002',true);
set local role authenticated;

-- T16 and the capability closes with it.
select extensions.is(
  (select effective from api.my_capabilities('f1000000-0000-0000-0000-00000000000a') where capability_key='hse.copilot.use'),
  'denied','T16 the envelope denies hse.copilot.use again after revoke');

reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000001',true);
set local role authenticated;

-- T17 an exception that has already expired grants nothing: a past window is accepted as a record, and the
-- gate refuses it because it is not live.
select extensions.ok(
  api.platform_set_member_entitlement(
    'f1000000-0000-0000-0000-00000000000a',
    (select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000002'),
    null,'hse.copilot','Scenario 4 probe: expired',true,false,now()-interval '10 days',now()-interval '1 day') is not null
  and not private.has_feature_entitlement('f1000000-0000-0000-0000-00000000000a',
    (select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000002'),
    'hse.copilot'),
  'T17 an expired exception grants nothing');

-- T18 an operator without member.entitlements still sees no roster: the arm is the power, not the badge.
reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000004',true);
set local role authenticated;
select extensions.is(
  (select count(*) from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a'),
  0::bigint,'T18 a Subowner without member.entitlements reads no memberships');
-- T19 and cannot set an exception either.
select extensions.throws_ok(
  format($$select api.platform_set_member_entitlement(%L,%L,null,'hse.copilot','should be refused',true,false,null,null)$$,
    'f1000000-0000-0000-0000-00000000000a',
    (select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000002')),
  '42501','platform_member_entitlement_not_authorized','T19 a Subowner without member.entitlements cannot set an exception');

-- T20 a plain member cannot set one for themselves.
reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000002',true);
set local role authenticated;
select extensions.throws_ok(
  format($$select api.platform_set_member_entitlement(%L,%L,null,'hse.copilot','self service',true,false,null,null)$$,
    'f1000000-0000-0000-0000-00000000000a',
    (select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000002')),
  '42501','platform_member_entitlement_not_authorized','T20 a member cannot grant themselves an exception');

-- T21 the same filtered read that hid the roster from the operator also zeroed member_count in the portfolio.
reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000001',true);
set local role authenticated;
select extensions.is(
  (select (r->>'member_count')::int from jsonb_array_elements(api.platform_list_companies(100,0)->'rows') r
    where r->>'id'='f1000000-0000-0000-0000-00000000000a'),
  2,'T21 the portfolio counts the company''s two members');

-- T22 the other RPC in the same migration that resolves a membership, platform_set_member_decision, now works
-- for the same non-member operator: it reads the target the same way and failed the same way before 037.
select extensions.ok(
  api.platform_set_member_decision(
    'f1000000-0000-0000-0000-00000000000a',
    (select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000003'),
    'hse.copilot.use','default','Scenario 4 probe: decision path') is not null,
  'T22 the operator can set a member decision for a company it does not belong to');

-- T23 and so does the tenant-wide effective-access read, which also resolves the membership first.
select extensions.ok(
  api.member_effective_access('f1000000-0000-0000-0000-00000000000a',
    (select id from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000002')) is not null,
  'T23 the operator can read a member''s effective access');

-- T24 a plain member still reads their own row: the arm the fix adds must not cost anyone their own record.
reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000002',true);
set local role authenticated;
select extensions.is(
  (select count(*) from iam.memberships
    where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000002'),
  1::bigint,'T24 a member reads their own membership row');

-- T25 and reading a colleague's row answers zero rather than raising: the exact shape of the defect the first
-- version of this migration shipped. The third arm is evaluated for that row - the caller does not own it,
-- manages nothing, and it is not an employee - so a predicate the caller cannot execute would abort the query
-- with permission denied instead of returning no rows.
reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000003',true);
set local role authenticated;
select extensions.is(
  (select count(*) from iam.memberships
    where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000002'),
  0::bigint,'T25 a member reads a colleague''s row as zero rows, not an error');

-- T26 the widening is deliberate and bounded: an operator holding member.entitlements now reads the roster
-- of a company it does not belong to. That is the arm 037 adds, and it is the only thing it adds.
reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000001',true);
set local role authenticated;
select extensions.is(
  (select count(*) from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a'),
  2::bigint,'T26 the operator reads the roster of a company it does not belong to');

-- T27 and the platform read boundary still holds: the same operator reads no company rows, because
-- platform_company_read_audit_boundary is restrictive and still applies to authenticated. The to-public policy
-- in 037 reaches the definer's role only.
select extensions.is(
  (select count(*) from core.tenants where id='f1000000-0000-0000-0000-00000000000a'),
  0::bigint,'T27 the operator still reads no company rows through the authenticated path');
reset role;

select * from extensions.finish();
rollback;

-- One named member gets Copilot while the company does not subscribe to it.
--
-- His 24 Nov spec, Scenario 6 "Individual Entitlement Exception": the company holds HSE, Copilot is licensed
-- separately, and one person is given it. That is a personal exception on the FEATURE hse.copilot, not a module
-- grant - there is no copilot module, and the point of the scenario is that the company subscription does not
-- move. The mechanism is core.entitlement_grants scoped to one membership (migration 202611250040, "Layer 2"),
-- written by api.platform_set_member_entitlement under the platform power member.entitlements.
--
-- This is the acceptance test for that mechanism, and it is also the tripwire: if anyone later makes the
-- entitlement gate require a company subscription for the feature, T07 and T08 fail loudly. It touches no real
-- company - the tenant, the memberships and the operator are all fixtures inside this transaction.
--
-- What this file proves, and what it does not. pgTAP connects as postgres, so every assertion here runs with the
-- migration role's own privileges: a SECURITY DEFINER function sees its rows because its owner bypasses row
-- level security, and a test that resolves a target id inline would read it as postgres too. That is why the
-- suite can be green while a real operator reads nothing - measured separately, an operator holding
-- member.entitlements reads zero rows from iam.memberships through the authenticated path, because the
-- restrictive policy platform_company_read_audit_boundary cancels the permissive arm. So the ids this file needs
-- are captured as session settings before any role switch (below), and T28/T29 exercise the caller path
-- explicitly: T28 grants as an authenticated operator using an id captured beforehand, T29 pins the boundary
-- that still hides the roster. The RPC itself was never blind; what was broken was a call that omitted the end
-- date, which 202612200038 now refuses by name.
begin;
select extensions.plan(29);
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

-- The ids the assertions need, captured while the session is still postgres: resolving them inline after a
-- role switch would make the test depend on the caller reading a roster it cannot read.
select set_config('probe.member2',
  (select id::text from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000002'),true);
select set_config('probe.member3',
  (select id::text from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000003'),true);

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
    current_setting('probe.member2')::uuid,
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
    current_setting('probe.member2')::uuid,
    null,'hse.copilot','Scenario 6 probe: Copilot for one member',true,false,now()-interval '1 day',now()+interval '30 days') is not null,
  'T04 the operator can grant a feature exception to one membership');

reset role;
-- T05 the row has the shape the spec names: one membership, the feature only, usable, not delegable.
select extensions.is(
  (select count(*) from core.entitlement_grants
    where tenant_id='f1000000-0000-0000-0000-00000000000a' and feature_key='hse.copilot'
      and membership_id=current_setting('probe.member2')::uuid
      and module_key is null and can_use and not can_delegate and revoked_at is null),
  1::bigint,'T05 the exception is one membership, the feature only, usable and not delegable');
-- T05b a grant that is not given an end date is refused by name. Permanence cannot be expressed today -
-- core.entitlement_grants.expires_at is NOT NULL with check (starts_at < expires_at) and there is no permanent
-- flag - so the RPC says so instead of inventing a date nobody chose.
reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000001',true);
set local role authenticated;
select extensions.throws_ok(
  format($$select api.platform_set_member_entitlement(%L,%L,null,'hse.copilot','Scenario 6 probe: no end date',true,false,null,null)$$,
    'f1000000-0000-0000-0000-00000000000a',
    current_setting('probe.member3')::uuid),
  '22023','platform_member_entitlement_expiry_required','T05b a grant with no end date is refused by name');
-- T05c and nothing was written: the refusal happens before the insert.
select extensions.is(
  (select count(*) from core.entitlement_grants
    where tenant_id='f1000000-0000-0000-0000-00000000000a' and feature_key='hse.copilot'
      and membership_id=current_setting('probe.member3')::uuid),
  0::bigint,'T05c the refused call wrote no grant');
reset role;

-- T06 the member now reads a personal exception rather than company access.
select extensions.is(
  private.member_feature_state('f1000000-0000-0000-0000-00000000000a',
    current_setting('probe.member2')::uuid,
    'hse.copilot'),
  'personal_exception','T06 the member reads a personal exception, not company access');
-- T07 the entitlement gate answers yes for that member without a company subscription to the feature.
select extensions.ok(
  private.has_feature_entitlement('f1000000-0000-0000-0000-00000000000a',
    current_setting('probe.member2')::uuid,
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
    current_setting('probe.member3')::uuid,
    'hse.copilot'),
  'T09 the colleague gains nothing');
select extensions.is(
  private.member_feature_state('f1000000-0000-0000-0000-00000000000a',
    current_setting('probe.member3')::uuid,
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
    'Scenario 6 probe: revoke'),
  1,'T14 the operator revokes the exception');

reset role;
-- T15 after revoke the member reads none again.
select extensions.is(
  private.member_feature_state('f1000000-0000-0000-0000-00000000000a',
    current_setting('probe.member2')::uuid,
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
    current_setting('probe.member2')::uuid,
    null,'hse.copilot','Scenario 6 probe: expired',true,false,now()-interval '10 days',now()-interval '1 day') is not null
  and not private.has_feature_entitlement('f1000000-0000-0000-0000-00000000000a',
    current_setting('probe.member2')::uuid,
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
    current_setting('probe.member2')::uuid),
  '42501','platform_member_entitlement_not_authorized','T19 a Subowner without member.entitlements cannot set an exception');

-- T20 a plain member cannot set one for themselves.
reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000002',true);
set local role authenticated;
select extensions.throws_ok(
  format($$select api.platform_set_member_entitlement(%L,%L,null,'hse.copilot','self service',true,false,null,null)$$,
    'f1000000-0000-0000-0000-00000000000a',
    current_setting('probe.member2')::uuid),
  '42501','platform_member_entitlement_not_authorized','T20 a member cannot grant themselves an exception');

-- T21 the portfolio counts real members: member_count is answered by the definer, so it reports the company's
-- two members rather than zero.
reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000001',true);
set local role authenticated;
select extensions.is(
  (select (r->>'member_count')::int from jsonb_array_elements(api.platform_list_companies(100,0)->'rows') r
    where r->>'id'='f1000000-0000-0000-0000-00000000000a'),
  2,'T21 the portfolio counts the company''s two members');

-- T22 the other RPC that resolves a membership, platform_set_member_decision, works for the same non-member
-- operator: it resolves its target the same way, so the same caller-path question applies to it.
select extensions.ok(
  api.platform_set_member_decision(
    'f1000000-0000-0000-0000-00000000000a',
    current_setting('probe.member3')::uuid,
    'hse.copilot.use','default','Scenario 6 probe: decision path') is not null,
  'T22 the operator can set a member decision for a company it does not belong to');

-- T23 and so does the tenant-wide effective-access read, which also resolves the membership first.
select extensions.ok(
  api.member_effective_access('f1000000-0000-0000-0000-00000000000a',
    current_setting('probe.member2')::uuid) is not null,
  'T23 the operator can read a member''s effective access');

-- T24 a plain member still reads their own row: nothing here widens or narrows what a member sees.
reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000002',true);
set local role authenticated;
select extensions.is(
  (select count(*) from iam.memberships
    where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000002'),
  1::bigint,'T24 a member reads their own membership row');

-- T25 and reading a colleague's row answers zero rather than raising. The permissive arms are all evaluated for
-- that row - the caller does not own it, manages nothing, and it is not an employee - so a predicate the caller
-- cannot execute would abort the query with permission denied instead of returning no rows.
reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000003',true);
set local role authenticated;
select extensions.is(
  (select count(*) from iam.memberships
    where tenant_id='f1000000-0000-0000-0000-00000000000a' and user_id='f0000000-0000-0000-0000-000000000002'),
  0::bigint,'T25 a member reads a colleague''s row as zero rows, not an error');

-- T28 the caller path, exercised as a caller. The target id was captured while the session was postgres; here
-- the session is the authenticated operator, which is what a console would be. This is the assertion that would
-- have caught the original defect: an RPC that resolves its own target must work for someone who cannot read the
-- roster directly.
reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000001',true);
set local role authenticated;
select extensions.ok(
  api.platform_set_member_entitlement(
    'f1000000-0000-0000-0000-00000000000a',
    current_setting('probe.member3')::uuid,
    null,'hse.copilot','Scenario 6 probe: authenticated caller',true,false,now()-interval '1 day',now()+interval '30 days') is not null,
  'T28 an authenticated operator can grant with a target id captured before the role switch');

-- T29 and the boundary that hides the roster is still there: the same authenticated operator reads no
-- membership rows directly, because platform_company_read_audit_boundary is restrictive and applies to
-- authenticated. The console must read a roster through a definer function, not through this table.
select extensions.is(
  (select count(*) from iam.memberships where tenant_id='f1000000-0000-0000-0000-00000000000a'),
  0::bigint,'T29 the operator reads no roster directly through the authenticated path');
reset role;

select * from extensions.finish();
rollback;

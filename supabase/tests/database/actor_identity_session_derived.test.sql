-- Actor identity (owner mandate 20 Dec 2026, Telegram 196733880/196733891):
--   the human path derives the actor from the verified session; a human session cannot reach the parameterised
--   machine path; an automated write is attributed to the reserved system identity, never anonymous.
begin;
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
select extensions.plan(20);
-- Anonymity is measured from this point: the rows that were already anonymous before this change are history and are
-- deliberately left alone, so the assertion is about rows created from here on.
create temporary table ai_audit_mark as select coalesce(max(id),0) as id from audit.events;

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at) values
 ('5a000000-0000-0000-0000-000000000001','authenticated','authenticated','ai-sa@example.test',now(),now(),now()),
 ('5a000000-0000-0000-0000-000000000002','authenticated','authenticated','ai-emp@example.test',now(),now(),now()),
 ('5a000000-0000-0000-0000-000000000003','authenticated','authenticated','ai-sa2@example.test',now(),now(),now()),
 ('5a000000-0000-0000-0000-000000000004','authenticated','authenticated','ai-bsa@example.test',now(),now(),now()),
 ('5a000000-0000-0000-0000-000000000005','authenticated','authenticated','ai-emp-active@example.test',now(),now(),now()),
 ('5a000000-0000-0000-0000-000000000006','authenticated','authenticated','ai-op@example.test',now(),now(),now());
insert into core.tenants(id,name,code,timezone,profile_complete,status,created_by) values
 ('5a100000-0000-0000-0000-000000000001','AI company A','AI-A','Africa/Cairo',true,'active','5a000000-0000-0000-0000-000000000001'),
 ('5a100000-0000-0000-0000-000000000002','AI company B','AI-B','Africa/Cairo',true,'active','5a000000-0000-0000-0000-000000000004');
insert into iam.memberships(id,tenant_id,user_id,member_role,status,email) values
 ('5a200000-0000-0000-0000-000000000001','5a100000-0000-0000-0000-000000000001','5a000000-0000-0000-0000-000000000001','company_superadmin','active','ai-sa@example.test'),
 ('5a200000-0000-0000-0000-000000000002','5a100000-0000-0000-0000-000000000001','5a000000-0000-0000-0000-000000000002','employee','active','ai-emp@example.test'),
 ('5a200000-0000-0000-0000-000000000003','5a100000-0000-0000-0000-000000000001','5a000000-0000-0000-0000-000000000003','company_superadmin','active','ai-sa2@example.test'),
 ('5a200000-0000-0000-0000-000000000004','5a100000-0000-0000-0000-000000000002','5a000000-0000-0000-0000-000000000004','company_superadmin','active','ai-bsa@example.test'),
 ('5a200000-0000-0000-0000-000000000005','5a100000-0000-0000-0000-000000000001','5a000000-0000-0000-0000-000000000005','employee','active','ai-emp-active@example.test');
insert into iam.platform_operators(user_id,operator_role,active,created_by,name,email) values
 ('5a000000-0000-0000-0000-000000000006','subowner',true,'5a000000-0000-0000-0000-000000000001','AI Subowner','ai-op@example.test');

insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment) values
 ('5a100000-0000-0000-0000-000000000001','hse',now()-interval '1 day',now()+interval '1 day','5a000000-0000-0000-0000-000000000001','actor identity fixture','complimentary');

-- the reserved system identities
select extensions.is((select count(*)::int from iam.system_actors), 2, 'two reserved system identities exist');
select extensions.is(private.system_actor_id(), '5e57e000-0000-4000-8000-000000000001'::uuid, 'the automation identity has a fixed uuid');
select extensions.is((select count(*)::int from audit.events where actor_user_id is null and id > (select id from ai_audit_mark)), 0, 'no anonymous audit row is created');

-- the human invitation path: the session is the actor, and there is no actor parameter to forge
select set_config('request.jwt.claim.sub','5a000000-0000-0000-0000-000000000001',true);
select set_config('request.jwt.claim.role','authenticated',true);
set local role authenticated;
select extensions.lives_ok($$select * from api.create_invitation('5a100000-0000-0000-0000-000000000001','ai-invited@example.test','employee')$$, 'a company superadmin invites with the session as the actor');
reset role;
select extensions.is((select invited_by from iam.invitations where tenant_id='5a100000-0000-0000-0000-000000000001' and email='ai-invited@example.test'), '5a000000-0000-0000-0000-000000000001'::uuid, 'the invitation records the session user');

-- a frontend session cannot supply an actor id, and cannot reach the machine paths at all
select set_config('request.jwt.claim.sub','5a000000-0000-0000-0000-000000000002',true);
set local role authenticated;
select extensions.throws_ok($$select * from api.create_invitation_for_actor('5a100000-0000-0000-0000-000000000001','forged@example.test','employee','5a000000-0000-0000-0000-000000000001')$$,'42501',null,'a frontend session cannot pass another user as the actor');
select extensions.throws_ok($$select api.accept_invitation(repeat('a',64),'5a000000-0000-0000-0000-000000000001')$$,'42501',null,'a frontend session cannot reach the machine accept path');
reset role;

-- the human membership-lifecycle path
select set_config('request.jwt.claim.sub','5a000000-0000-0000-0000-000000000001',true);
set local role authenticated;
select extensions.lives_ok($$select api.set_membership_status('5a100000-0000-0000-0000-000000000001','5a200000-0000-0000-0000-000000000002','suspended','session actor suspend')$$, 'a company superadmin suspends a member with the session as the actor');
reset role;
select extensions.is((select actor_user_id from audit.events where action_key='iam.membership.status_changed' order by created_at desc, id desc limit 1), '5a000000-0000-0000-0000-000000000001'::uuid, 'the audit row names the session user');

select set_config('request.jwt.claim.sub','5a000000-0000-0000-0000-000000000002',true);
set local role authenticated;
select extensions.throws_ok($$select api.set_membership_status('5a100000-0000-0000-0000-000000000001','5a200000-0000-0000-0000-000000000001','suspended','employee attempt')$$,'42501',null,'an employee cannot change a membership status');
reset role;
select set_config('request.jwt.claim.sub','5a000000-0000-0000-0000-000000000001',true);
set local role authenticated;
select extensions.throws_ok($$select api.set_membership_status('5a100000-0000-0000-0000-000000000001','5a200000-0000-0000-0000-000000000003','ended','target another superadmin')$$,'42501',null,'a superadmin cannot end another superadmin');
reset role;

-- route_authorize answers for the caller, or for a membership the caller may manage
select set_config('request.jwt.claim.sub','5a000000-0000-0000-0000-000000000001',true);
set local role authenticated;
select extensions.ok(private.current_membership_id('5a100000-0000-0000-0000-000000000001') = '5a200000-0000-0000-0000-000000000001'::uuid, 'the caller resolves to its own membership');
select extensions.lives_ok($$select * from api.route_authorize('5a100000-0000-0000-0000-000000000001','5a200000-0000-0000-0000-000000000002','hse.inspections.read','read')$$, 'a company superadmin may ask about a member of the company');
reset role;
select set_config('request.jwt.claim.sub','5a000000-0000-0000-0000-000000000002',true);
set local role authenticated;
select extensions.throws_ok($$select * from api.route_authorize('5a100000-0000-0000-0000-000000000001','5a200000-0000-0000-0000-000000000001','hse.inspections.read','read')$$,'42501','capability_denied','a member cannot ask about another membership');
reset role;
select set_config('request.jwt.claim.sub','5a000000-0000-0000-0000-000000000005',true);
select set_config('request.jwt.claim.role','authenticated',true);
select set_config('request.jwt.claims','',true);
set local role authenticated;
select extensions.throws_ok($$select * from api.route_authorize('5a100000-0000-0000-0000-000000000001','5a200000-0000-0000-0000-000000000001','hse.inspections.read','read')$$,'42501','capability_denied','an active employee cannot ask route_authorize about another membership');
select extensions.throws_ok($$select * from api.effective_permission('5a200000-0000-0000-0000-000000000001','5a100000-0000-0000-0000-000000000001','hse.inspections.read','company',null)$$,'42501','capability_denied','an active employee cannot ask effective_permission about another membership');
reset role;
select set_config('request.jwt.claim.sub','5a000000-0000-0000-0000-000000000006',true);
select set_config('request.jwt.claim.role','authenticated',true);
select set_config('request.jwt.claims','',true);
set local role authenticated;
select api.platform_enter_company('5a100000-0000-0000-0000-000000000001');
select extensions.is((select allowed from api.route_authorize('5a100000-0000-0000-0000-000000000001', null, 'hse.inspections.read', 'read')), true, 'an entered platform operator with null membership passes route_authorize for reads');
reset role;

-- an automated write is attributed to the system identity, and the table stays free of anonymous rows
select set_config('request.jwt.claim.sub','',true);
select set_config('request.jwt.claim.role','',true);
insert into core.sites(id,tenant_id,name,code) values ('5a300000-0000-0000-0000-000000000001','5a100000-0000-0000-0000-000000000001','AI site','AI-S1');
select extensions.is((select actor_user_id from audit.events where action_key='core.sites.insert' order by created_at desc, id desc limit 1), '5e57e000-0000-4000-8000-000000000001'::uuid, 'an automated write is attributed to the system identity');
select extensions.is((select actor_role from audit.events where action_key='core.sites.insert' order by created_at desc, id desc limit 1), 'system', 'the automated row is marked actor_role=system');
select extensions.is((select count(*)::int from audit.events where actor_user_id is null and id > (select id from ai_audit_mark)), 0, 'still no anonymous audit row was created');

select * from extensions.finish();
rollback;

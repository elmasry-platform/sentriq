-- 202612200004: privileged writes require an aal2 session when the requirement is on, for operators AND
-- company superadmins, and stay inert while it is off. CI applies every migration first.
begin;
select extensions.plan(12);
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
select ('b0000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','ag-'||i||'@example.test',now(),now(),now() from generate_series(1,4) i;
select private.bootstrap_platform_owner('b0000000-0000-0000-0000-000000000001');
select set_config('request.jwt.claim.sub','b0000000-0000-0000-0000-000000000001',true);
select set_config('request.jwt.claim.role','authenticated',true);
select set_config('request.jwt.claims','{"aal":"aal2"}',true);
-- a company superadmin membership, so the superadmin path is exercised and not only the operator path
insert into core.tenants(id,name,created_by) values ('b1000000-0000-0000-0000-00000000000a','AG Co','b0000000-0000-0000-0000-000000000001');
insert into iam.memberships(id,tenant_id,user_id,member_role,status,email)
 values ('b2000000-0000-0000-0000-000000000003','b1000000-0000-0000-0000-00000000000a','b0000000-0000-0000-0000-000000000003','company_superadmin','active','ag-3@example.test');
insert into iam.platform_operators(user_id,operator_role,active,created_by)
 values ('b0000000-0000-0000-0000-000000000002','subowner',true,'b0000000-0000-0000-0000-000000000001');
insert into iam.platform_permission_catalog(permission_key) values ('ag.test.key') on conflict do nothing;
insert into iam.platform_permission_grants(user_id,permission_key,granted,updated_by,reason)
 values ('b0000000-0000-0000-0000-000000000002','ag.test.key',true,'b0000000-0000-0000-0000-000000000001','ag setup');

-- OFF: inert
select extensions.is(api.aal2_required(),false,'T01 the switch reads false');
select set_config('request.jwt.claims','{"aal":"aal1"}',true);
select set_config('request.jwt.claim.sub','b0000000-0000-0000-0000-000000000003',true);
select extensions.lives_ok($$insert into iam.member_permission_decisions(tenant_id,membership_id,permission_key,decision,granted_by,reason)
  values('b1000000-0000-0000-0000-00000000000a','b2000000-0000-0000-0000-000000000003','hse.forms.read','deny','b0000000-0000-0000-0000-000000000003','ag aal1 test')$$,
  'T02 OFF: an aal1 company superadmin may still write a member decision (unchanged behaviour)');

-- ON requires enrolled owners, so give the owner a verified factor first
insert into auth.mfa_factors(id,user_id,factor_type,status,created_at,updated_at)
 values(gen_random_uuid(),'b0000000-0000-0000-0000-000000000001','totp','verified',now(),now());
select set_config('request.jwt.claim.sub','b0000000-0000-0000-0000-000000000001',true);
update iam.platform_security_settings set enabled=true, reason='ag test';
select extensions.is(api.aal2_required(),true,'T03 the switch reads true once enabled');

-- an aal1 company superadmin is refused by the database, not by the frontend
select set_config('request.jwt.claims','{"aal":"aal1"}',true);
select set_config('request.jwt.claim.sub','b0000000-0000-0000-0000-000000000003',true);
select extensions.throws_ok($$insert into iam.member_permission_decisions(tenant_id,membership_id,permission_key,decision,granted_by,reason)
  values('b1000000-0000-0000-0000-00000000000a','b2000000-0000-0000-0000-000000000003','hse.findings.read','allow','b0000000-0000-0000-0000-000000000003','ag aal1 test')$$,
  '42501','mfa_required','T04 ON: an aal1 company superadmin cannot write a member decision');
select extensions.throws_ok($$update iam.member_permission_decisions set decision='allow'
  where membership_id='b2000000-0000-0000-0000-000000000003' and permission_key='hse.forms.read'$$,
  '42501','mfa_required','T05 ON: an aal1 session cannot update one either');
select extensions.throws_ok($$delete from iam.member_permission_decisions
  where membership_id='b2000000-0000-0000-0000-000000000003'$$,
  '42501','mfa_required','T06 ON: an aal1 session cannot delete one');
-- the same write at aal2 goes through
select set_config('request.jwt.claims','{"aal":"aal2"}',true);
select extensions.lives_ok($$insert into iam.member_permission_decisions(tenant_id,membership_id,permission_key,decision,granted_by,reason)
  values('b1000000-0000-0000-0000-00000000000a','b2000000-0000-0000-0000-000000000003','hse.findings.read','allow','b0000000-0000-0000-0000-000000000003','ag aal2 test')$$,
  'T07 ON: the same write succeeds at aal2');
-- operator path
select set_config('request.jwt.claims','{"aal":"aal1"}',true);
select set_config('request.jwt.claim.sub','b0000000-0000-0000-0000-000000000001',true);
select extensions.throws_ok($$insert into iam.platform_permission_grants(user_id,permission_key,granted,updated_by,reason)
  values('b0000000-0000-0000-0000-000000000002','ag.test.key',false,'b0000000-0000-0000-0000-000000000001','ag aal1')$$,
  '42501','mfa_required','T08 ON: an aal1 operator cannot change a sub-owner permission');
select extensions.throws_ok($$insert into iam.platform_operators(user_id,operator_role,active,created_by)
  values('b0000000-0000-0000-0000-000000000004','subowner',true,'b0000000-0000-0000-0000-000000000001')$$,
  '42501','mfa_required','T09 ON: an aal1 operator cannot add an operator');
select extensions.throws_ok($$insert into iam.invitations(tenant_id,email,token_hash,intended_level,expires_at,invited_by)
  values('b1000000-0000-0000-0000-00000000000a','ag-new@example.test',sha256('ag-token'),'employee',now()+interval '7 days','b0000000-0000-0000-0000-000000000003')$$,
  '42501','mfa_required','T10 ON: an aal1 session cannot issue an invitation');
-- service_role and a claim-less session are the server itself
select set_config('request.jwt.claim.role','service_role',true);
select extensions.lives_ok($$insert into iam.platform_permission_grants(user_id,permission_key,granted,updated_by,reason)
  values('b0000000-0000-0000-0000-000000000002','ag.test.key',true,'b0000000-0000-0000-0000-000000000001','ag service')$$,
  'T11 service_role writes are not gated (it is the server and has no user assurance level)');
select set_config('request.jwt.claim.role','authenticated',true);
select set_config('request.jwt.claims','',true);
select set_config('request.jwt.claim.sub','',true);
select extensions.lives_ok($$insert into iam.platform_permission_grants(user_id,permission_key,granted,updated_by,reason)
  values('b0000000-0000-0000-0000-000000000002','ag.test.key',true,'b0000000-0000-0000-0000-000000000001','ag no jwt')$$,
  'T12 a session with no JWT claims (migration, seed, psql) is not gated');
update iam.platform_security_settings set enabled=false, reason='ag test off';
select * from extensions.finish();
rollback;

-- 202612200004: privileged writes require an aal2 session when the requirement is on, and stay inert while it
-- is off. CI applies every migration first.
--
-- The cases below write iam.platform_permission_grants because it has no domain guard of its own, so the only
-- thing that can refuse a write here is the assurance gate. The trigger is attached to every privileged table
-- (asserted in T12), which is what gives Company Superadmins the same treatment as operators: the gate is on
-- the table, not on one RPC, so no caller can reach those rows at aal1.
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
insert into core.tenants(id,name,created_by) values ('b1000000-0000-0000-0000-00000000000a','AG Co','b0000000-0000-0000-0000-000000000001');
insert into iam.memberships(id,tenant_id,user_id,member_role,status,email)
 values ('b2000000-0000-0000-0000-000000000003','b1000000-0000-0000-0000-00000000000a','b0000000-0000-0000-0000-000000000003','company_superadmin','active','ag-3@example.test');
insert into iam.platform_operators(user_id,operator_role,active,created_by)
 values ('b0000000-0000-0000-0000-000000000002','subowner',true,'b0000000-0000-0000-0000-000000000001');
insert into iam.platform_permission_catalog(permission_key)
 values ('ag.k1'),('ag.k2'),('ag.k3'),('ag.k4'),('ag.k5') on conflict do nothing;
insert into iam.platform_permission_grants(user_id,permission_key,granted,updated_by,reason)
 values ('b0000000-0000-0000-0000-000000000002','ag.k1',true,'b0000000-0000-0000-0000-000000000001','ag setup');

-- OFF: inert, so the refusal below is caused by the switch and nothing else
select extensions.is(api.aal2_required(),false,'T01 the switch reads false');
select set_config('request.jwt.claims','{"aal":"aal1"}',true);
select extensions.lives_ok($$insert into iam.platform_permission_grants(user_id,permission_key,granted,updated_by,reason)
  values('b0000000-0000-0000-0000-000000000002','ag.k2',true,'b0000000-0000-0000-0000-000000000001','ag aal1 off')$$,
  'T02 OFF: an aal1 session may still write (unchanged behaviour)');

-- ON needs an enrolled owner, so give the owner a verified factor first
insert into auth.mfa_factors(id,user_id,factor_type,status,created_at,updated_at)
 values(gen_random_uuid(),'b0000000-0000-0000-0000-000000000001','totp','verified',now(),now());
select set_config('request.jwt.claims','{"aal":"aal2"}',true);
update iam.platform_security_settings set enabled=true, reason='ag test';
select extensions.is(api.aal2_required(),true,'T03 the switch reads true once enabled');

-- an aal1 session cannot write the privileged rows
select set_config('request.jwt.claims','{"aal":"aal1"}',true);
select extensions.throws_ok($$insert into iam.platform_permission_grants(user_id,permission_key,granted,updated_by,reason)
  values('b0000000-0000-0000-0000-000000000002','ag.k3',true,'b0000000-0000-0000-0000-000000000001','ag aal1 on')$$,
  '42501','mfa_required','T04 ON: an aal1 insert is refused');
select extensions.throws_ok($$update iam.platform_permission_grants set granted=false
  where user_id='b0000000-0000-0000-0000-000000000002' and permission_key='ag.k1'$$,
  '42501','mfa_required','T05 ON: an aal1 update is refused');
select extensions.throws_ok($$delete from iam.platform_permission_grants
  where user_id='b0000000-0000-0000-0000-000000000002' and permission_key='ag.k2'$$,
  '42501','mfa_required','T06 ON: an aal1 delete is refused');
-- and it goes through at aal2
select set_config('request.jwt.claims','{"aal":"aal2"}',true);
select extensions.lives_ok($$insert into iam.platform_permission_grants(user_id,permission_key,granted,updated_by,reason)
  values('b0000000-0000-0000-0000-000000000002','ag.k3',true,'b0000000-0000-0000-0000-000000000001','ag aal2 on')$$,
  'T07 ON: the same write succeeds at aal2');
-- the operator and invitation paths
select set_config('request.jwt.claims','{"aal":"aal1"}',true);
select set_config('request.jwt.claim.sub','b0000000-0000-0000-0000-000000000001',true);
select extensions.throws_ok($$insert into iam.platform_operators(user_id,operator_role,active,created_by)
  values('b0000000-0000-0000-0000-000000000004','subowner',true,'b0000000-0000-0000-0000-000000000001')$$,
  '42501','mfa_required','T08 ON: an aal1 operator cannot add an operator');
select extensions.throws_ok($$insert into iam.invitations(tenant_id,email,token_hash,intended_level,expires_at,invited_by)
  values('b1000000-0000-0000-0000-00000000000a','ag-new@example.test',sha256('ag-token'),'employee',now()+interval '7 days','b0000000-0000-0000-0000-000000000003')$$,
  '42501','mfa_required','T09 ON: an aal1 session cannot issue an invitation');
-- service_role and a claim-less session are the server itself
select set_config('request.jwt.claim.role','service_role',true);
select extensions.lives_ok($$insert into iam.platform_permission_grants(user_id,permission_key,granted,updated_by,reason)
  values('b0000000-0000-0000-0000-000000000002','ag.k4',true,'b0000000-0000-0000-0000-000000000001','ag service')$$,
  'T10 service_role writes are not gated (it is the server and has no user assurance level)');
select set_config('request.jwt.claim.role','authenticated',true);
select set_config('request.jwt.claims','',true);
select set_config('request.jwt.claim.sub','',true);
select extensions.lives_ok($$insert into iam.platform_permission_grants(user_id,permission_key,granted,updated_by,reason)
  values('b0000000-0000-0000-0000-000000000002','ag.k5',true,'b0000000-0000-0000-0000-000000000001','ag no jwt')$$,
  'T11 a session with no JWT claims (migration, seed, psql) is not gated');
select extensions.is((select count(*)::int from pg_trigger where not tgisinternal
   and tgname in ('privileged_write_requires_aal2','privileged_invitation_insert_requires_aal2')),7,
  'T12 the gate is attached to all seven privileged tables, which is what covers Company Superadmins too');
update iam.platform_security_settings set enabled=false, reason='ag test off';
select * from extensions.finish();
rollback;

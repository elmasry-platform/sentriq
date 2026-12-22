-- 202612200034: the operator roster derives MFA status from auth.mfa_factors instead of asserting it.
-- CI applies every migration first. Rolled back at the end.
begin;
select extensions.plan(10);
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
select ('c0000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','mm-'||i||'@example.test',now(),now(),now() from generate_series(1,3) i;
select private.bootstrap_platform_owner('c0000000-0000-0000-0000-000000000001');
select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-000000000001',true);
select set_config('request.jwt.claim.role','authenticated',true);
select set_config('request.jwt.claims','',true);

select extensions.is(private.platform_operator_mfa_status('c0000000-0000-0000-0000-000000000001'),'not_enrolled','T01 an operator with no factor is not enrolled');
select extensions.is((select mfa_status from iam.platform_operators where user_id='c0000000-0000-0000-0000-000000000001'),'not_enrolled','T02 the column no longer defaults to a verified level');
insert into auth.mfa_factors(id,user_id,factor_type,status,created_at,updated_at)
 values(gen_random_uuid(),'c0000000-0000-0000-0000-000000000001','totp','unverified',now(),now());
select extensions.is(private.platform_operator_mfa_status('c0000000-0000-0000-0000-000000000001'),'not_enrolled','T03 an unverified factor does not count as enrolled');
update auth.mfa_factors set status='verified' where user_id='c0000000-0000-0000-0000-000000000001';
select extensions.is(private.platform_operator_mfa_status('c0000000-0000-0000-0000-000000000001'),'enrolled','T04 a verified factor is enrolled');
select extensions.is((select count(*)::int from api.v_platform_operators where mfa_status='verified_aal2'),0,'T05 no operator row is reported as verified_aal2');
select extensions.is((select mfa_status from api.v_platform_operators where id='c0000000-0000-0000-0000-000000000001'),'enrolled','T06 the operator view derives the status');
select extensions.is((select r->>'mfa_status' from jsonb_array_elements(api.platform_operator_roster(100,0)->'rows') r where r->>'user_id'='c0000000-0000-0000-0000-000000000001'),'enrolled','T07 the roster derives the status');
delete from auth.mfa_factors where user_id='c0000000-0000-0000-0000-000000000001';
select extensions.is((select r->>'mfa_status' from jsonb_array_elements(api.platform_operator_roster(100,0)->'rows') r where r->>'user_id'='c0000000-0000-0000-0000-000000000001'),'not_enrolled','T08 removing the factor takes the claim away again');
select extensions.is((api.platform_operator_add('New Sub','mm-2@example.test')->>'mfaStatus'),'not_enrolled','T09 a provisioned Sub-owner is reported not enrolled');
select extensions.ok((select count(*) from iam.platform_operators where mfa_status='verified_aal2')=0,'T10 the stored column holds no verified_aal2 claim after the backfill');
select * from extensions.finish();
rollback;

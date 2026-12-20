-- 202612200003: AAL2 readiness. CI applies every migration first. Rolled back at the end.
-- Not executed by the author (no local Supabase stack was available); the same migration file is executed
-- by scripts/standalone-checks/run_aal2_readiness.mjs against a stub schema.
begin;
select extensions.plan(16);
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
select ('e0000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','ee-'||i||'@example.test',now(),now(),now() from generate_series(1,3) i;
select private.bootstrap_platform_owner('e0000000-0000-0000-0000-000000000001');
select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000001',true);
update iam.platform_security_settings set enabled=false, reason='test baseline' where setting_key='require_aal2';

select set_config('request.jwt.claims',$c${"aal":"aal1"}$c$,true);
select extensions.is(private.platform_aal_ok(),true,'T01 switch off: aal1 ok (unchanged)');
-- missing row => closed
set local session_replication_role = replica;
delete from iam.platform_security_settings;
set local session_replication_role = origin;
select extensions.is(private.platform_aal_ok(),false,'T02 missing row: aal1 denied (fail closed)');
select set_config('request.jwt.claims',$c${"aal":"aal2"}$c$,true);
select extensions.is(private.platform_aal_ok(),true,'T03 missing row: aal2 satisfied');
set local session_replication_role = replica;
insert into iam.platform_security_settings(setting_key,enabled,reason) values('require_aal2',false,'test restore');
set local session_replication_role = origin;

-- enrolment guard
select extensions.throws_ok($$update iam.platform_security_settings set enabled=true, reason='test on'$$,'23514','platform_aal2_owner_not_enrolled','T04 cannot enable: owner has no verified factor');
select extensions.is((private.platform_aal2_rollout_status()->>'safe_to_enable')::boolean,false,'T05 rollout status reports not safe');
insert into auth.mfa_factors(id,user_id,factor_type,status,created_at,updated_at)
values(gen_random_uuid(),'e0000000-0000-0000-0000-000000000001','totp','verified',now(),now());
select extensions.is((private.platform_aal2_rollout_status()->>'safe_to_enable')::boolean,true,'T06 rollout status safe once the owner has a verified factor');
update iam.platform_security_settings set enabled=true, reason='test on';
select extensions.is(private.platform_aal2_required(),true,'T07 enabled');
select set_config('request.jwt.claims',$c${"aal":"aal2"}$c$,true);
select extensions.is(private.platform_aal_ok(),true,'T08 on: aal2 satisfied');
select set_config('request.jwt.claims',$c${"aal":"aal1"}$c$,true);
select extensions.is(private.platform_aal_ok(),false,'T09 on: aal1 insufficient');
select set_config('request.jwt.claims','',true);
select extensions.is(private.platform_aal_ok(),false,'T10 on: no claims');
select extensions.is(private.is_platform_owner(),false,'T11 on: owner with aal1 is not an owner');
select extensions.throws_ok($$select api.my_platform_permissions()$$,'42501','platform_mfa_required','T12 on: aal1 operator gets platform_mfa_required');
-- break-glass: disabling is always allowed
delete from auth.mfa_factors where user_id='e0000000-0000-0000-0000-000000000001';
update iam.platform_security_settings set enabled=false, reason='test off';
select extensions.is(private.platform_aal2_required(),false,'T13 switch off allowed even with no enrolled owner');
select extensions.throws_ok($$delete from iam.platform_security_settings$$,'23514','platform_security_setting_not_deletable','T14 delete blocked');
select extensions.throws_ok($$truncate iam.platform_security_settings$$,'23514','platform_security_setting_not_deletable','T15 truncate blocked');
-- service_role path
insert into iam.platform_security_settings(setting_key,enabled,reason) values('require_aal2',false,'x') on conflict do nothing;
select extensions.ok(to_regprocedure('api.set_membership_status(uuid,uuid,text,uuid,text)') is not null,'T16 api.set_membership_status still present');
select * from extensions.finish();
rollback;

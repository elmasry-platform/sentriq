-- SEC-ACTOR-01..03: a missing role claim or missing auth.uid() is rejected, not skipped.
-- Needs no hosted data: random ids reach the first row lookup only when the guard lets the call through.
begin;
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
select extensions.plan(16);

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at) values
 ('5e000000-0000-0000-0000-000000000001','authenticated','authenticated','nsr-creator@example.test',now(),now(),now()),
 ('5e000000-0000-0000-0000-000000000002','authenticated','authenticated','nsr-other@example.test',now(),now(),now());
set local session_replication_role = replica;
insert into core.tenants(id,name,created_by) values ('5e100000-0000-0000-0000-000000000001','NSR tenant','5e000000-0000-0000-0000-000000000001');
insert into iam.memberships(id,tenant_id,user_id,member_role,status,email) values
 ('5e200000-0000-0000-0000-000000000001','5e100000-0000-0000-0000-000000000001','5e000000-0000-0000-0000-000000000001','company_admin','active','nsr-creator@example.test'),
 ('5e200000-0000-0000-0000-000000000002','5e100000-0000-0000-0000-000000000001','5e000000-0000-0000-0000-000000000002','employee','active','nsr-other@example.test');
insert into iam.permission_action_grants(id,tenant_id,membership_id,permission_key,action_key,scope_kind,decision,created_by,reason)
 select '5e300000-0000-0000-0000-000000000001','5e100000-0000-0000-0000-000000000001','5e200000-0000-0000-0000-000000000002',pc.permission_key,'view','tenant','allow','5e000000-0000-0000-0000-000000000001','nsr fixture'
 from iam.permission_catalog pc order by pc.permission_key limit 1;
set local session_replication_role = origin;

-- no role claim at all (auth.role() is NULL)
select set_config('request.jwt.claim.role','',true);
select set_config('request.jwt.claims','',true);
select extensions.throws_ok($$select api.create_invoice_draft('5e100000-0000-0000-0000-000000000001','NSR-1','USD',now()-interval '1 day',now())$$,'42501','trusted_billing_required','create_invoice_draft: NULL role is rejected');
select extensions.throws_ok($$select api.invoice_usage_event(gen_random_uuid(),gen_random_uuid(),'nsr')$$,'42501','trusted_billing_required','invoice_usage_event: NULL role is rejected');
select extensions.throws_ok($$select api.record_feature_usage('5e100000-0000-0000-0000-000000000001','5e200000-0000-0000-0000-000000000001','hse.copilot','nsr-usage-key-1',1,'request','{}'::jsonb)$$,'42501','trusted_usage_recording_required','record_feature_usage: NULL role is rejected');

-- wrong role
select set_config('request.jwt.claim.role','authenticated',true);
select extensions.throws_ok($$select api.invoice_usage_event(gen_random_uuid(),gen_random_uuid(),'nsr')$$,'42501','trusted_billing_required','invoice_usage_event: authenticated role is rejected');

-- service_role passes the guard and reaches the function's own checks (unchanged behaviour)
select set_config('request.jwt.claim.role','service_role',true);
select extensions.throws_ok($$select api.invoice_usage_event(gen_random_uuid(),gen_random_uuid(),'nsr')$$,'22023','usage_event_not_found','invoice_usage_event: service_role reaches the lookup');
select extensions.throws_ok($$select api.record_feature_usage('5e100000-0000-0000-0000-000000000001','5e200000-0000-0000-0000-000000000001','no.such.feature','nsr-usage-key-2',1,'request','{}'::jsonb)$$,'22023','usage_unit_or_feature_invalid','record_feature_usage: service_role reaches the feature check');


-- invitations: no claim / wrong claim rejected, service_role reaches the function's own checks
select set_config('request.jwt.claim.role','',true);
select extensions.throws_ok($$select * from api.create_invitation_for_actor('5e100000-0000-0000-0000-000000000001','nsr-new@example.test','employee','5e000000-0000-0000-0000-000000000001')$$,'42501','trusted_invitation_required','create_invitation: NULL role is rejected');
select extensions.throws_ok($$select api.accept_invitation(repeat('a',64),'5e000000-0000-0000-0000-000000000002')$$,'42501','trusted_invitation_required','accept_invitation: NULL role is rejected');
select set_config('request.jwt.claim.role','authenticated',true);
select extensions.throws_ok($$select * from api.create_invitation_for_actor('5e100000-0000-0000-0000-000000000001','nsr-new@example.test','employee','5e000000-0000-0000-0000-000000000001')$$,'42501','trusted_invitation_required','create_invitation: authenticated role is rejected');
select extensions.throws_ok($$select api.accept_invitation(repeat('a',64),'5e000000-0000-0000-0000-000000000002')$$,'42501','trusted_invitation_required','accept_invitation: authenticated role is rejected');
select set_config('request.jwt.claim.role','service_role',true);
select extensions.throws_ok($$select api.accept_invitation(repeat('a',64),'5e000000-0000-0000-0000-000000000002')$$,'22023','invitation_invalid_or_expired','accept_invitation: service_role reaches the core (unknown token)');
select extensions.throws_ok($$select * from api.create_invitation_for_actor('5e100000-0000-0000-0000-000000000001','nsr-new@example.test','employee','5e000000-0000-0000-0000-000000000002')$$,'42501','invitation_not_allowed','create_invitation: service_role with a non-superadmin actor id is still rejected');

-- revoke_permission_action with auth.uid() NULL
select set_config('request.jwt.claim.role','authenticated',true);
select set_config('request.jwt.claim.sub','',true);
select extensions.throws_ok($$select api.revoke_permission_action('5e100000-0000-0000-0000-000000000001','5e300000-0000-0000-0000-000000000001','null uid attempt')$$,'42501','action_revocation_not_authorized','revoke_permission_action: NULL uid is rejected');
select extensions.is((select status from iam.permission_action_grants where id='5e300000-0000-0000-0000-000000000001'),'active','the grant is still active after the NULL-uid attempt');
select set_config('request.jwt.claim.sub','5e000000-0000-0000-0000-000000000002',true);
select extensions.throws_ok($$select api.revoke_permission_action('5e100000-0000-0000-0000-000000000001','5e300000-0000-0000-0000-000000000001','not the creator')$$,'42501','action_revocation_not_authorized','revoke_permission_action: a non-creator, non-manager is rejected');
select set_config('request.jwt.claim.sub','5e000000-0000-0000-0000-000000000001',true);
select extensions.lives_ok($$select api.revoke_permission_action('5e100000-0000-0000-0000-000000000001','5e300000-0000-0000-0000-000000000001','creator revokes')$$,'revoke_permission_action: the creator can still revoke');

select * from extensions.finish();
rollback;

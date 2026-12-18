-- The platform owner's entry is what grants, and it is recorded.
--
-- T15 in platform_authorize_operator.test.sql pins the other half of this: with no entry the owner reaches
-- nothing inside a company. These four pin the gate itself - an entry allows the read, never a write, expires on
-- its own clock, and is scoped to the company it was made for. Without them the branch could widen again and every
-- other test would still pass.
begin;
select extensions.plan(5);
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
values ('e0000000-0000-0000-0000-000000000001','authenticated','authenticated','po-entry@example.test',now(),now(),now());

select private.bootstrap_platform_owner('e0000000-0000-0000-0000-000000000001');
select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000001',true);

insert into core.tenants(id,name,created_by) values
  ('e1000000-0000-0000-0000-00000000000a','Entry probe one','e0000000-0000-0000-0000-000000000001'),
  ('e1000000-0000-0000-0000-00000000000b','Entry probe two','e0000000-0000-0000-0000-000000000001');
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment)
values ('e1000000-0000-0000-0000-00000000000a','hse',now()-interval '1 day',now()+interval '30 days',
        'e0000000-0000-0000-0000-000000000001','Entry probe','complimentary'),
       ('e1000000-0000-0000-0000-00000000000b','hse',now()-interval '1 day',now()+interval '30 days',
        'e0000000-0000-0000-0000-000000000001','Entry probe','complimentary');

-- No session yet: the company is closed to the owner.
select extensions.is(api.authorize('e1000000-0000-0000-0000-00000000000a','hse.dashboard.read','read'), false, 'T1 no entry, no read');

insert into iam.platform_owner_sessions(operator_user_id,tenant_id,entered_at,expires_at)
values ('e0000000-0000-0000-0000-000000000001','e1000000-0000-0000-0000-00000000000a',now(),now()+interval '8 hours');

select extensions.is(api.authorize('e1000000-0000-0000-0000-00000000000a','hse.dashboard.read','read'), true, 'T2 an entered company answers the owner read');
select extensions.is(api.authorize('e1000000-0000-0000-0000-00000000000a','hse.dashboard.read','write'), false, 'T3 the entry never answers a write');
select extensions.is(api.authorize('e1000000-0000-0000-0000-00000000000b','hse.dashboard.read','read'), false, 'T4 a session for one company answers nothing for another');

-- An entry closes on its own clock. The row below was made nine hours ago and expired an hour ago: entered_at is
-- moved back with it so the table's own window check still holds, and the gate must read the expiry, not the row.
insert into iam.platform_owner_sessions(operator_user_id,tenant_id,entered_at,expires_at)
values ('e0000000-0000-0000-0000-000000000001','e1000000-0000-0000-0000-00000000000b',
        now()-interval '9 hours',now()-interval '1 hour');
select extensions.is(api.authorize('e1000000-0000-0000-0000-00000000000b','hse.dashboard.read','read'), false, 'T5 an expired entry is refused again');

select * from extensions.finish();
rollback;

-- api.authorize must answer the platform control plane's own question.
--
-- Every /v1/platform/* route is guarded by a capability question with no company in scope, so the
-- backend asks api.authorize with p_tenant_id null. Until 202612150057 the function read
-- iam.memberships for that tenant, found no row (a membership cannot exist without a tenant) and
-- answered false for everybody, so a signed-in Platform Owner was refused the whole control plane with
-- capability_denied and GET /v1/me reported no platform role at all.
--
-- These assertions pin the branch that fixes it, the holders docs/journey-capability-keys.md names,
-- and the two things it must never do: answer a company key without a tenant, or leak into a
-- tenant-scoped call.
begin;
select extensions.plan(15);
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
select ('d0000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','pa-'||i||'@example.test',now(),now(),now()
  from generate_series(1,4) i;

-- u1 owner, u2 subowner, u3 company superadmin of one company, u4 a stranger with no membership
select private.bootstrap_platform_owner('d0000000-0000-0000-0000-000000000001');
select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000001',true);
select api.manage_subowner('d0000000-0000-0000-0000-000000000002',true);
-- An explicit deny on one platform key, which the subowner's answer must respect.
insert into iam.platform_permission_grants(user_id,permission_key,granted,updated_by,reason)
values ('d0000000-0000-0000-0000-000000000002','platform.invitations.manage',false,
        'd0000000-0000-0000-0000-000000000001','authorize probe: explicit deny');

insert into core.tenants(id,name,created_by) values ('d1000000-0000-0000-0000-00000000000a','Authorize probe','d0000000-0000-0000-0000-000000000001');
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment)
values ('d1000000-0000-0000-0000-00000000000a','hse',now()-interval '1 day',now()+interval '30 days',
        'd0000000-0000-0000-0000-000000000001','Authorize probe','complimentary');
insert into iam.memberships(id,tenant_id,user_id,member_role,email,status) values
 ('d2000000-0000-0000-0000-000000000003','d1000000-0000-0000-0000-00000000000a','d0000000-0000-0000-0000-000000000003','company_superadmin','pa-3@example.test','active');

-- The owner: every platform key, read and write, and nothing else.
reset role;
select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000001',true);
set local role authenticated;
select extensions.is(api.authorize(null,'platform.tenants.manage','read'), true, 'T01 owner reads the tenant control plane');
select extensions.is(api.authorize(null,'platform.tenants.manage','write'), true, 'T02 owner writes the tenant control plane');
select extensions.is(api.authorize(null,'platform.operators.manage','read'), true, 'T03 owner holds the operator key');
select extensions.is(api.authorize(null,'platform.workspace.access','read'), true, 'T04 owner enters the platform workspace');
select extensions.is(api.authorize(null,'core.workspace.access','read'), false, 'T05 a company key is never answered without a tenant');
select extensions.is(api.authorize(null,'platform.tenants.manage',null), false, 'T06 no action, no answer');
select extensions.is(api.authorize(null,'platform.tenants.manage','read','d3000000-0000-0000-0000-00000000000a'), false, 'T07 a platform key is not scoped to a site');

-- The subowner: the three shared keys, not the operator key, and the explicit deny still applies.
reset role;
select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000002',true);
set local role authenticated;
select extensions.is(api.authorize(null,'platform.tenants.manage','read'), true, 'T08 subowner reads the tenant control plane');
select extensions.is(api.authorize(null,'platform.workspace.access','read'), true, 'T09 subowner enters the platform workspace');
select extensions.is(api.authorize(null,'platform.operators.manage','read'), false, 'T10 the operator key is the owner''s alone');
select extensions.is(api.authorize(null,'platform.invitations.manage','read'), false, 'T11 an explicit deny on a platform key is honoured');

-- Someone who is not an operator at all.
reset role;
select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000003',true);
set local role authenticated;
select extensions.is(api.authorize(null,'platform.tenants.manage','read'), false, 'T12 a company superadmin is not a platform operator');
select extensions.is(api.authorize('d1000000-0000-0000-0000-00000000000a','hse.dashboard.read','read'), true, 'T13 the tenant path still answers a company superadmin');

reset role;
select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000004',true);
set local role authenticated;
select extensions.is(api.authorize(null,'platform.workspace.access','read'), false, 'T14 a stranger holds no platform key');

-- And the owner gains nothing inside a company they are not a member of.
reset role;
select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000001',true);
set local role authenticated;
select extensions.is(api.authorize('d1000000-0000-0000-0000-00000000000a','hse.dashboard.read','read'), false, 'T15 the platform branch does not reach into a company');

select * from extensions.finish();
rollback;

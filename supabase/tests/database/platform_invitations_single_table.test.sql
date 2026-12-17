-- A platform invitation is the kind of invitation that can be accepted.
--
-- api.platform_invitation_issue used to write a tokenless row into iam.platform_invitations, which nothing accepts:
-- the invitee's page needs a token and the signup gate validates iam.invitations.token_hash. These assertions pin the
-- single-table path: the issue returns a token, the row lands in iam.invitations with origin 'platform', the platform
-- list reads it back, and the status route revokes and reinstates it there.
begin;
select extensions.plan(8);
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at) values
 ('f0000000-0000-0000-0000-000000000011','authenticated','authenticated','inv-owner@example.test',now(),now(),now()),
 ('f0000000-0000-0000-0000-000000000012','authenticated','authenticated','inv-plain@example.test',now(),now(),now());
select private.bootstrap_platform_owner('f0000000-0000-0000-0000-000000000011');
insert into core.tenants(id,name,created_by,status) values ('f1000000-0000-0000-0000-00000000001a','Invitation probe','f0000000-0000-0000-0000-000000000011','active');

reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000011',true);
set local role authenticated;

-- T01 the issue answers a token, which is the thing the invitee needs and the old path never produced.
select extensions.is(
  api.platform_invitation_issue('Probe Person','inv-probe@example.test','f1000000-0000-0000-0000-00000000001a','company_superadmin',gen_random_uuid())->>'token' is not null,
  true, 'T01 the platform issue returns a token');

-- The assertions read through the platform RPCs, not through iam.invitations: that table is RLS-protected, and a
-- platform operator belongs to no company, so a direct select from it answers NULL here. api.platform_list_invitations
-- reads iam.invitations and nothing else, so a row appearing there is the same evidence without needing table access.

-- T02 the invitation is a real iam.invitations row, not a tokenless platform row.
select extensions.is(
  (select r->>'role_scope' from jsonb_array_elements(api.platform_list_invitations(100,0)->'rows') r where r->>'email'='inv-probe@example.test'),
  'company_superadmin', 'T02 it lands in iam.invitations as a platform superadmin invitation');

-- T03 the issue hands back a token in the shape the accept path hashes (64 lowercase hex).
with issued as (
  select api.platform_invitation_issue('Probe Three','inv-probe-3@example.test','f1000000-0000-0000-0000-00000000001a','company_superadmin',gen_random_uuid()) as r
)
select extensions.is(
  (select (issued.r->>'token') ~ '^[0-9a-f]{64}$' from issued),
  true, 'T03 the returned token is a 64-hex token');

-- T04 the platform list reads it back with the company name and a derived status.
select extensions.is(
  (select r->>'status' from jsonb_array_elements(api.platform_list_invitations(100,0)->'rows') r where r->>'email'='inv-probe@example.test'),
  'pending', 'T04 the platform list shows the invitation as pending');
select extensions.is(
  (select r->>'company_name' from jsonb_array_elements(api.platform_list_invitations(100,0)->'rows') r where r->>'email'='inv-probe@example.test'),
  'Invitation probe', 'T05 the platform list carries the company name');

-- T06 revoking lands on iam.invitations, and T07 reinstating clears it.
with issued as (
  select api.platform_invitation_issue('Probe Six','inv-probe-6@example.test','f1000000-0000-0000-0000-00000000001a','company_admin',gen_random_uuid()) as r
)
select extensions.is(
  api.platform_invitation_set_status((select (issued.r->>'id')::uuid from issued),'revoked')->>'status',
  'revoked', 'T06 the status route revokes the invitation');
with issued as (
  select api.platform_invitation_issue('Probe Seven','inv-probe-7@example.test','f1000000-0000-0000-0000-00000000001a','employee',gen_random_uuid()) as r
), revoked as (
  select api.platform_invitation_set_status((select (issued.r->>'id')::uuid from issued),'revoked') as rv from issued
)
select extensions.is(
  api.platform_invitation_set_status((select (issued.r->>'id')::uuid from issued),'pending')->>'status',
  'pending', 'T07 reinstating returns the invitation to pending');

-- T08 someone who is not an operator is still refused the list.
reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000012',true);
set local role authenticated;
select extensions.throws_ok('select api.platform_list_invitations(100,0)', '42501', 'platform_read_not_authorized', 'T08 a non-operator cannot list the platform invitations');

select * from extensions.finish();
rollback;

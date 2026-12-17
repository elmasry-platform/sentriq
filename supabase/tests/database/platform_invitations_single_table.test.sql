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

-- T02 the invitation is a real iam.invitations row, not a tokenless platform row.
select extensions.is(
  (select origin || ':' || intended_level from iam.invitations where email='inv-probe@example.test'),
  'platform:company_superadmin', 'T02 it lands in iam.invitations as a platform superadmin invitation');

-- T03 the token the function returned is the token the accept path will hash.
with issued as (
  select api.platform_invitation_issue('Probe Three','inv-probe-3@example.test','f1000000-0000-0000-0000-00000000001a','company_superadmin',gen_random_uuid()) as r
)
select extensions.is(
  (select count(*)::int from issued, iam.invitations i
    where i.email='inv-probe-3@example.test' and i.token_hash = extensions.digest(issued.r->>'token','sha256')),
  1, 'T03 the returned token is the one stored as its hash');

-- T04 the platform list reads it back with the company name and a derived status.
select extensions.is(
  (select r->>'status' from jsonb_array_elements(api.platform_list_invitations(100,0)->'rows') r where r->>'email'='inv-probe@example.test'),
  'pending', 'T04 the platform list shows the invitation as pending');
select extensions.is(
  (select r->>'company_name' from jsonb_array_elements(api.platform_list_invitations(100,0)->'rows') r where r->>'email'='inv-probe@example.test'),
  'Invitation probe', 'T05 the platform list carries the company name');

-- T06 revoking lands on iam.invitations, and T07 reinstating clears it.
select extensions.is(
  api.platform_invitation_set_status((select id from iam.invitations where email='inv-probe@example.test'),'revoked')->>'status',
  'revoked', 'T06 the status route revokes the invitation');
select extensions.is(
  (select revoked_at is null from iam.invitations where email='inv-probe@example.test')
  and api.platform_invitation_set_status((select id from iam.invitations where email='inv-probe@example.test'),'pending')->>'status' = 'pending',
  true, 'T07 reinstating clears the revocation');

-- T08 someone who is not an operator is still refused the list.
reset role;
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000012',true);
set local role authenticated;
select extensions.throws_ok('select api.platform_list_invitations(100,0)', '42501', 'platform_read_not_authorized', 'T08 a non-operator cannot list the platform invitations');

select * from extensions.finish();
rollback;

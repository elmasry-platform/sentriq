-- 202612060001: private.platform_permission_allowed is default-deny for Sub-owners.
-- CI applies every migration first, so the new function is already in place. Rolled back at the end.
begin;
select extensions.plan(22);
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
select ('d0000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','dd-'||i||'@example.test',now(),now(),now() from generate_series(1,4) i;
select private.bootstrap_platform_owner('d0000000-0000-0000-0000-000000000001');
select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000001',true);
select set_config('request.jwt.claims','',true);
select api.manage_subowner('d0000000-0000-0000-0000-000000000002',true);   -- seeded with company.lifecycle only
select api.manage_subowner('d0000000-0000-0000-0000-000000000003',true);
select extensions.is((select count(*)::int from iam.platform_permission_grants where user_id='d0000000-0000-0000-0000-000000000002'),1,'T01 a new Sub-owner is seeded with exactly one grant');

select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000002',true);
select extensions.is(private.platform_permission_allowed('company.lifecycle'),true,'T02 explicitly granted key is allowed');
select extensions.is(private.platform_permission_allowed('member.permissions'),false,'T03 key with no row is denied');
select extensions.is(private.platform_permission_allowed('delegation.review'),false,'T04 delegation.review with no row is denied');
select extensions.is(private.platform_permission_allowed('superadmin.capability'),false,'T05 superadmin.capability with no row is denied');
select extensions.is(private.platform_permission_allowed(null),false,'T06 NULL key is denied');
select extensions.is(private.platform_permission_allowed('no.such_key'),false,'T07 unknown key is denied');
select extensions.is((select count(*)::int from iam.platform_permission_catalog where private.platform_permission_allowed(permission_key)),1,'T08 across the whole catalog the new Sub-owner holds exactly the one seeded key');

-- Owner grants one key; another stays denied; a granted=false row denies.
select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000001',true);
select api.set_subowner_platform_permission('d0000000-0000-0000-0000-000000000002','member.entitlements',true,'default-deny test grant');
select api.set_subowner_platform_permission('d0000000-0000-0000-0000-000000000002','plan.publish',true,'default-deny test grant');
select api.set_subowner_platform_permission('d0000000-0000-0000-0000-000000000002','plan.publish',false,'default-deny test withdraw');
select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000002',true);
select extensions.is(private.platform_permission_allowed('member.entitlements'),true,'T09 explicit grant made by the Owner is allowed');
select extensions.is(private.platform_permission_allowed('member.permissions'),false,'T10 a different ungranted key stays denied');
select extensions.is(private.platform_permission_allowed('plan.publish'),false,'T11 granted=false row is denied');

-- A newly introduced key is denied to Sub-owners until granted, allowed to the Owner.
reset role;
insert into iam.platform_permission_catalog(permission_key) values('test.new_key');
select extensions.is(private.platform_permission_allowed('test.new_key'),false,'T12 newly introduced key is denied to the Sub-owner');
select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000001',true);
select extensions.is(private.platform_permission_allowed('test.new_key'),true,'T13 newly introduced key is allowed to the Owner');
select extensions.is(private.platform_permission_allowed(null),false,'T14 NULL key is denied to the Owner');
select extensions.is(private.platform_permission_allowed('no.such_key'),false,'T15 unregistered key is denied to the Owner');
select api.set_subowner_platform_permission('d0000000-0000-0000-0000-000000000002','test.new_key',true,'default-deny test grant');
select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000002',true);
select extensions.is(private.platform_permission_allowed('test.new_key'),true,'T16 newly introduced key works once granted');

-- Deactivated Sub-owner is denied even with grants.
select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000001',true);
select api.manage_subowner('d0000000-0000-0000-0000-000000000002',false);
select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000002',true);
select extensions.is(private.platform_permission_allowed('company.lifecycle'),false,'T17 inactive Sub-owner is denied');

-- Non-operator is denied.
select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000004',true);
select extensions.is(private.platform_permission_allowed('company.lifecycle'),false,'T18 non-operator is denied');
select set_config('request.jwt.claim.sub','',true);
select extensions.is(private.platform_permission_allowed('company.lifecycle'),false,'T19 no session is denied');

-- Read RPC reports the effective (default-deny) result for the third Sub-owner.
select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000001',true);
select extensions.is((select r->>'granted' from jsonb_array_elements(api.platform_subowner_permissions('d0000000-0000-0000-0000-000000000003')->'rows') r where r->>'permission_key'='member.permissions'),'false','T20 platform_subowner_permissions shows an ungranted key as not granted');
select extensions.is((select r->>'granted' from jsonb_array_elements(api.platform_subowner_permissions('d0000000-0000-0000-0000-000000000003')->'rows') r where r->>'permission_key'='company.lifecycle'),'true','T21 platform_subowner_permissions shows the seeded key as granted');
select set_config('request.jwt.claim.sub','d0000000-0000-0000-0000-000000000003',true);
select extensions.is((select count(*)::int from jsonb_array_elements(api.my_platform_permissions()->'rows') r where r->>'granted'='true'),1,'T22 api.my_platform_permissions lists only the granted key for the Sub-owner');
select * from extensions.finish();
rollback;

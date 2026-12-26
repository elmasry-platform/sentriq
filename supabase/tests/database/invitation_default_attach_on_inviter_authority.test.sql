-- An Admin invitation must be acceptable once the company has a default permission profile.
--
-- Before 202612150065 the attach in private.apply_invitation_phase1_defaults ran as the accepting
-- member, and private.capture_assignment_source refuses a profile assignment made by anyone who is
-- not an active company Superadmin, so acceptance raised 42501 explicit_assignment_source_required.
-- This test creates the default first, exactly as a Superadmin would, then has an Admin accept.
begin;
select extensions.plan(4);
insert into auth.users(id,aud,role,email,encrypted_password,email_confirmed_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at)
select ('00000000-0000-0000-0000-0000000009'||lpad(n::text,2,'0'))::uuid,'authenticated','authenticated',e,'',now(),'{}','{}',now(),now()
from (values (1,'df-owner@example.test'),(3,'df-sa@example.test'),(11,'df-adm@example.test')) v(n,e);
select private.bootstrap_platform_owner('00000000-0000-0000-0000-000000000901');
insert into core.tenants(id,name,created_by) values('eeeeeeee-eeee-eeee-eeee-eeeeeeee0f01','DF Co','00000000-0000-0000-0000-000000000901');
insert into iam.memberships(id,tenant_id,user_id,member_role,status,email) values
 ('10000000-0000-0000-0000-0000000f0903','eeeeeeee-eeee-eeee-eeee-eeeeeeee0f01','00000000-0000-0000-0000-000000000903','company_superadmin','active','df-sa@example.test');
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment)
 values('eeeeeeee-eeee-eeee-eeee-eeeeeeee0f01','hse',now()-interval '1 day','infinity','00000000-0000-0000-0000-000000000901','DF test','complimentary');

-- The company Superadmin sets the company's admin default profile: the state that used to break acceptance.
create temporary table df_inv(invitation_id uuid, token text) on commit drop;
grant insert,select on table pg_temp.df_inv to authenticated;
select set_config('request.jwt.claim.role','authenticated',true);
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-000000000903',true);
set local role authenticated;
select api.set_default_permission_profile('eeeeeeee-eeee-eeee-eeee-eeeeeeee0f01','admin','Company admin default',
 '[{"permission_key":"hse.findings.read","scope_kind":"tenant","can_read":true,"can_write":true}]'::jsonb,
 'new_users_only','{}'::uuid[],'Default admin access for the test');
insert into df_inv select * from api.create_company_invitation('eeeeeeee-eeee-eeee-eeee-eeeeeeee0f01','df-adm@example.test',
 'company_admin',interval '7 days','Admin', '[]'::jsonb,'Starter access');
reset role;

-- The Admin accepts. This is the journey that used to fail with explicit_assignment_source_required.
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-000000000911',true);
set local role authenticated;
select extensions.lives_ok(format('select api.accept_my_invitation(%L)',(select token from df_inv)),
 'an Admin accepts an invitation while the company has an admin default profile');
reset role;

select extensions.is((select count(*)::int from iam.membership_permission_profiles p join iam.memberships m on m.id=p.membership_id
  where m.user_id='00000000-0000-0000-0000-000000000911' and p.is_current),1,
 'the Admin holds exactly one current profile: the company default');
select extensions.is((select p.assigned_by::text from iam.membership_permission_profiles p join iam.memberships m on m.id=p.membership_id
  where m.user_id='00000000-0000-0000-0000-000000000911' and p.is_current),'00000000-0000-0000-0000-000000000903',
 'the default is attached on the inviter''s authority');
select extensions.is((select p.source from iam.membership_permission_profiles p join iam.memberships m on m.id=p.membership_id
  where m.user_id='00000000-0000-0000-0000-000000000911' and p.is_current),'invitation_default',
 'the assignment records that it came from the invitation');
select * from extensions.finish();
rollback;

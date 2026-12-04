-- 091 DRAFT test: private.has_hse_permission reads the current model (role versions, permission profiles, decisions) and still the legacy model.
-- One fixture per grant source, deny, expiry, revoked, suspended, site scope, write. Needs 091. Runs as the owner role (the function is not granted to others). Rolled back at the end.
begin;
select extensions.plan(31);
insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at) select ('91000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','h-'||i||'@example.test',now(),now(),now() from generate_series(1,15) i;
select private.bootstrap_platform_owner('91000000-0000-0000-0000-000000000001');
insert into core.tenants(id,name,created_by) values ('91100000-0000-0000-0000-00000000000a','H91','91000000-0000-0000-0000-000000000001');
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment) values ('91100000-0000-0000-0000-00000000000a','hse',now()-interval '1 day',now()+interval '30 days','91000000-0000-0000-0000-000000000001','H91 fixture','complimentary');
insert into core.tenants(id,name,created_by) values ('91100000-0000-0000-0000-00000000000b','H91 other','91000000-0000-0000-0000-000000000001');
insert into core.sites(id,tenant_id,name,code) values ('91300000-0000-0000-0000-0000000000b1','91100000-0000-0000-0000-00000000000b','OtherS','HX');
insert into core.sites(id,tenant_id,name,code) values ('91300000-0000-0000-0000-0000000000a1','91100000-0000-0000-0000-00000000000a','S1','H1'),('91300000-0000-0000-0000-0000000000a2','91100000-0000-0000-0000-00000000000a','S2','H2');
-- memberships 2..13: 2 superadmin, 3 none, 4 rv tenant, 5 rv site S1, 6 profile tenant, 7 decision tenant, 8 decision expired, 9 legacy inspector role, 10 rv + tenant deny, 11 suspended with rv, 12 rv revoked, 13 rv tenant read only (write test), 14 profile site S1
insert into iam.memberships(id,tenant_id,user_id,member_role,email,status)
select ('91200000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'91100000-0000-0000-0000-00000000000a',('91000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,case when i=2 then 'company_superadmin' else 'employee' end,'h-'||i||'@example.test',case when i=11 then 'suspended' else 'active' end from generate_series(2,14) i;
insert into iam.site_access(tenant_id,membership_id,site_id,granted_by) select '91100000-0000-0000-0000-00000000000a',('91200000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'91300000-0000-0000-0000-0000000000a1','91000000-0000-0000-0000-000000000001' from generate_series(2,14) i;
insert into iam.site_access(tenant_id,membership_id,site_id,granted_by) select '91100000-0000-0000-0000-00000000000a',('91200000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'91300000-0000-0000-0000-0000000000a2','91000000-0000-0000-0000-000000000001' from generate_series(5,5) i union all select '91100000-0000-0000-0000-00000000000a'::uuid,'91200000-0000-0000-0000-000000000014'::uuid,'91300000-0000-0000-0000-0000000000a2'::uuid,'91000000-0000-0000-0000-000000000001'::uuid;
-- role versions: tenant scope role (4, 10, 11, 12, 13) and site scope role (5)
insert into iam.roles(id,tenant_id,role_key,label,protected,active,created_by,role_family) values ('91500000-0000-0000-0000-0000000000a1','91100000-0000-0000-0000-00000000000a','h91_rv','H91 rv tenant',false,true,'91000000-0000-0000-0000-000000000001','employee'),('91500000-0000-0000-0000-0000000000a3','91100000-0000-0000-0000-00000000000a','h91_rvs','H91 rv site',false,true,'91000000-0000-0000-0000-000000000001','employee');
insert into iam.role_versions(id,tenant_id,role_id,version_no,role_family,status,created_by,published_at) values ('91500000-0000-0000-0000-0000000000a2','91100000-0000-0000-0000-00000000000a','91500000-0000-0000-0000-0000000000a1',1,'employee','draft','91000000-0000-0000-0000-000000000001',null),('91500000-0000-0000-0000-0000000000a4','91100000-0000-0000-0000-00000000000a','91500000-0000-0000-0000-0000000000a3',1,'employee','draft','91000000-0000-0000-0000-000000000001',null);
insert into iam.role_version_permissions(role_version_id,permission_key,scope_kind,can_read,can_write,tenant_id) values ('91500000-0000-0000-0000-0000000000a2','hse.inspections.read','tenant',true,false,'91100000-0000-0000-0000-00000000000a'),('91500000-0000-0000-0000-0000000000a4','hse.inspections.read','site',true,false,'91100000-0000-0000-0000-00000000000a');
update iam.role_versions set status='published', published_at=now() where id in ('91500000-0000-0000-0000-0000000000a2','91500000-0000-0000-0000-0000000000a4');
insert into iam.membership_roles(id,tenant_id,membership_id,role_id,granted_by,role_version_id)
select ('91500000-0000-0000-0000-00000000c0'||lpad(i::text,2,'0'))::uuid,'91100000-0000-0000-0000-00000000000a'::uuid,('91200000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,case when i=5 then '91500000-0000-0000-0000-0000000000a3'::uuid else '91500000-0000-0000-0000-0000000000a1'::uuid end,'91000000-0000-0000-0000-000000000001'::uuid,case when i=5 then '91500000-0000-0000-0000-0000000000a4'::uuid else '91500000-0000-0000-0000-0000000000a2'::uuid end from generate_series(4,5) i union all
select ('91500000-0000-0000-0000-00000000c0'||lpad(i::text,2,'0'))::uuid,'91100000-0000-0000-0000-00000000000a',('91200000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'91500000-0000-0000-0000-0000000000a1','91000000-0000-0000-0000-000000000001','91500000-0000-0000-0000-0000000000a2' from generate_series(10,13) i;
insert into iam.membership_role_sites(tenant_id,membership_role_id,site_id,granted_by) values ('91100000-0000-0000-0000-00000000000a','91500000-0000-0000-0000-00000000c005','91300000-0000-0000-0000-0000000000a1','91000000-0000-0000-0000-000000000001');
update iam.membership_roles set revoked_at = now(), revoked_by = '91000000-0000-0000-0000-000000000001', revoke_reason = 'H91' where id = '91500000-0000-0000-0000-00000000c012';
-- legacy role (seeded inspector role has hse.inspections.read at tenant scope) for 9
insert into iam.membership_roles(tenant_id,membership_id,role_id,granted_by) values ('91100000-0000-0000-0000-00000000000a','91200000-0000-0000-0000-000000000009',(select id from iam.roles where role_key='inspector' and tenant_id is null),'91000000-0000-0000-0000-000000000001');
-- profile (6 tenant scope, 14 site S1)
insert into iam.permission_profiles(id,tenant_id,role_family,profile_name,current_version,active,created_by) values ('91500000-0000-0000-0000-0000000000b1','91100000-0000-0000-0000-00000000000a','employee','H91 profile',1,true,'91000000-0000-0000-0000-000000000001');
insert into iam.permission_profile_versions(id,tenant_id,profile_id,version_no,created_by,sealed) values ('91500000-0000-0000-0000-0000000000b2','91100000-0000-0000-0000-00000000000a','91500000-0000-0000-0000-0000000000b1',1,'91000000-0000-0000-0000-000000000001',false),('91500000-0000-0000-0000-0000000000b4','91100000-0000-0000-0000-00000000000a','91500000-0000-0000-0000-0000000000b1',2,'91000000-0000-0000-0000-000000000001',false);
insert into iam.permission_profile_permissions(tenant_id,profile_version_id,permission_key,scope_kind,site_id,can_read,can_write) values ('91100000-0000-0000-0000-00000000000a','91500000-0000-0000-0000-0000000000b2','hse.inspections.read','tenant',null,true,false),('91100000-0000-0000-0000-00000000000a','91500000-0000-0000-0000-0000000000b4','hse.inspections.read','site','91300000-0000-0000-0000-0000000000a1',true,false);
insert into iam.membership_permission_profiles(tenant_id,membership_id,role_family,profile_id,profile_version_id,source,assigned_by,is_current) values ('91100000-0000-0000-0000-00000000000a','91200000-0000-0000-0000-000000000006','employee','91500000-0000-0000-0000-0000000000b1','91500000-0000-0000-0000-0000000000b2','explicit_application','91000000-0000-0000-0000-000000000001',true),('91100000-0000-0000-0000-00000000000a','91200000-0000-0000-0000-000000000014','employee','91500000-0000-0000-0000-0000000000b1','91500000-0000-0000-0000-0000000000b4','explicit_application','91000000-0000-0000-0000-000000000001',true);
-- decisions: 7 allow tenant, 8 allow expired, 10 deny tenant
select set_config('sentriq.migration_runner','on',true);
insert into iam.member_permission_decisions(tenant_id,membership_id,permission_key,decision,scope_kind,site_id,task_kind,task_id,can_read,can_write,granted_by,reason,starts_at,ends_at) values
 ('91100000-0000-0000-0000-00000000000a','91200000-0000-0000-0000-000000000007','hse.inspections.read','allow','tenant',null,null,null,true,false,'91000000-0000-0000-0000-000000000001','H91',now(),null),
 ('91100000-0000-0000-0000-00000000000a','91200000-0000-0000-0000-000000000008','hse.inspections.read','allow','tenant',null,null,null,true,false,'91000000-0000-0000-0000-000000000001','H91',now() - interval '2 days',now() - interval '1 day'),
 ('91100000-0000-0000-0000-00000000000a','91200000-0000-0000-0000-000000000010','hse.inspections.read','deny','tenant',null,null,null,false,false,'91000000-0000-0000-0000-000000000001','H91',now(),null);
select set_config('sentriq.migration_runner','off',true);
create function extensions.hp(p_m int, p_site uuid default null, p_write boolean default false) returns boolean language sql as $f$
 select private.has_hse_permission('91100000-0000-0000-0000-00000000000a', ('91200000-0000-0000-0000-'||lpad(p_m::text,12,'0'))::uuid, 'hse.inspections.read', p_site, p_write, null, null) $f$;
select extensions.is(extensions.hp(2),true,'H1 superadmin: default full access');
select extensions.is(extensions.hp(3),false,'H2 deny: a member with no grant is refused');
select extensions.is(extensions.hp(4),true,'H3 role version (tenant scope) grants');
select extensions.is(extensions.hp(5,'91300000-0000-0000-0000-0000000000a1'),true,'H4 role version (site scope) grants at its site');
select extensions.is(extensions.hp(5,'91300000-0000-0000-0000-0000000000a2'),false,'H5 role version (site scope) does not grant at another site');
select extensions.is(extensions.hp(6),true,'H6 permission profile (tenant scope) grants');
select extensions.is(extensions.hp(14,'91300000-0000-0000-0000-0000000000a1'),true,'H7 permission profile (site scope) grants at its site');
select extensions.is(extensions.hp(14,'91300000-0000-0000-0000-0000000000a2'),false,'H8 permission profile (site scope) does not grant at another site');
select extensions.is(extensions.hp(7),true,'H9 member decision (allow, tenant) grants');
select extensions.is(extensions.hp(8),false,'H10 expiry: an expired allow decision does not grant');
select extensions.is(extensions.hp(9),true,'H11 legacy membership role still grants (nothing that worked stops working)');
select extensions.is(extensions.hp(9,'91300000-0000-0000-0000-0000000000a1'),true,'H12 legacy grant at the site with site access');
select extensions.is(extensions.hp(9,'91300000-0000-0000-0000-0000000000a2'),false,'H13 legacy grant needs site access (no access to S2)');
select extensions.is(extensions.hp(10),false,'H14 deny: a tenant deny decision beats a role version grant');
select extensions.is(extensions.hp(11),false,'H15 a suspended membership is refused even with a role version grant');
select extensions.is(extensions.hp(12),false,'H16 a revoked role assignment does not grant');
select extensions.is(extensions.hp(13),true,'H17 positive control for write test: the read grant works');
select extensions.is(extensions.hp(13,null,true),false,'H18 write is refused when the grant is read only');
select extensions.is(extensions.hp(4,null,true),false,'H19 write refused for a read only role version');
select extensions.is(private.has_hse_permission('91100000-0000-0000-0000-00000000000a','91200000-0000-0000-0000-000000000004','hse.inspections.nonexistent',null,false,null,null),false,'H20 an unknown permission key is refused');
select extensions.is(private.has_hse_permission('91100000-0000-0000-0000-00000000000b','91200000-0000-0000-0000-000000000004','hse.inspections.read',null,false,null,null),false,'H21 another tenant id is refused');
select extensions.is(private.has_hse_permission('91100000-0000-0000-0000-00000000000a',gen_random_uuid(),'hse.inspections.read',null,false,null,null),false,'H22 an unknown membership is refused');
select extensions.is(extensions.hp(2,'91300000-0000-0000-0000-0000000000a1'),true,'H23 positive control: the superadmin default grants at a site of its own tenant');
select extensions.is(extensions.hp(2,'91300000-0000-0000-0000-0000000000b1'),false,'H24 a site of ANOTHER tenant is refused for the superadmin (site must belong to the tenant argument)');
select extensions.is(extensions.hp(4,'91300000-0000-0000-0000-0000000000b1'),false,'H25 a site of another tenant is refused for a role version tenant grant');
-- the new helper is the old helper with only the actor lookup different
select extensions.is((select replace(p.prosrc,'m.user_id=auth.uid()','m.id=p_membership_id') from pg_proc p where p.oid='private.phase1_permission_allowed(uuid,text,uuid,uuid,boolean,text,uuid)'::regprocedure),(select p.prosrc from pg_proc p where p.oid='private.phase1_permission_allowed_for(uuid,uuid,text,uuid,uuid,boolean,text,uuid)'::regprocedure),'D1 drift check: phase1_permission_allowed_for is the body of phase1_permission_allowed with only the actor lookup changed');
select extensions.is((select count(*)::int from information_schema.routine_privileges where routine_schema='private' and routine_name in ('phase1_permission_allowed_for','has_hse_permission') and grantee not in ('postgres')),0,'D2 no EXECUTE for any role except the owner on both functions');
select extensions.is((select string_agg(proname || ':' || pg_get_userbyid(proowner), ',' order by proname) from pg_proc where oid in ('private.phase1_permission_allowed_for(uuid,uuid,text,uuid,uuid,boolean,text,uuid)'::regprocedure,'private.has_hse_permission(uuid,uuid,text,uuid,boolean,text,uuid)'::regprocedure)),'has_hse_permission:postgres,phase1_permission_allowed_for:postgres','D3 both functions are owned by postgres');
select extensions.is((select count(*)::int from iam.roles),(select count(*)::int from iam.roles where tenant_id is null) + 2,'D4 only the two fixture roles were added to iam.roles by this test (the migration adds none)');
select extensions.is((select prosecdef and provolatile = 's' from pg_proc where oid='private.has_hse_permission(uuid,uuid,text,uuid,boolean,text,uuid)'::regprocedure),true,'D5 has_hse_permission stays security definer and stable');
select extensions.is((select count(*)::int from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='private' and p.proname='phase1_permission_allowed_for'),1,'D6 exactly one phase1_permission_allowed_for');
select * from extensions.finish();
rollback;

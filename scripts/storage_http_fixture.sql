-- Fixture for scripts/storage_http_matrix.sh. DISPOSABLE LOCAL STACK ONLY (CI runs it on the throwaway `supabase start` database). Never run this against a hosted project.
-- Derived from supabase/tests/database/storage_evidence_policies.test.sql: tenant A (uploader c2, reader c3, reviewer c5), tenant B (uploader c4), one finding on a submitted inspection.
-- Users get a real password so the script can sign in through GoTrue and use real JWTs. The password is a throwaway test value that only exists in this local fixture.
begin;
create extension if not exists pgcrypto with schema extensions;
set local search_path = public, extensions;
insert into auth.users(id,instance_id,aud,role,email,encrypted_password,email_confirmed_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at,confirmation_token,recovery_token,email_change,email_change_token_new,email_change_token_current,phone_change_token) values
('00000000-0000-0000-0000-0000000009c1','00000000-0000-0000-0000-000000000000','authenticated','authenticated','ev-owner@example.test',crypt('Pw-http-matrix-1',gen_salt('bf')),now(),'{"provider":"email","providers":["email"]}','{}',now(),now(),'','','','','',''),
('00000000-0000-0000-0000-0000000009c2','00000000-0000-0000-0000-000000000000','authenticated','authenticated','ev-up-a@example.test',crypt('Pw-http-matrix-1',gen_salt('bf')),now(),'{"provider":"email","providers":["email"]}','{}',now(),now(),'','','','','',''),
('00000000-0000-0000-0000-0000000009c3','00000000-0000-0000-0000-000000000000','authenticated','authenticated','ev-read-a@example.test',crypt('Pw-http-matrix-1',gen_salt('bf')),now(),'{"provider":"email","providers":["email"]}','{}',now(),now(),'','','','','',''),
('00000000-0000-0000-0000-0000000009c4','00000000-0000-0000-0000-000000000000','authenticated','authenticated','ev-up-b@example.test',crypt('Pw-http-matrix-1',gen_salt('bf')),now(),'{"provider":"email","providers":["email"]}','{}',now(),now(),'','','','','',''),
('00000000-0000-0000-0000-0000000009c5','00000000-0000-0000-0000-000000000000','authenticated','authenticated','ev-reviewer-a@example.test',crypt('Pw-http-matrix-1',gen_salt('bf')),now(),'{"provider":"email","providers":["email"]}','{}',now(),now(),'','','','','','');
select private.bootstrap_platform_owner('00000000-0000-0000-0000-0000000009c1');
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c1',true);
select set_config('request.jwt.claim.role','authenticated',true);
insert into core.tenants(id,name,code,created_by) values ('9a000000-0000-0000-0000-00000000000a','Evidence A','EVA','00000000-0000-0000-0000-0000000009c1'),('9b000000-0000-0000-0000-00000000000b','Evidence B','EVB','00000000-0000-0000-0000-0000000009c1');
insert into iam.memberships(id,tenant_id,user_id,member_role,status,email) values
 ('92000000-0000-0000-0000-000000000001','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009c2','employee','active','ev-up-a@example.test'),
 ('92000000-0000-0000-0000-000000000002','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009c3','employee','active','ev-read-a@example.test'),
 ('92000000-0000-0000-0000-000000000003','9b000000-0000-0000-0000-00000000000b','00000000-0000-0000-0000-0000000009c4','employee','active','ev-up-b@example.test');
insert into core.tenant_entitlements(tenant_id,module_key,status,changed_by) select x,'hse','active','00000000-0000-0000-0000-0000000009c1' from (values ('9a000000-0000-0000-0000-00000000000a'::uuid),('9b000000-0000-0000-0000-00000000000b'::uuid)) v(x);
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment,source_kind,legacy_entitlement_id)
 select e.tenant_id,e.module_key,e.created_at,'infinity'::timestamptz,e.changed_by,'Synthetic evidence fixture','complimentary','legacy_backfill',e.id
 from core.tenant_entitlements e where e.tenant_id in ('9a000000-0000-0000-0000-00000000000a','9b000000-0000-0000-0000-00000000000b') and e.module_key='hse';
insert into core.sites(id,tenant_id,name,code) values ('93000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','Ev Site A','EA'),('93000000-0000-0000-0000-0000000000b1','9b000000-0000-0000-0000-00000000000b','Ev Site B','EB');
insert into iam.site_access(tenant_id,membership_id,site_id,granted_by) values
 ('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-000000000001','93000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000009c1'),('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-000000000002','93000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000009c1'),('9b000000-0000-0000-0000-00000000000b','92000000-0000-0000-0000-000000000003','93000000-0000-0000-0000-0000000000b1','00000000-0000-0000-0000-0000000009c1');
insert into iam.roles(tenant_id,role_key,label,role_family,created_by) values
 ('9a000000-0000-0000-0000-00000000000a','ev_uploader','Evidence Uploader','employee','00000000-0000-0000-0000-0000000009c1'),('9a000000-0000-0000-0000-00000000000a','ev_reader','Evidence Reader','employee','00000000-0000-0000-0000-0000000009c1'),('9b000000-0000-0000-0000-00000000000b','ev_uploader','Evidence Uploader','employee','00000000-0000-0000-0000-0000000009c1');
insert into iam.role_permissions(role_id,permission_key,scope_kind,can_read,can_write)
 select r.id,p.k,'tenant',true,p.w from iam.roles r join (values ('ev_uploader','hse.evidence.upload',true),('ev_reader','hse.evidence.read',false)) p(rk,k,w) on p.rk=r.role_key
 where r.tenant_id in ('9a000000-0000-0000-0000-00000000000a','9b000000-0000-0000-0000-00000000000b');
insert into iam.role_versions(tenant_id,role_id,version_no,role_family,status,created_by,published_at)
 select tenant_id,id,1,role_family,'published','00000000-0000-0000-0000-0000000009c1',now() from iam.roles where role_key in ('ev_uploader','ev_reader') and tenant_id in ('9a000000-0000-0000-0000-00000000000a','9b000000-0000-0000-0000-00000000000b');
alter table iam.role_version_permissions disable trigger role_version_permission_immutable;
insert into iam.role_version_permissions(tenant_id,role_version_id,permission_key,scope_kind,can_read,can_write)
 select r.tenant_id,rv.id,rp.permission_key,rp.scope_kind,rp.can_read,rp.can_write from iam.role_versions rv join iam.role_permissions rp on rp.role_id=rv.role_id join iam.roles r on r.id=rv.role_id
 where r.role_key in ('ev_uploader','ev_reader') and r.tenant_id in ('9a000000-0000-0000-0000-00000000000a','9b000000-0000-0000-0000-00000000000b');
alter table iam.role_version_permissions enable trigger role_version_permission_immutable;
insert into iam.membership_roles(tenant_id,membership_id,role_id,role_version_id,granted_by)
 select r.tenant_id,m.id,r.id,rv.id,'00000000-0000-0000-0000-0000000009c1' from iam.roles r join iam.role_versions rv on rv.role_id=r.id and rv.version_no=1
 join iam.memberships m on m.tenant_id=r.tenant_id
 where (r.role_key='ev_uploader' and m.user_id in ('00000000-0000-0000-0000-0000000009c2','00000000-0000-0000-0000-0000000009c4')) or (r.role_key='ev_reader' and m.user_id='00000000-0000-0000-0000-0000000009c3');
-- A finding in tenant A so evidence has a record to link to (fixture bypasses workflow triggers).
set local session_replication_role = replica;
insert into hse.form_templates(id,tenant_id,code,title,category,status,revision,definition,owner_membership_id,created_by) values('94000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','EV-FRM-1','{"en":"T"}','t','published',1,'{}','92000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000009c1');
insert into hse.form_versions(id,tenant_id,template_id,version,snapshot,published_by) values('95000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','94000000-0000-0000-0000-0000000000a1',1,'{}','00000000-0000-0000-0000-0000000009c1');
insert into hse.inspections(id,tenant_id,site_id,code,template_id,form_version_id,title,inspector_membership_id,status,current_stage,submitted_at) values('96000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','EV-INS-1','94000000-0000-0000-0000-0000000000a1','95000000-0000-0000-0000-0000000000a1','Ev insp','92000000-0000-0000-0000-000000000001','submitted','reviewer_1',now());
insert into hse.findings(id,tenant_id,site_id,inspection_id,code,title,severity,raised_date,created_by) values('97000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','96000000-0000-0000-0000-0000000000a1','EV-FND-1','Ev finding','low',current_date,'00000000-0000-0000-0000-0000000009c1');
insert into hse.evidence_files(tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,uploaded_by,status) values
 ('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','finding','97000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/pending-seen.png','p.png','image/png',10,'00000000-0000-0000-0000-0000000009c2','pending'),
 ('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','finding','97000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/confirmed.png','c.png','image/png',10,'00000000-0000-0000-0000-0000000009c2','confirmed'),
 ('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','finding','97000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/pending-new.png','n.png','image/png',10,'00000000-0000-0000-0000-0000000009c2','pending'),
 ('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','finding','97000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/confirmed-new.png','cn.png','image/png',10,'00000000-0000-0000-0000-0000000009c2','confirmed'),
 ('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','finding','97000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/rejected-new.png','r.png','image/png',10,'00000000-0000-0000-0000-0000000009c2','rejected'),
 ('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','finding','97000000-0000-0000-0000-0000000000a1','9b000000-0000-0000-0000-00000000000b/93000000-0000-0000-0000-0000000000b1/wrongpath.png','w.png','image/png',10,'00000000-0000-0000-0000-0000000009c2','pending'),
 ('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','finding','97000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/reader-own.png','ro.png','image/png',10,'00000000-0000-0000-0000-0000000009c3','pending');
-- P2-01 fixtures. Confirmed rows are scanned clean (a confirmed + not_scanned row is no longer readable through Storage).
update hse.evidence_files set scan_state='clean' where storage_key in ('9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/confirmed.png','9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/confirmed-new.png');
insert into hse.evidence_files(tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,uploaded_by,status,scan_state) values
 ('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','finding','97000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/infected.png','i.png','image/png',10,'00000000-0000-0000-0000-0000000009c2','confirmed','infected'),
 ('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','finding','97000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/unscanned.png','u.png','image/png',10,'00000000-0000-0000-0000-0000000009c2','confirmed','not_scanned'),
 ('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','finding','97000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/rejected-seen.png','rs.png','image/png',10,'00000000-0000-0000-0000-0000000009c2','rejected','infected');
set local session_replication_role = origin;
-- Reviewer c5: plain employee with the generic review key on site A (reads evidence through sentriq_evidence_read_reviewer).
insert into iam.memberships(id,tenant_id,user_id,member_role,status,email) values ('92000000-0000-0000-0000-000000000005','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009c5','employee','active','ev-reviewer-a@example.test');
insert into iam.site_access(tenant_id,membership_id,site_id,granted_by) values ('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-000000000005','93000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000009c1');
insert into iam.roles(tenant_id,role_key,label,role_family,created_by) values ('9a000000-0000-0000-0000-00000000000a','ev_reviewer','Evidence Reviewer','employee','00000000-0000-0000-0000-0000000009c1');
insert into iam.role_permissions(role_id,permission_key,scope_kind,can_read,can_write) select id,'hse.inspections.review','tenant',true,false from iam.roles where role_key='ev_reviewer' and tenant_id='9a000000-0000-0000-0000-00000000000a';
insert into iam.role_versions(tenant_id,role_id,version_no,role_family,status,created_by,published_at) select tenant_id,id,1,role_family,'published','00000000-0000-0000-0000-0000000009c1',now() from iam.roles where role_key='ev_reviewer' and tenant_id='9a000000-0000-0000-0000-00000000000a';
alter table iam.role_version_permissions disable trigger role_version_permission_immutable;
insert into iam.role_version_permissions(tenant_id,role_version_id,permission_key,scope_kind,can_read,can_write) select r.tenant_id,rv.id,rp.permission_key,rp.scope_kind,rp.can_read,rp.can_write from iam.role_versions rv join iam.role_permissions rp on rp.role_id=rv.role_id join iam.roles r on r.id=rv.role_id where r.role_key='ev_reviewer' and r.tenant_id='9a000000-0000-0000-0000-00000000000a';
alter table iam.role_version_permissions enable trigger role_version_permission_immutable;
insert into iam.membership_roles(tenant_id,membership_id,role_id,role_version_id,granted_by) select r.tenant_id,'92000000-0000-0000-0000-000000000005',r.id,rv.id,'00000000-0000-0000-0000-0000000009c1' from iam.roles r join iam.role_versions rv on rv.role_id=r.id and rv.version_no=1 where r.role_key='ev_reviewer' and r.tenant_id='9a000000-0000-0000-0000-00000000000a';
-- Evidence rows must point at the submitted inspection for the reviewer path.
set local session_replication_role = replica;
update hse.evidence_files set inspection_id='96000000-0000-0000-0000-0000000000a1' where tenant_id='9a000000-0000-0000-0000-00000000000a' and inspection_id is null;
set local session_replication_role = origin;
commit;

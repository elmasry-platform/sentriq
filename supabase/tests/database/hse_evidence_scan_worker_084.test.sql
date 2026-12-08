-- 084 DRAFT test: scan worker path (role, results table, confirm gate, TOCTOU). Needs 068 and 084.
-- hse.evidence_files write guards: who may create or change an evidence record, and what cannot be changed.
-- Fixture: tenant A and B each have the hse module. A has an uploader (upload permission) and a reader (read permission);
-- B has an uploader. Object keys are '<tenant>/<site>/<file>', as the policies require.
begin;
-- Local stub storage has only owner; real Supabase has metadata. Harmless no-op on real Supabase.
-- Local stub only: real Supabase storage already has metadata and owner_id (and its tables are not owned by postgres).
do $$ begin
  if not exists (select 1 from information_schema.columns where table_schema='storage' and table_name='objects' and column_name='metadata') then
    execute 'alter table storage.objects add column metadata jsonb'; end if;
  if not exists (select 1 from information_schema.columns where table_schema='storage' and table_name='objects' and column_name='owner_id') then
    execute 'alter table storage.objects add column owner_id text'; end if;
end $$;
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
select extensions.plan(82);
insert into auth.users(id,aud,role,email,encrypted_password,email_confirmed_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at) values
 ('00000000-0000-0000-0000-0000000009c1','authenticated','authenticated','ev-owner@example.test','',now(),'{}','{}',now(),now()),
 ('00000000-0000-0000-0000-0000000009c2','authenticated','authenticated','ev-up-a@example.test','',now(),'{}','{}',now(),now()),
 ('00000000-0000-0000-0000-0000000009c3','authenticated','authenticated','ev-read-a@example.test','',now(),'{}','{}',now(),now()),
 ('00000000-0000-0000-0000-0000000009c5','authenticated','authenticated','ev-up2-a@example.test','',now(),'{}','{}',now(),now()),
 ('00000000-0000-0000-0000-0000000009c4','authenticated','authenticated','ev-up-b@example.test','',now(),'{}','{}',now(),now());
select private.bootstrap_platform_owner('00000000-0000-0000-0000-0000000009c1');
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c1',true);
select set_config('request.jwt.claim.role','authenticated',true);
insert into core.tenants(id,name,created_by) values ('9a000000-0000-0000-0000-00000000000a','Evidence A','00000000-0000-0000-0000-0000000009c1'),('9b000000-0000-0000-0000-00000000000b','Evidence B','00000000-0000-0000-0000-0000000009c1');
insert into iam.memberships(id,tenant_id,user_id,member_role,status,email) values
 ('92000000-0000-0000-0000-000000000001','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009c2','employee','active','ev-up-a@example.test'),
 ('92000000-0000-0000-0000-000000000002','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009c3','employee','active','ev-read-a@example.test'),
 ('92000000-0000-0000-0000-000000000004','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009c5','employee','active','ev-up2-a@example.test'),
 ('92000000-0000-0000-0000-000000000003','9b000000-0000-0000-0000-00000000000b','00000000-0000-0000-0000-0000000009c4','employee','active','ev-up-b@example.test');
insert into core.tenant_entitlements(tenant_id,module_key,status,changed_by) select x,'hse','active','00000000-0000-0000-0000-0000000009c1' from (values ('9a000000-0000-0000-0000-00000000000a'::uuid),('9b000000-0000-0000-0000-00000000000b'::uuid)) v(x);
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment,source_kind,legacy_entitlement_id)
 select e.tenant_id,e.module_key,e.created_at,'infinity'::timestamptz,e.changed_by,'Synthetic evidence fixture','complimentary','legacy_backfill',e.id
 from core.tenant_entitlements e where e.tenant_id in ('9a000000-0000-0000-0000-00000000000a','9b000000-0000-0000-0000-00000000000b') and e.module_key='hse';
insert into core.sites(id,tenant_id,name,code) values ('93000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','Ev Site A','EA'),('93000000-0000-0000-0000-0000000000b1','9b000000-0000-0000-0000-00000000000b','Ev Site B','EB');
insert into iam.site_access(tenant_id,membership_id,site_id,granted_by) values
 ('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-000000000004','93000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000009c1'),
 ('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-000000000001','93000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000009c1'),('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-000000000002','93000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000009c1'),('9b000000-0000-0000-0000-00000000000b','92000000-0000-0000-0000-000000000003','93000000-0000-0000-0000-0000000000b1','00000000-0000-0000-0000-0000000009c1');
insert into iam.roles(tenant_id,role_key,label,role_family,created_by) values
 ('9a000000-0000-0000-0000-00000000000a','ev_uploader','Evidence Uploader','employee','00000000-0000-0000-0000-0000000009c1'),('9a000000-0000-0000-0000-00000000000a','ev_reader','Evidence Reader','employee','00000000-0000-0000-0000-0000000009c1'),('9b000000-0000-0000-0000-00000000000b','ev_uploader','Evidence Uploader','employee','00000000-0000-0000-0000-0000000009c1');
insert into iam.role_permissions(role_id,permission_key,scope_kind,can_read,can_write)
 select r.id,p.k,'tenant',true,p.w from iam.roles r join (values ('ev_uploader','hse.evidence.upload',true),('ev_reader','hse.evidence.read',false)) p(rk,k,w) on p.rk=r.role_key
 where r.tenant_id in ('9a000000-0000-0000-0000-00000000000a','9b000000-0000-0000-0000-00000000000b');
insert into iam.role_versions(tenant_id,role_id,version_no,role_family,status,created_by,published_at)
 select tenant_id,id,1,role_family,'published','00000000-0000-0000-0000-0000000009c1',now() from iam.roles where role_key in ('ev_uploader','ev_reader') and tenant_id in ('9a000000-0000-0000-0000-00000000000a','9b000000-0000-0000-0000-00000000000b');
alter table iam.role_version_permissions disable trigger role_version_permission_immutable;
insert into iam.role_version_permissions(role_version_id,permission_key,scope_kind,can_read,can_write)
 select rv.id,rp.permission_key,rp.scope_kind,rp.can_read,rp.can_write from iam.role_versions rv join iam.role_permissions rp on rp.role_id=rv.role_id join iam.roles r on r.id=rv.role_id
 where r.role_key in ('ev_uploader','ev_reader') and r.tenant_id in ('9a000000-0000-0000-0000-00000000000a','9b000000-0000-0000-0000-00000000000b');
alter table iam.role_version_permissions enable trigger role_version_permission_immutable;
insert into iam.membership_roles(tenant_id,membership_id,role_id,role_version_id,granted_by)
 select r.tenant_id,m.id,r.id,rv.id,'00000000-0000-0000-0000-0000000009c1' from iam.roles r join iam.role_versions rv on rv.role_id=r.id and rv.version_no=1
 join iam.memberships m on m.tenant_id=r.tenant_id
 where (r.role_key='ev_uploader' and m.user_id in ('00000000-0000-0000-0000-0000000009c5','00000000-0000-0000-0000-0000000009c2','00000000-0000-0000-0000-0000000009c4')) or (r.role_key='ev_reader' and m.user_id='00000000-0000-0000-0000-0000000009c3');
-- A finding in tenant A so evidence has a record to link to (fixture bypasses workflow triggers).
set local session_replication_role = replica;
insert into hse.form_templates(id,tenant_id,title,category,status,revision,definition,owner_membership_id,created_by) values('94000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','{"en":"T"}','t','published',1,'{}','92000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000009c1');
insert into hse.form_versions(id,tenant_id,template_id,version,snapshot,published_by) values('95000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','94000000-0000-0000-0000-0000000000a1',1,'{}','00000000-0000-0000-0000-0000000009c1');
insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,status,current_stage,submitted_at) values('96000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','95000000-0000-0000-0000-0000000000a1','Ev insp','92000000-0000-0000-0000-000000000001','submitted','reviewer_1',now());
insert into hse.findings(id,tenant_id,site_id,inspection_id,title,created_by) values('97000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','96000000-0000-0000-0000-0000000000a1','Ev finding','00000000-0000-0000-0000-0000000009c1');
set local session_replication_role = origin;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select set_config('t.f1',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','f1.png','image/png',10))->>'evidenceId',true);
select set_config('t.f2',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','f2.png','image/png',10))->>'evidenceId',true);
select set_config('t.f3',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','f3.png','image/png',10))->>'evidenceId',true);
select set_config('t.f4',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','f4.png','image/png',10))->>'evidenceId',true);
select set_config('t.f5',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','f5.png','image/png',10))->>'evidenceId',true);
select set_config('t.f6',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','f6.png','image/png',10))->>'evidenceId',true);
select set_config('t.f7',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','f7.png','image/png',10))->>'evidenceId',true);
select set_config('t.f8',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','f8.png','image/png',10))->>'evidenceId',true);
select extensions.lives_ok($$select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1',format('x%s.png',g),'image/png',10) from generate_series(1,12) g$$,'L0 setup: 20 files on the inspection are accepted');
select extensions.throws_ok($$select api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','x21.png','image/png',10)$$,'22023','evidence_inspection_full','L1 the 21st file is refused (DB limit)');
reset role;
select extensions.is(private.evidence_max_files(),20,'L2 the DB constant is 20 (Backend and UI must use the same number)');
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence',storage_key,uploaded_by,uploaded_by::text,jsonb_build_object('size','10','mimetype','image/png','eTag','e-'||file_name) from hse.evidence_files where file_name ~ '^f[1-8]\.png$';
select set_config('t.o_'||replace(e.file_name,'.png',''),o.id::text,true) from storage.objects o join hse.evidence_files e on e.storage_key=o.name where e.file_name ~ '^f[1-8]\.png$';
select set_config('t.o1',(select o.id::text from storage.objects o join hse.evidence_files e on e.storage_key=o.name where e.id=current_setting('t.f1')::uuid),true);
select extensions.is((select (not rolbypassrls and not rolsuper and not rolcanlogin and not rolcreaterole and not rolcreatedb and not rolreplication)::text from pg_roles where rolname='sentriq_evidence_worker'),'true','W1 worker role: no bypassrls, no superuser, no login, no create role or db');
select extensions.is((select count(*)::int from pg_auth_members m join pg_roles r on r.oid=m.member where r.rolname='sentriq_evidence_worker'),0,'W2 worker role is a member of no role');
select extensions.is((select (select count(*) from pg_class c where c.relowner=r.oid)+(select count(*) from pg_proc p where p.proowner=r.oid)+(select count(*) from pg_namespace n where n.nspowner=r.oid) from pg_roles r where rolname='sentriq_evidence_worker')::int,0,'W3 worker role owns no table, function or schema');
select extensions.is((select bool_or(has_table_privilege('sentriq_evidence_worker',t,p))::text from (values ('hse.evidence_files'),('hse.evidence_scan_results'),('storage.objects'),('audit.events'),('storage.buckets')) v(t), (values ('select'),('insert'),('update'),('delete')) q(p)),'false','W4 worker role has no select, insert, update or delete on evidence_files, scan results, storage objects, buckets or audit');
select extensions.is((select array(select s from unnest(array['hse','private','storage','audit','iam','core','public','auth']) s where has_schema_privilege('sentriq_evidence_worker',s,'usage') and s<>'public')),array[]::text[],'W5 worker role has usage on no schema except api (public excluded)');
select extensions.is((select has_schema_privilege('sentriq_evidence_worker','api','usage')),true,'W6 worker role has usage on schema api');
select extensions.is((select array(select p.proname::text from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='api' and has_function_privilege('sentriq_evidence_worker',p.oid,'execute') and p.proname not like 'evidence\_worker\_cleanup%' and p.proname not like 'evidence\_worker\_quarantine%' order by 1)),array['evidence_worker_pending_scans','evidence_worker_report_scan'],'W7 the only api functions the worker role can execute (exact list; the 085 cleanup and quarantine functions are checked in the 085 test)');
select extensions.is((select bool_or(has_function_privilege(r,f,'execute'))::text from (values ('anon'),('authenticated'),('service_role')) a(r),(values ('api.evidence_worker_pending_scans(integer)'),('api.evidence_worker_report_scan(uuid,uuid,text,text,bigint,text,uuid,text)')) b(f)),'false','W8 anon, authenticated and service_role cannot execute the worker functions');
select extensions.is((select array(select p.proname::text from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname in ('private','hse','public') and has_function_privilege('sentriq_evidence_worker',p.oid,'execute') and p.proowner<>0 and not exists (select 1 from pg_depend d where d.objid=p.oid and d.deptype='e'))),array[]::text[],'W9 the worker role can execute no function in private, hse or public that is not from an extension');
grant usage on schema extensions to sentriq_evidence_worker; grant execute on all functions in schema extensions to sentriq_evidence_worker; -- test fixture only (rolled back); the W tests above ran before this
grant sentriq_evidence_worker to current_user; -- test fixture only (rolled back): the database user the suite connects as is not a superuser, so the role has to be granted to it before SET ROLE can assume it.
set local role sentriq_evidence_worker;
select extensions.is((select jsonb_array_length(api.evidence_worker_pending_scans(100))),8,'P1 pending scans lists the 8 pending files that have an object (the 12 fillers have no object)');
select extensions.is((select array(select jsonb_object_keys(api.evidence_worker_pending_scans(1)->0) order by 1)),array['createdAt','evidenceId','fileName','mimeType','objectEtag','objectId','sizeBytes','storageKey','tenantId'],'P2 the keys of one entry');
select extensions.throws_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f1')::uuid,'ok','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,'image/png',current_setting('t.o_f1')::uuid,'e-f1.png')$$,'22023','evidence_scan_state_invalid','R1 unknown state refused');
select extensions.throws_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f1')::uuid,'clean','abc',10,'image/png',current_setting('t.o_f1')::uuid,'e-f1.png')$$,'22023','evidence_hash_invalid','R2 bad hash refused');
select extensions.throws_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f1')::uuid,'clean',null,10,'image/png',current_setting('t.o_f1')::uuid,'e-f1.png')$$,'22023','evidence_hash_invalid','R3 clean without a hash refused');
select extensions.throws_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f1')::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',11,'image/png',current_setting('t.o_f1')::uuid,'e-f1.png')$$,'22023','evidence_size_mismatch','R4 clean with another size refused');
select extensions.throws_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f1')::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,'application/pdf',current_setting('t.o_f1')::uuid,'e-f1.png')$$,'22023','evidence_content_mismatch','R5 detected type differs from the declared type refused');
select extensions.throws_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f1')::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,'image/heic',current_setting('t.o_f1')::uuid,'e-f1.png')$$,'22023','evidence_detected_mime_invalid','R6 a detected type outside jpeg, png, pdf refused');
select extensions.throws_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f1')::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,'image/png','00000000-0000-0000-0000-00000000dead'::uuid,'e-f1.png')$$,'22023','evidence_object_changed','R7 another object id refused');
select extensions.throws_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f1')::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,'image/png',current_setting('t.o_f1')::uuid,'zzz')$$,'22023','evidence_object_changed','R8 another etag refused');
select extensions.throws_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a','9a000000-0000-0000-0000-00000000dead','clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,'image/png',current_setting('t.o_f1')::uuid,'e-f1.png')$$,'22023','evidence_not_found','R9 unknown evidence id refused');
select extensions.throws_ok($$select api.evidence_worker_report_scan('9b000000-0000-0000-0000-00000000000b',current_setting('t.f1')::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,'image/png',current_setting('t.o_f1')::uuid,'e-f1.png')$$,'22023','evidence_not_found','R10 right id with another tenant refused');
select extensions.lives_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f1')::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,'image/png',current_setting('t.o_f1')::uuid,'e-f1.png')$$,'R12 clean result for f1 is recorded');
select extensions.lives_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f1')::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,'image/png',current_setting('t.o_f1')::uuid,'e-f1.png')$$,'R13 the same clean result again is accepted');
select extensions.throws_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f1')::uuid,'clean','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',10,'image/png',current_setting('t.o_f1')::uuid,'e-f1.png')$$,'22023','evidence_hash_mismatch','R14 a different hash for f1 is refused');
select extensions.lives_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f2')::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,'image/png',current_setting('t.o_f2')::uuid,'e-f2.png')$$,'R15 clean for f2');
select extensions.lives_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f3')::uuid,'infected',null,null,null,null,null)$$,'R16 infected result for f3');
select extensions.lives_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f4')::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,'image/png',current_setting('t.o_f4')::uuid,'e-f4.png')$$,'R17 clean for f4');
select extensions.lives_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f6')::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,'image/png',current_setting('t.o_f6')::uuid,'e-f6.png')$$,'R18 clean for f6');
select extensions.lives_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f7')::uuid,'type_rejected',null,null,null,null,null)$$,'R19 type_rejected for f7');
select extensions.is((select jsonb_array_length(api.evidence_worker_pending_scans(100))),2,'P3 only f5 and f8 still need a scan');
reset role;
select extensions.is((select count(*)::int from hse.evidence_scan_results where evidence_id=current_setting('t.f1')::uuid),1,'R20 one result row for f1 (the repeat did not add a row)');
select extensions.is((select scanned_by from hse.evidence_scan_results where evidence_id=current_setting('t.f1')::uuid),current_user::text,'R21 scanned_by is the session user');
select extensions.is((select (status||'/'||scan_state) from hse.evidence_files where id=current_setting('t.f3')::uuid),'rejected/infected','R22 infected rejects the record');
select extensions.is((select (status) from hse.evidence_files where id=current_setting('t.f7')::uuid),'rejected','R23 type_rejected rejects the record');
select extensions.is((select count(*)::int from audit.events where action_key='hse.evidence.scan_reported' and record_id=current_setting('t.f3')::uuid),1,'R24 one audit row for the infected report');
update hse.evidence_files set scan_state='clean', scan_sha256='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', scan_detected_mime='image/png' where id=current_setting('t.f5')::uuid;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.f5')::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')$$,'22023','evidence_scan_required','C1 no worker result: confirm refused even when the old scan_state columns say clean');
select extensions.throws_ok($$select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.f2')::uuid,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb')$$,'22023','evidence_hash_mismatch','C2 wrong hash: confirm refused');
select extensions.throws_ok($$select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.f3')::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')$$,'22023','evidence_not_pending','C3 the infected file is rejected: confirm refused');
select extensions.throws_ok($$select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.f7')::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')$$,'22023','evidence_not_pending','C4 the type_rejected file: confirm refused');
select extensions.lives_ok($$select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.f1')::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')$$,'C5 positive control: clean result, right hash, same object: confirmed');
select extensions.is((select status from hse.evidence_files where id=current_setting('t.f1')::uuid),'confirmed','C6 status confirmed');
select extensions.throws_ok($$select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.f1')::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')$$,'22023','evidence_not_pending','C7 confirm twice refused');
reset role; update storage.objects set metadata = metadata || '{"eTag":"swapped"}' where name=(select storage_key from hse.evidence_files where id=current_setting('t.f2')::uuid);
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.f2')::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')$$,'22023','evidence_object_changed','C8 the object was replaced after the scan (etag changed): confirm refused');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c5',true); set local role authenticated;
select extensions.throws_ok($$select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.f4')::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')$$,'42501','insufficient_privilege','C9 another uploader cannot confirm a clean file that is not theirs');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$update hse.evidence_files set status='confirmed' where id=current_setting('t.f6')::uuid$$,'42501',null,'C10 a user cannot set status confirmed by direct update (any message, 42501)');
select extensions.throws_ok($$update hse.evidence_files set scan_state='clean' where id=current_setting('t.f8')::uuid$$,'42501','evidence_report_fields_are_set_by_the_service','C11 a user cannot set scan_state clean');
select extensions.throws_ok($$select count(*) from hse.evidence_scan_results$$,'42501','permission denied for table evidence_scan_results','C12 a user cannot read the results table');
select extensions.throws_ok($$insert into hse.evidence_scan_results(tenant_id,evidence_id,state,sha256,size_bytes,detected_mime,object_id) values('9a000000-0000-0000-0000-00000000000a',current_setting('t.f8')::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,'image/png',current_setting('t.o_f8')::uuid)$$,'42501','permission denied for table evidence_scan_results','C13 a user cannot insert a result');
reset role; set local role service_role;
select extensions.throws_ok($$insert into hse.evidence_scan_results(tenant_id,evidence_id,state,sha256,size_bytes,detected_mime,object_id) values('9a000000-0000-0000-0000-00000000000a',current_setting('t.f8')::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,'image/png',current_setting('t.o_f8')::uuid)$$,'42501','permission denied for schema hse','C14 service_role cannot insert a result either');
reset role; grant usage on schema hse to service_role; grant select, update on hse.evidence_files to service_role; set local role service_role; -- test fixture only: lets the call reach the trigger
select extensions.throws_ok($$update hse.evidence_files set status='confirmed' where id=current_setting('t.f8')::uuid$$,'42501','evidence_confirm_only_through_the_rpc','C15 service_role (with update granted) cannot set status confirmed by direct update');
reset role;
select extensions.throws_ok($$update hse.evidence_scan_results set sha256='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'$$,'42501','evidence_scan_results_are_append_only','C16 results cannot be changed, even by the owner');
select extensions.throws_ok($$delete from hse.evidence_scan_results$$,'42501','evidence_scan_results_are_append_only','C17 results cannot be deleted');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
reset role;
insert into hse.evidence_scan_results(tenant_id,evidence_id,state,sha256,size_bytes,detected_mime,object_id,object_etag) values('9a000000-0000-0000-0000-00000000000a',current_setting('t.f8')::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',11,'image/png',current_setting('t.o_f8')::uuid,'e-f8.png');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$select api.evidence_confirm('9a000000-0000-0000-0000-00000000000a',current_setting('t.f8')::uuid,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')$$,'22023','evidence_content_mismatch','C18 a result row whose size differs from the declared size does not confirm (defense in depth; a worker report can not produce such a row)');
reset role;
select set_config('t.n','x',true);
select extensions.is((select count(*)::int from pg_policies p where p.schemaname='storage' and p.tablename='objects' and p.cmd in ('UPDATE','DELETE','ALL') and ('authenticated'=any(p.roles) or 'anon'=any(p.roles) or 'public'=any(p.roles)) and (p.qual ilike '%sentriq-hse-evidence%' or p.with_check ilike '%sentriq-hse-evidence%') and (coalesce(p.qual,'')||coalesce(p.with_check,'') !~ 'private\.(is_evidence_worker|worker_may_move_object|worker_may_delete_object)\(' or coalesce(p.qual,'')||coalesce(p.with_check,'') ~ '\yOR\y')),0,'T1 (086/089 worker-gated policies excluded) no update, delete or all policy for users on the evidence bucket (an object cannot be replaced or removed by a user)');
select extensions.is((select count(*)::int from pg_policies p where p.schemaname='storage' and p.tablename='objects' and p.policyname='sentriq_evidence_upload' and p.cmd='INSERT'),1,'T2 control: the insert policy exists');
select extensions.is((select count(*)::int from pg_policies p where p.schemaname='storage' and p.tablename='objects' and p.policyname like 'sentriq_evidence%' and 'sentriq_evidence_worker'=any(p.roles::text[])),0,'T3 no storage policy names the worker role (it reaches Storage only with its own storage credential, not through the database)');
select extensions.is((select bool_or(has_function_privilege('service_role',f,'execute'))::text from (values ('api.evidence_report_scan(uuid,uuid,text,text,text)'),('api.evidence_cleanup_expired()')) b(f)),'false','T4 service_role lost the two legacy 068 functions (retired in 084)');
select extensions.is((select i.indisunique::text from pg_index i join pg_class c on c.oid=i.indexrelid where c.relname='evidence_files_storage_key_uidx'),'true','T5 storage_key has a unique index over the whole table');
set local session_replication_role = replica;
select extensions.throws_ok($$insert into hse.evidence_files(id,tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,status,uploaded_by) select gen_random_uuid(),'9b000000-0000-0000-0000-00000000000b',site_id,linked_record_type,linked_record_id,storage_key,'dup.png','image/png',10,'pending',uploaded_by from hse.evidence_files where id=current_setting('t.f1')::uuid$$,'23505','duplicate key value violates unique constraint "evidence_files_storage_key_uidx"','T6 the same storage_key under another tenant is refused (triggers and FKs off, so only the index speaks)');
set local session_replication_role = origin;
create role zz_other_role nologin bypassrls;
grant zz_other_role to current_user; -- test fixture only (rolled back): the database user the suite connects as is not a superuser, so the role has to be granted to it before SET ROLE can assume it
grant usage on schema extensions to zz_other_role; grant execute on all functions in schema extensions to zz_other_role; grant usage on schema hse to zz_other_role; grant select, update on hse.evidence_files to zz_other_role;
set local role zz_other_role;
select extensions.throws_ok($$update hse.evidence_files set status='confirmed' where id=current_setting('t.f8')::uuid$$,'42501','evidence_confirm_only_through_the_rpc','T7 any other role (here a made-up one) is refused: the guard is an allow-list, not a list of role names');
reset role;
select extensions.is((select array(select n.nspname||'.'||p.proname from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname not in ('pg_catalog','information_schema','extensions') and p.prosrc ~* 'update\s+hse\.evidence_files[^;]*status\s*=\s*''confirmed''' order by 1)),array['api.evidence_confirm'],'T8 the only function body that updates hse.evidence_files to status confirmed is api.evidence_confirm (scan of every function outside pg_catalog, information_schema, extensions)');
select extensions.is((select array(select n.nspname||'.'||p.proname from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname not in ('pg_catalog','information_schema','extensions') and p.prosrc ~* 'insert\s+into\s+hse\.evidence_files' order by 1)),array['api.evidence_create_intent'],'T9 the only function body that inserts into hse.evidence_files is api.evidence_create_intent (rows start pending; the intake trigger forces the report fields)');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.is((api.evidence_get_status('9a000000-0000-0000-0000-00000000000a',current_setting('t.f5')::uuid)),('{"id": "'||current_setting('t.f5')||'", "status": "pending", "scanState": "not_scanned", "fileName": "f5.png", "sizeBytes": 10}')::jsonb,'N1 no scan result yet: not_scanned, with id, file name and size');
select extensions.is((api.evidence_get_status('9a000000-0000-0000-0000-00000000000a',current_setting('t.f2')::uuid))->>'scanState','clean','N2 clean result: clean');
select extensions.is((api.evidence_get_status('9a000000-0000-0000-0000-00000000000a',current_setting('t.f3')::uuid)),('{"id": "'||current_setting('t.f3')||'", "status": "rejected", "scanState": "rejected", "fileName": "f3.png", "sizeBytes": 10}')::jsonb,'N3 infected shows as rejected (no virus detail for the user)');
select extensions.is((api.evidence_get_status('9a000000-0000-0000-0000-00000000000a',current_setting('t.f7')::uuid))->>'scanState','rejected','N4 wrong type shows as rejected too');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c3',true); set local role authenticated;
select extensions.throws_ok($$select api.evidence_get_status('9a000000-0000-0000-0000-00000000000a',current_setting('t.f8')::uuid)$$,'22023','evidence_not_found','N5 not the uploader (a reader): evidence_not_found');
reset role; set local role anon;
select extensions.throws_ok($$select api.evidence_get_status('9a000000-0000-0000-0000-00000000000a',current_setting('t.f8')::uuid)$$,'42501','permission denied for function evidence_get_status','N6 anon refused');
reset role;
select extensions.is((select rolconnlimit::text||'/'||array_to_string(rolconfig,',') from pg_roles where rolname='sentriq_evidence_worker'),'3/statement_timeout=30s,lock_timeout=5s,idle_in_transaction_session_timeout=30s','N7 worker role limits: 3 connections and timeouts');
-- ===== v4: storage read policy for users, and a late infected result on a rejected row =====
reset role; grant select on storage.objects to authenticated; -- test fixture only: the local stub has no grant (real Supabase does); rows are then filtered by row level security (rolled back)
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.is((select count(*)::int from storage.objects where name=(select storage_key from hse.evidence_files where id=current_setting('t.f5')::uuid) and bucket_id='sentriq-hse-evidence'),0,'S1 (changed by 202612050001, P2-01): the uploader can no longer read the object of their own pending file; the positive control for the policy is storage_evidence_policies E28');
select extensions.is((select count(*)::int from storage.objects where bucket_id='sentriq-hse-evidence' and name=(select storage_key from hse.evidence_files where id=current_setting('t.f3')::uuid)),0,'S2 the uploader cannot read the object of their own infected (rejected) file');
select extensions.is((select count(*)::int from storage.objects where bucket_id='sentriq-hse-evidence' and name=(select storage_key from hse.evidence_files where id=current_setting('t.f7')::uuid)),0,'S3 the uploader cannot read the object of their own wrong-type (rejected) file');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c3',true); set local role authenticated;
select extensions.is((select count(*)::int from storage.objects where bucket_id='sentriq-hse-evidence' and name=(select storage_key from hse.evidence_files where id=current_setting('t.f1')::uuid)),1,'S4 positive control: a reader reads the object of a confirmed file');
reset role;
set local role sentriq_evidence_worker;
select extensions.lives_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f7')::uuid,'infected')$$,'L1 a late infected result on a rejected row (type_rejected earlier) is accepted');
select extensions.throws_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.f3')::uuid,'clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,'image/png',current_setting('t.o_f3')::uuid,'e-f3.png')$$,'22023','evidence_not_pending','L2 a clean result on a rejected row is still refused');
set local role sentriq_evidence_worker;
select extensions.ok((select bool_and((x->>'createdAt') is not null) and count(*) > 0 from jsonb_array_elements(api.evidence_worker_pending_scans(100)) x),'A1 every pending scan item has createdAt (backlog alert)');
reset role;
select extensions.is((select count(*)::int from hse.evidence_scan_results where evidence_id=current_setting('t.f7')::uuid and state='infected'),1,'L3 the late infected result is recorded and the row stays rejected');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c5',true); set local role authenticated;
select extensions.throws_ok($$select api.evidence_get_status('9a000000-0000-0000-0000-00000000000a',current_setting('t.f2')::uuid)$$,'22023','evidence_not_found','N8 another uploader of the same tenant (upload permission) asks for f2: evidence_not_found');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$select api.evidence_get_status('9b000000-0000-0000-0000-00000000000b',current_setting('t.f2')::uuid)$$,'22023','evidence_not_found','N9 the right id with another tenant id: evidence_not_found');
reset role;
select * from extensions.finish();
rollback;

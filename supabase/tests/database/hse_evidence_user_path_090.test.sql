-- 090 DRAFT test 2 (HSE M05): the real user path (role authenticated) for api.evidence_usage, api.evidence_create_intent and api.evidence_confirm,
-- and the guard on the new columns. Needs 084, 085, 089, 090. Storage is the local stub (object rows are fixtures). Rolled back at the end.
begin;
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
grant select, insert, update, delete on storage.objects to authenticated, anon; -- test fixture only (the local stub has no grant)
create function public.zz_rows(q text) returns int language plpgsql as $f$ declare n int; begin execute q; get diagnostics n = row_count; return n; end $f$;
grant execute on function public.zz_rows(text) to authenticated;
select extensions.plan(19);
insert into auth.users(id,aud,role,email,encrypted_password,email_confirmed_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at) values
 ('00000000-0000-0000-0000-0000000091d1','authenticated','authenticated','s91@example.test','',now(),'{}','{}',now(),now()),
 ('00000000-0000-0000-0000-0000000091d2','authenticated','authenticated','e91@example.test','',now(),'{}','{}',now(),now());
insert into core.tenants(id,name,created_by) values ('91c00000-0000-0000-0000-00000000000c','U91 T','00000000-0000-0000-0000-0000000091d1');
insert into core.sites(id,tenant_id,name,code) values ('91c30000-0000-0000-0000-0000000000a1','91c00000-0000-0000-0000-00000000000c','S','U9');
insert into iam.memberships(id,tenant_id,user_id,member_role,email,status) values
 ('91c20000-0000-0000-0000-000000000001','91c00000-0000-0000-0000-00000000000c','00000000-0000-0000-0000-0000000091d1','company_superadmin','s91@example.test','active'),
 ('91c20000-0000-0000-0000-000000000002','91c00000-0000-0000-0000-00000000000c','00000000-0000-0000-0000-0000000091d2','employee','e91@example.test','active');
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment) values ('91c00000-0000-0000-0000-00000000000c','hse',now()-interval '1 day',now()+interval '30 days','00000000-0000-0000-0000-0000000091d1','fixture','complimentary');
set local session_replication_role = replica;
insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,status,current_stage,submitted_at)
select ('91a0000' || n || '-0000-0000-0000-000000000001')::uuid,'91c00000-0000-0000-0000-00000000000c','91c30000-0000-0000-0000-0000000000a1','91b00000-0000-0000-0000-000000000001','91b00000-0000-0000-0000-000000000002','Insp '||n,'91c20000-0000-0000-0000-000000000001','submitted','reviewer_1',now() from generate_series(1,2) n;
insert into hse.findings(id,tenant_id,site_id,inspection_id,title,created_by)
select ('91f0000' || n || '-0000-0000-0000-000000000001')::uuid,'91c00000-0000-0000-0000-00000000000c','91c30000-0000-0000-0000-0000000000a1',('91a0000' || n || '-0000-0000-0000-000000000001')::uuid,'F'||n,'00000000-0000-0000-0000-0000000091d1' from generate_series(1,2) n;
insert into hse.corrective_actions(id,tenant_id,site_id,finding_id,inspection_id,title,owner_membership_id,created_by)
select ('91e0000' || n || '-0000-0000-0000-000000000001')::uuid,'91c00000-0000-0000-0000-00000000000c','91c30000-0000-0000-0000-0000000000a1',('91f0000' || n || '-0000-0000-0000-000000000001')::uuid,('91a0000' || n || '-0000-0000-0000-000000000001')::uuid,'A'||n,'91c20000-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000091d1' from generate_series(1,2) n;
insert into hse.follow_ups(id,tenant_id,action_id,title,owner_membership_id,due_at)
select ('9110000' || n || '-0000-0000-0000-000000000001')::uuid,'91c00000-0000-0000-0000-00000000000c',('91e0000' || n || '-0000-0000-0000-000000000001')::uuid,'U'||n,'91c20000-0000-0000-0000-000000000001',now() + interval '5 days' from generate_series(1,2) n;
set local session_replication_role = origin;
create function public.zz_as(p_user text) returns void language sql as $f$ select set_config('request.jwt.claim.sub', p_user, true), set_config('request.jwt.claims', '', true) $f$;
-- fixture rows created as the owner role (trigger runs): c1 clean-scanned, c2 clean-scanned but idle 25 h, c3 created 30 h ago but active 1 h ago, c4 pending for the denied user test
insert into hse.evidence_files(id,tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,uploaded_by) values
 ('91d00001-0000-0000-0000-000000000001','91c00000-0000-0000-0000-00000000000c','91c30000-0000-0000-0000-0000000000a1','inspection','91a00001-0000-0000-0000-000000000001','k91/c1','c1.png','image/png',1000,'00000000-0000-0000-0000-0000000091d1'),
 ('91d00002-0000-0000-0000-000000000001','91c00000-0000-0000-0000-00000000000c','91c30000-0000-0000-0000-0000000000a1','follow_up','91100001-0000-0000-0000-000000000001','k91/c2','c2.png','image/png',2000,'00000000-0000-0000-0000-0000000091d1'),
 ('91d00003-0000-0000-0000-000000000001','91c00000-0000-0000-0000-00000000000c','91c30000-0000-0000-0000-0000000000a1','action','91e00001-0000-0000-0000-000000000001','k91/c3','c3.png','image/png',3000,'00000000-0000-0000-0000-0000000091d1'),
 ('91d00004-0000-0000-0000-000000000001','91c00000-0000-0000-0000-00000000000c','91c30000-0000-0000-0000-0000000000a1','finding','91f00001-0000-0000-0000-000000000001','k91/c4','c4.png','image/png',4000,'00000000-0000-0000-0000-0000000091d1');
insert into storage.objects(id,bucket_id,name,owner,owner_id,metadata) select ('91900000-0000-0000-0000-00000000000' || right(e.storage_key,1))::uuid,'sentriq-hse-evidence',e.storage_key,'00000000-0000-0000-0000-0000000091d1','00000000-0000-0000-0000-0000000091d1',jsonb_build_object('size',e.size_bytes,'mimetype','image/png','eTag','etag'||right(e.storage_key,1)) from hse.evidence_files e where e.storage_key in ('k91/c1','k91/c2','k91/c3');
insert into hse.evidence_scan_results(tenant_id,evidence_id,state,sha256,size_bytes,detected_mime,object_id,object_etag,scanned_at)
 select e.tenant_id,e.id,'clean',repeat(right(e.storage_key,1),64),e.size_bytes,'image/png',('91900000-0000-0000-0000-00000000000' || right(e.storage_key,1))::uuid,'etag'||right(e.storage_key,1),now() from hse.evidence_files e where e.storage_key in ('k91/c1','k91/c2','k91/c3');
update hse.evidence_files set last_upload_activity_at = now() - interval '25 hours' where storage_key = 'k91/c2';
update hse.evidence_files set created_at = now() - interval '30 hours', last_upload_activity_at = now() - interval '1 hour' where storage_key = 'k91/c3';
-- usage (real user path)
select public.zz_as('00000000-0000-0000-0000-0000000091d1'); set local role authenticated;
select extensions.is((api.evidence_usage('91c00000-0000-0000-0000-00000000000c','inspection','91a00001-0000-0000-0000-000000000001') - 'inspectionId')::text,'{"bytes": 8000, "count": 3, "maxBytes": 104857600, "maxFiles": 20}','U1 usage for inspection 1: c1 + c3 + c4 count (3 files, 8000 bytes: inspection, action and finding evidence); c2 is idle 25 h and does not count; limits 20 and 104,857,600');
select extensions.is(api.evidence_usage('91c00000-0000-0000-0000-00000000000c','follow_up','91100001-0000-0000-0000-000000000001') ->> 'inspectionId','91a00001-0000-0000-0000-000000000001','U2 usage by a follow-up link answers for the inspection of its action');
select extensions.is((api.evidence_usage('91c00000-0000-0000-0000-00000000000c','action','91e00001-0000-0000-0000-000000000001') ->> 'count')::int,3,'U3 the same count from the action link');
select extensions.is((api.evidence_usage('91c00000-0000-0000-0000-00000000000c','inspection','91a00002-0000-0000-0000-000000000001') ->> 'count')::int,0,'U4 positive control: another inspection counts 0');
select extensions.throws_ok($$select api.evidence_usage('91c00000-0000-0000-0000-00000000000c','inspection','91a00009-0000-0000-0000-000000000001')$$,'42501','insufficient_privilege','U5 an unknown record answers 42501');
reset role; select public.zz_as('00000000-0000-0000-0000-0000000091d2'); set local role authenticated;
select extensions.throws_ok($$select api.evidence_usage('91c00000-0000-0000-0000-00000000000c','inspection','91a00001-0000-0000-0000-000000000001')$$,'42501','insufficient_privilege','U6 a member without the grant is refused');
-- create intent through the real path: quota inspection comes from the server
reset role; select public.zz_as('00000000-0000-0000-0000-0000000091d1'); set local role authenticated;
select extensions.lives_ok($$select api.evidence_create_intent('91c00000-0000-0000-0000-00000000000c','follow_up','91100002-0000-0000-0000-000000000001','n1.png','image/png',500)$$,'I1 create intent on a follow-up works for the granted user');
select extensions.is((select e.quota_inspection_id::text || '/' || coalesce(e.inspection_id::text,'null') from hse.evidence_files e where e.file_name = 'n1.png'),'91a00002-0000-0000-0000-000000000001/null','I2 the new follow-up row counts against the inspection 2 and has no inspection_id');
select extensions.lives_ok($$insert into hse.evidence_files(tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,uploaded_by,quota_inspection_id,inspection_id,last_upload_activity_at,rejected_at) values ('91c00000-0000-0000-0000-00000000000c','91c30000-0000-0000-0000-0000000000a1','inspection','91a00002-0000-0000-0000-000000000001','k91/n2','n2.png','image/png',500,'00000000-0000-0000-0000-0000000091d1','91a00001-0000-0000-0000-000000000001','91a00001-0000-0000-0000-000000000001',now() - interval '5 days',now())$$,'I3 a direct insert by the user with forged quota, inspection, activity and rejected values is accepted but rewritten');
select extensions.is((select e.quota_inspection_id::text || '/' || e.inspection_id::text || '/' || (e.last_upload_activity_at > now() - interval '1 minute')::text || '/' || coalesce(e.rejected_at::text,'null') from hse.evidence_files e where e.file_name = 'n2.png'),'91a00002-0000-0000-0000-000000000001/91a00002-0000-0000-0000-000000000001/true/null','I4 the server overwrote all four forged values');
-- the guard: authenticated cannot change the new columns (positive control first: same user, same row, an allowed update)
select extensions.is(public.zz_rows($q$update hse.evidence_files set file_name = file_name where storage_key = 'k91/n2'$q$),1,'G0 positive control: the user can update its own pending row');
select extensions.throws_ok($$update hse.evidence_files set rejected_at = now() where storage_key = 'k91/n2'$$,'42501','evidence_report_fields_are_set_by_the_service','G1 the user cannot write rejected_at');
select extensions.throws_ok($$update hse.evidence_files set last_upload_activity_at = now() + interval '10 days' where storage_key = 'k91/n2'$$,'42501','evidence_report_fields_are_set_by_the_service','G2 the user cannot write last_upload_activity_at');
select extensions.throws_ok($$update hse.evidence_files set quota_inspection_id = '91a00001-0000-0000-0000-000000000001' where storage_key = 'k91/n2'$$,'42501','evidence_report_fields_are_set_by_the_service','G3 the user cannot write quota_inspection_id');
-- confirm (real user path)
select extensions.lives_ok($$select api.evidence_confirm('91c00000-0000-0000-0000-00000000000c','91d00001-0000-0000-0000-000000000001',repeat('1',64))$$,'F1 confirm of a clean-scanned pending file works for its uploader');
select extensions.is((select status from hse.evidence_files where id='91d00001-0000-0000-0000-000000000001'),'confirmed','F2 the row is confirmed');
select extensions.throws_ok($$select api.evidence_confirm('91c00000-0000-0000-0000-00000000000c','91d00002-0000-0000-0000-000000000001',repeat('2',64))$$,'22023','evidence_pending_expired','F3 a file idle for 25 h cannot be confirmed (the clock is the last activity)');
select extensions.lives_ok($$select api.evidence_confirm('91c00000-0000-0000-0000-00000000000c','91d00003-0000-0000-0000-000000000001',repeat('3',64))$$,'F4 a file created 30 h ago but active 1 h ago can be confirmed (created_at no longer decides)');
reset role; select public.zz_as('00000000-0000-0000-0000-0000000091d2'); set local role authenticated;
select extensions.throws_ok($$select api.evidence_confirm('91c00000-0000-0000-0000-00000000000c','91d00004-0000-0000-0000-000000000001',repeat('4',64))$$,'42501','insufficient_privilege','F5 another user cannot confirm');
select * from extensions.finish();
rollback;

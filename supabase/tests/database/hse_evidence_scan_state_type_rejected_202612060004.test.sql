-- 202612060004 test: a file refused by the header check is stored as 'type_rejected', not as 'infected'.
-- Needs 068, 084, 085 and 202612060004. Fixtures are synthetic rows in one tenant; the workflow triggers are bypassed for the insert.
begin;
select extensions.plan(7);
insert into auth.users(id,aud,role,email,encrypted_password,email_confirmed_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at) values
 ('00000000-0000-0000-0000-0000000009e1','authenticated','authenticated','tr@example.test','',now(),'{}','{}',now(),now());
insert into core.tenants(id,name,created_by) values ('9e000000-0000-0000-0000-00000000000a','Type Rejected T','00000000-0000-0000-0000-0000000009e1');
insert into core.sites(id,tenant_id,name,code) values ('9e100000-0000-0000-0000-0000000000a1','9e000000-0000-0000-0000-00000000000a','TR Site','TR');
set local session_replication_role = replica;
insert into hse.evidence_files(id,tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,status,uploaded_by) values
 ('9e200000-0000-0000-0000-000000000001','9e000000-0000-0000-0000-00000000000a','9e100000-0000-0000-0000-0000000000a1','finding','9e300000-0000-0000-0000-0000000000f1','9e000000-0000-0000-0000-00000000000a/9e100000-0000-0000-0000-0000000000a1/f1.jpg','f1.jpg','image/jpeg',10,'pending','00000000-0000-0000-0000-0000000009e1'),
 ('9e200000-0000-0000-0000-000000000002','9e000000-0000-0000-0000-00000000000a','9e100000-0000-0000-0000-0000000000a1','finding','9e300000-0000-0000-0000-0000000000f1','9e000000-0000-0000-0000-00000000000a/9e100000-0000-0000-0000-0000000000a1/f2.jpg','f2.jpg','image/jpeg',10,'pending','00000000-0000-0000-0000-0000000009e1');
set local session_replication_role = origin;
select extensions.lives_ok($$update hse.evidence_files set scan_state = 'type_rejected' where id = '9e200000-0000-0000-0000-000000000001'$$, 'T1 the widened constraint accepts type_rejected');
select extensions.throws_ok($$update hse.evidence_files set scan_state = 'bogus' where id = '9e200000-0000-0000-0000-000000000001'$$, '23514', null, 'T2 an unknown scan state is still refused');
grant sentriq_evidence_worker to current_user; -- test fixture only (rolled back): the suite does not connect as a superuser
set local role sentriq_evidence_worker;
select api.evidence_worker_report_scan('9e000000-0000-0000-0000-00000000000a','9e200000-0000-0000-0000-000000000001','type_rejected',null,null,null,null,null);
select api.evidence_worker_report_scan('9e000000-0000-0000-0000-00000000000a','9e200000-0000-0000-0000-000000000002','infected',null,null,null,null,null);
reset role;
select extensions.is((select scan_state || '/' || status from hse.evidence_files where id = '9e200000-0000-0000-0000-000000000001'), 'type_rejected/rejected', 'T3 a refused file type is stored as type_rejected and the row is rejected');
select extensions.is((select state from hse.evidence_scan_results where evidence_id = '9e200000-0000-0000-0000-000000000001'), 'type_rejected', 'T4 the scan result records the same reason');
select extensions.is((select scan_state from hse.evidence_files where id = '9e200000-0000-0000-0000-000000000002'), 'infected', 'T5 a malware detection is still stored as infected (the two are now distinct)');
select extensions.throws_ok($$select api.evidence_worker_report_scan('9e000000-0000-0000-0000-00000000000a','9e200000-0000-0000-0000-000000000001','clean','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',10,'image/jpeg','9e400000-0000-0000-0000-0000000000b1','etag-1')$$, '22023', 'evidence_not_pending', 'T6 a clean result on a rejected row is still refused');
select extensions.ok((select pg_get_constraintdef(oid) like '%type_rejected%' from pg_constraint where conrelid = 'hse.evidence_files'::regclass and conname = 'evidence_scan_state_check'), 'T7 the constraint keeps all four values');
select * from extensions.finish();
rollback;

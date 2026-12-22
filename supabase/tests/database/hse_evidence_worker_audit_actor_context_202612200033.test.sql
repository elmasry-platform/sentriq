-- 202612200033 test: automated worker actions carry a first-class system-worker actor kind, the initiating user and the
-- request correlation. Needs 084, 085, 202612200032 and 202612200033. Fixtures are synthetic rows in one tenant; the
-- evidence insert bypasses the workflow triggers.
begin;
select extensions.plan(11);
insert into auth.users(id,aud,role,email,encrypted_password,email_confirmed_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at) values
 ('00000000-0000-0000-0000-0000000009f1','authenticated','authenticated','aw@example.test','',now(),'{}','{}',now(),now());
insert into core.tenants(id,name,created_by) values ('9f000000-0000-0000-0000-00000000000a','Audit Worker T','00000000-0000-0000-0000-0000000009f1');
insert into core.sites(id,tenant_id,name,code) values ('9f100000-0000-0000-0000-0000000000a1','9f000000-0000-0000-0000-00000000000a','AW Site','AW');
set local session_replication_role = replica;
insert into hse.evidence_files(id,tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,status,uploaded_by,client_request_id) values
 ('9f200000-0000-0000-0000-000000000001','9f000000-0000-0000-0000-00000000000a','9f100000-0000-0000-0000-0000000000a1','finding','9f300000-0000-0000-0000-0000000000f1','9f000000-0000-0000-0000-00000000000a/9f100000-0000-0000-0000-0000000000a1/aw.jpg','aw.jpg','image/jpeg',10,'pending','00000000-0000-0000-0000-0000000009f1','9f400000-0000-0000-0000-0000000000c1');
set local session_replication_role = origin;

select extensions.is((select count(*)::int from information_schema.columns where table_schema='audit' and table_name='events' and column_name in ('actor_kind','initiator_user_id')),2,'A1 actor_kind and initiator_user_id exist on audit.events');
select extensions.is((select column_default::text from information_schema.columns where table_schema='audit' and table_name='events' and column_name='actor_kind'),'''user''::text','A2 the default actor kind is user, so existing callers keep working');

-- The worker path: a real call through the granted role, not a direct insert.
grant sentriq_evidence_worker to current_user; -- test fixture only (rolled back)
set local role sentriq_evidence_worker;
select api.evidence_worker_report_scan('9f000000-0000-0000-0000-00000000000a','9f200000-0000-0000-0000-000000000001','type_rejected',null,null,null,null,null);
reset role;

select extensions.is((select actor_kind from audit.events where record_id='9f200000-0000-0000-0000-000000000001' and action_key='hse.evidence.scan_reported'),'system_worker','A3 the automated action is recorded as system_worker');
select extensions.is((select actor_user_id is null from audit.events where record_id='9f200000-0000-0000-0000-000000000001' and action_key='hse.evidence.scan_reported'),true,'A4 no human actor is attributed to an automated action');
select extensions.is((select initiator_user_id from audit.events where record_id='9f200000-0000-0000-0000-000000000001' and action_key='hse.evidence.scan_reported'),'00000000-0000-0000-0000-0000000009f1'::uuid,'A5 the initiating uploader is retained');
select extensions.is((select request_id from audit.events where record_id='9f200000-0000-0000-0000-000000000001' and action_key='hse.evidence.scan_reported'),'9f400000-0000-0000-0000-0000000000c1','A6 the client request id is retained as the correlation');

insert into audit.events(tenant_id, actor_user_id, action_key, record_type, record_id) values
 ('9f000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009f1','test.user_action','hse.evidence_files','9f200000-0000-0000-0000-000000000001');
select extensions.is((select actor_kind from audit.events where action_key='test.user_action'),'user','A7 a human action keeps actor_kind user');
select extensions.throws_ok($$insert into audit.events(tenant_id, actor_kind, action_key, record_type) values ('9f000000-0000-0000-0000-00000000000a','bogus','test.bogus','hse.evidence_files')$$,'23514',null,'A8 an unknown actor kind is refused');
select extensions.throws_ok($$insert into audit.events(tenant_id, actor_user_id, actor_kind, action_key, record_type) values ('9f000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009f1','system_worker','test.mixed','hse.evidence_files')$$,'23514',null,'A9 a system_worker row cannot carry a human actor');
select extensions.throws_ok($$update audit.events set summary='{}'::jsonb where action_key='hse.evidence.scan_reported'$$,'42501',null,'A10 audit rows stay append-only after the new columns');
select extensions.is((select count(*)::int from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='api' and p.proname in ('evidence_worker_report_scan','evidence_worker_quarantine_done','evidence_worker_cleanup','evidence_worker_cleanup_done') and pg_get_functiondef(p.oid) like '%''system_worker''%'),4,'A11 all four worker functions record the system-worker actor kind');
select * from extensions.finish();
rollback;

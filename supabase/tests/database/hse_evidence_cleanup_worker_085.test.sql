-- 085 DRAFT test: cleanup worker path. Needs 068, 084, 085.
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
select set_config('storage.allow_delete_query','true',true); -- test fixture only (rolled back): the Supabase storage image bans every direct delete with a statement level trigger, even when row level security would delete no row. These tests check the row level security rule, so the flag the Storage API sets lets the delete reach it.
select extensions.plan(70);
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
select set_config('t.g1',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','g1.png','image/png',10))->>'evidenceId',true);
select set_config('t.g2',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','g2.png','image/png',10))->>'evidenceId',true);
select set_config('t.g3',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','g3.png','image/png',10))->>'evidenceId',true);
select set_config('t.g4',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','g4.png','image/png',10))->>'evidenceId',true);
select set_config('t.g5',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','g5.png','image/png',10))->>'evidenceId',true);
select set_config('t.g6',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','g6.png','image/png',10))->>'evidenceId',true);
select set_config('t.g8',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','g8.png','image/png',10))->>'evidenceId',true);
select set_config('t.g7',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','g7.png','image/png',10))->>'evidenceId',true);
select api.evidence_discard('9a000000-0000-0000-0000-00000000000a',current_setting('t.g5')::uuid);
reset role;
update hse.evidence_files set status='confirmed', confirmed_at=now() where id in (current_setting('t.g1')::uuid,current_setting('t.g2')::uuid,current_setting('t.g7')::uuid);
update hse.evidence_files set superseded_by=current_setting('t.g1')::uuid where id=current_setting('t.g2')::uuid;
update hse.evidence_files set status='rejected' where id in (current_setting('t.g6')::uuid,current_setting('t.g7')::uuid);
update hse.evidence_files set created_at=now()-interval '2 days', last_upload_activity_at=now()-interval '2 days' where id=current_setting('t.g4')::uuid;
update hse.evidence_files set created_at=now()-interval '10 days', last_upload_activity_at=now()-interval '10 days' where id=current_setting('t.g8')::uuid;
update hse.evidence_files set created_at=now()-interval '10 days', last_upload_activity_at=now()-interval '10 days', rejected_at=case when status='rejected' then now()-interval '10 days' else rejected_at end where id in (current_setting('t.g6')::uuid,current_setting('t.g7')::uuid,current_setting('t.g2')::uuid);
select set_config('t.aud',(select count(*) from audit.events)::text,true), set_config('t.rows',(select count(*) from hse.evidence_files)::text,true);
grant usage on schema extensions to sentriq_evidence_worker; grant execute on all functions in schema extensions to sentriq_evidence_worker; -- test fixture only (rolled back)
grant sentriq_evidence_worker to current_user; -- test fixture only (rolled back): the database user the suite connects as is not a superuser, so the role has to be granted to it before SET ROLE can assume it.
set local role sentriq_evidence_worker;
select extensions.is((api.evidence_worker_cleanup())->>'dryRun','true','D1 dry run is the default');
reset role;
select set_config('t.k6',(select storage_key from hse.evidence_files where id=current_setting('t.g6')::uuid),true);
set local role sentriq_evidence_worker;
select extensions.is((api.evidence_worker_cleanup(true))->>'expiredRejected','2','D2 dry run counts two expired pending files (g4, g8)');
select extensions.is((api.evidence_worker_cleanup(true))->'storageKeys',to_jsonb(array[current_setting('t.k6')]),'D3 dry run lists only the key of g6');
reset role;
select extensions.is((select count(*)::int from audit.events)::text,current_setting('t.aud'),'D4 dry run wrote no audit row');
select extensions.is((select status from hse.evidence_files where id=current_setting('t.g4')::uuid),'pending','D5 dry run did not reject g4');
select extensions.is((select count(*)::int from hse.evidence_cleanup_log),0,'D6 dry run wrote no log row');
select set_config('t.k8',(select storage_key from hse.evidence_files where id=current_setting('t.g8')::uuid),true);
set local role sentriq_evidence_worker;
select extensions.throws_ok($$select api.evidence_worker_cleanup_done(array[current_setting('t.g8')::uuid])$$,'22023','evidence_cleanup_not_allowed','X-g8 cleanup_done refuses a pending file even when it is 10 days old (it must be rejected first)');
reset role;
set local role sentriq_evidence_worker;
select extensions.is((api.evidence_worker_cleanup(false))->>'expiredRejected','2','K1 real run: two expired pending files rejected (g4, g8)');
select extensions.is((api.evidence_worker_cleanup(false))->>'expiredRejected','0','K2 second run: nothing left to reject');
reset role;
select extensions.is((select status from hse.evidence_files where id=current_setting('t.g4')::uuid),'rejected','K3 g4 is rejected');
select extensions.is((select array_agg(status order by file_name)::text from hse.evidence_files where id in (current_setting('t.g1')::uuid,current_setting('t.g2')::uuid,current_setting('t.g3')::uuid) ),'{confirmed,confirmed,pending}','K4 the confirmed, the superseded and the fresh pending (linked) file are untouched');
select extensions.is((select count(*)::int from audit.events where action_key='hse.evidence.expired' and record_id=current_setting('t.g4')::uuid),1,'K5 one audit row for g4');
select extensions.is((select count(*)::int from hse.evidence_files)::text,current_setting('t.rows'),'K6 no row was deleted (no cascade)');
set local role sentriq_evidence_worker;
select extensions.throws_ok($$select api.evidence_worker_cleanup_done(array[current_setting('t.g1')::uuid])$$,'22023','evidence_cleanup_not_allowed','X-g1 cleanup_done refuses a confirmed file');
select extensions.throws_ok($$select api.evidence_worker_cleanup_done(array[current_setting('t.g2')::uuid])$$,'22023','evidence_cleanup_not_allowed','X-g2 cleanup_done refuses a superseded file');
select extensions.throws_ok($$select api.evidence_worker_cleanup_done(array[current_setting('t.g3')::uuid])$$,'22023','evidence_cleanup_not_allowed','X-g3 cleanup_done refuses a pending file that is linked and not expired');
select extensions.throws_ok($$select api.evidence_worker_cleanup_done(array[current_setting('t.g5')::uuid])$$,'22023','evidence_cleanup_not_allowed','X-g5 cleanup_done refuses a rejected file younger than TTL plus 7 days');
select extensions.throws_ok($$select api.evidence_worker_cleanup_done(array[current_setting('t.g7')::uuid])$$,'22023','evidence_cleanup_not_allowed','X-g7 cleanup_done refuses a file that was confirmed and later rejected');
select extensions.throws_ok($$select api.evidence_worker_cleanup_done(array[current_setting('t.g4')::uuid])$$,'22023','evidence_cleanup_not_allowed','X-g4 cleanup_done refuses a file rejected just now (inside the 7 days)');
select extensions.throws_ok($$select api.evidence_worker_cleanup_done(array[current_setting('t.g6')::uuid,current_setting('t.g1')::uuid])$$,'22023','evidence_cleanup_not_allowed','X1 one bad id fails the whole call');
select extensions.throws_ok($$select api.evidence_worker_cleanup_done(array['9a000000-0000-0000-0000-00000000dead'::uuid])$$,'22023','evidence_cleanup_not_allowed','X2 unknown id refused');
reset role;
select extensions.is((select count(*)::int from hse.evidence_cleanup_log where action='storage_deleted'),0,'X3 the failed calls left no deleted log row (all or nothing)');
set local role sentriq_evidence_worker;
select extensions.is(api.evidence_worker_cleanup_done(array[current_setting('t.g6')::uuid]),1,'Y1 positive control: the listed g6 is accepted');
select extensions.throws_ok($$select api.evidence_worker_cleanup_done(array[current_setting('t.g6')::uuid])$$,'22023','evidence_cleanup_not_allowed','Y2 the same id twice is refused');
select extensions.is((api.evidence_worker_cleanup(true))->'storageKeys','[]'::jsonb,'Y3 g6 is no longer listed; g8 (rejected by the real run just now, 7 days run from rejected_at) is not listed yet');
reset role;
select extensions.is((select count(*)::int from audit.events where action_key='hse.evidence.object_deleted'),1,'Y4 one audit row for the deletion');
select extensions.is((select array(select p.proname::text from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname='api' and has_function_privilege('sentriq_evidence_worker',p.oid,'execute') and p.proname like 'evidence_%' order by 1)),array['evidence_worker_cleanup','evidence_worker_cleanup_done','evidence_worker_pending_scans','evidence_worker_quarantine','evidence_worker_quarantine_done','evidence_worker_report_scan'],'G1 the exact list of api functions the worker role can execute (6)');
select extensions.is((select bool_or(has_function_privilege(r,f,'execute'))::text from (values ('anon'),('authenticated'),('service_role')) a(r),(values ('api.evidence_worker_cleanup(boolean,integer)'),('api.evidence_worker_cleanup_done(uuid[])')) b(f)),'false','G2 nobody else can run the cleanup functions');
select extensions.is((select bool_or(has_function_privilege('service_role',f,'execute'))::text from (values ('api.evidence_report_scan(uuid,uuid,text,text,text)'),('api.evidence_cleanup_expired()')) b(f)),'false','G3 service_role lost the two 068 functions');
select extensions.is((select bool_or(has_table_privilege('sentriq_evidence_worker','hse.evidence_cleanup_log',p))::text from (values ('select'),('insert'),('update'),('delete')) q(p)),'false','G4 worker role has no table grant on the log');

-- ===== 30 day infected rule, quarantine, and the retention clocks =====
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select set_config('t.g9',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','g9.png','image/png',10))->>'evidenceId',true);
select set_config('t.g10',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','g10.png','image/png',10))->>'evidenceId',true);
select set_config('t.g11',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','g11.png','image/png',10))->>'evidenceId',true);
select set_config('t.g12',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','g12.png','image/png',10))->>'evidenceId',true);
reset role;
set local role sentriq_evidence_worker;
select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.g9')::uuid,'infected',null,null,null,null,null);
select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.g10')::uuid,'infected',null,null,null,null,null);
select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.g11')::uuid,'infected',null,null,null,null,null);
select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.g12')::uuid,'type_rejected',null,null,null,null,null);
reset role;
alter table hse.evidence_scan_results disable trigger evidence_scan_results_append_only; -- test fixture only (rolled back)
update hse.evidence_scan_results set scanned_at = now() - interval '31 days' where evidence_id in (current_setting('t.g10')::uuid, current_setting('t.g11')::uuid);
update hse.evidence_scan_results set scanned_at = now() - interval '3 days' where evidence_id = current_setting('t.g12')::uuid;
update hse.evidence_files set created_at = now() - interval '100 days', last_upload_activity_at = now() - interval '100 days', rejected_at = now() - interval '100 days' where id in (current_setting('t.g9')::uuid, current_setting('t.g12')::uuid);
update hse.evidence_files set rejected_at = now() - interval '3 days' where id = current_setting('t.g12')::uuid; -- 090: the 7 days run from rejected_at
select set_config('t.k9',(select storage_key from hse.evidence_files where id=current_setting('t.g9')::uuid),true), set_config('t.k10',(select storage_key from hse.evidence_files where id=current_setting('t.g10')::uuid),true), set_config('t.k11',(select storage_key from hse.evidence_files where id=current_setting('t.g11')::uuid),true), set_config('t.k12',(select storage_key from hse.evidence_files where id=current_setting('t.g12')::uuid),true);
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-evidence',storage_key,uploaded_by,uploaded_by::text,jsonb_build_object('size','10','mimetype','image/png','eTag','e-'||file_name) from hse.evidence_files where id in (current_setting('t.g9')::uuid,current_setting('t.g10')::uuid,current_setting('t.g11')::uuid);
set local role sentriq_evidence_worker;
select extensions.is((select jsonb_agg(x->>'evidenceId' order by x->>'storageKey') from jsonb_array_elements(api.evidence_worker_quarantine()) x)::text, (select jsonb_agg(i order by k)::text from (values (current_setting('t.g9'),current_setting('t.k9')),(current_setting('t.g10'),current_setting('t.k10')),(current_setting('t.g11'),current_setting('t.k11'))) v(i,k)), 'Q1 quarantine lists the three infected files, with the quarantine bucket as target');
reset role;
select extensions.is((select distinct x->>'toBucket' from jsonb_array_elements(api.evidence_worker_quarantine()) x),'sentriq-hse-quarantine','Q1b target bucket name');
set local role sentriq_evidence_worker;
select extensions.throws_ok($$select api.evidence_worker_quarantine_done(array[current_setting('t.g9')::uuid])$$,'22023','evidence_object_still_present','Q2 the object is still in the user bucket: refused');
reset role;
delete from storage.objects where bucket_id='sentriq-hse-evidence' and name in (current_setting('t.k9'),current_setting('t.k10'));
reset role;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) select 'sentriq-hse-quarantine',storage_key,uploaded_by,uploaded_by::text,'{}'::jsonb from hse.evidence_files where id in (current_setting('t.g9')::uuid,current_setting('t.g10')::uuid);
set local role sentriq_evidence_worker;
select extensions.throws_ok($$select api.evidence_worker_quarantine_done(array[current_setting('t.g9')::uuid,current_setting('t.g11')::uuid])$$,'22023','evidence_object_still_present','Q3 one bad id fails the whole call');
select extensions.is(api.evidence_worker_quarantine_done(array[current_setting('t.g9')::uuid,current_setting('t.g10')::uuid]),2,'Q4 positive control: g9 and g10 moved, both accepted');
reset role; update hse.evidence_cleanup_log set done_at = now() - interval '31 days' where evidence_id = current_setting('t.g10')::uuid and action = 'quarantined'; -- 090 fixture: the 30 days run from the quarantine move
set local role sentriq_evidence_worker;
select extensions.throws_ok($$select api.evidence_worker_quarantine_done(array[current_setting('t.g9')::uuid])$$,'22023','evidence_quarantine_not_allowed','Q5 the same id twice is refused');
select extensions.is((select count(*)::int from jsonb_array_elements(api.evidence_worker_quarantine())),1,'Q6 only g11 is still to be moved');
select extensions.is((api.evidence_worker_cleanup(true))->'quarantineKeys',to_jsonb(array[current_setting('t.k10')]),'Q7 only g10 (infected 31 days ago, in quarantine) is listed for deletion; g9 is too young, g11 is 31 days old but not in quarantine');
select extensions.is((api.evidence_worker_cleanup(true))->'storageKeys','[]'::jsonb,'Q8 an infected file is never in the 7 day list, even when 100 days old (g9)');
select extensions.throws_ok($$select api.evidence_worker_cleanup_done(array[current_setting('t.g9')::uuid])$$,'22023','evidence_cleanup_not_allowed','Q9 cleanup_done refuses an infected file younger than 30 days');
select extensions.throws_ok($$select api.evidence_worker_cleanup_done(array[current_setting('t.g11')::uuid])$$,'22023','evidence_cleanup_not_allowed','Q10 cleanup_done refuses an infected file that is 31 days old but not in quarantine');
select extensions.throws_ok($$select api.evidence_worker_cleanup_done(array[current_setting('t.g10')::uuid])$$,'22023','evidence_object_still_present','Q11 g10 is due but its quarantine object is still there: refused');
reset role;
delete from storage.objects where bucket_id='sentriq-hse-quarantine' and name=current_setting('t.k10');
set local role sentriq_evidence_worker;
select extensions.is(api.evidence_worker_cleanup_done(array[current_setting('t.g10')::uuid]),1,'Q12 positive control: g10 deleted from quarantine, accepted');
select extensions.is((api.evidence_worker_cleanup(true))->'quarantineKeys','[]'::jsonb,'Q13 nothing left to delete from quarantine');
reset role;
select extensions.is((select count(*)::int from audit.events where action_key='hse.evidence.quarantined'),2,'Q14 two audit rows for the moves');
select extensions.is((select count(*)::int from storage.objects where bucket_id='sentriq-hse-quarantine'),1,'Q15 fixture: one object (g9) sits in quarantine');
grant select on storage.objects to anon, authenticated; -- test fixture only: the local stub has no grant (real Supabase does); the rows are then filtered by row level security (rolled back)
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.is((select count(*)::int from storage.objects where bucket_id='sentriq-hse-quarantine'),0,'Q16 the uploader of the infected file cannot see the quarantine object');
reset role; set local role anon;
select extensions.is((select count(*)::int from storage.objects where bucket_id='sentriq-hse-quarantine'),0,'Q17 anon cannot see it either');
reset role;
select extensions.ok((select bool_and((x->>'createdAt') is not null and (x->>'infectedAt') is not null) and count(*) > 0 from jsonb_array_elements(api.evidence_worker_quarantine()) x),'Q30 every quarantine item has createdAt and infectedAt (infected-not-quarantined alert)');
select extensions.is((private.evidence_infected_retention())::text||'/'||(private.evidence_rejected_retention())::text,'30 days/7 days','Q18 retention constants: infected 30 days, rejected 7 days');
select extensions.is((select private.evidence_object_deletable(e) from hse.evidence_files e where e.id=current_setting('t.g12')::uuid),false,'Q19 type_rejected 3 days ago: not deletable (the 7 days run from the scan, not from creation 100 days ago)');
update hse.evidence_scan_results set scanned_at = now() - interval '8 days' where evidence_id = current_setting('t.g12')::uuid;
update hse.evidence_files set rejected_at = now() - interval '8 days' where id = current_setting('t.g12')::uuid;
select extensions.is((select private.evidence_object_deletable(e) from hse.evidence_files e where e.id=current_setting('t.g12')::uuid),true,'Q20 type_rejected 8 days ago: deletable');

-- ===== v4: no object at all, a late infected result on an expired row, other readers =====
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select set_config('t.g13',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','g13.png','image/png',10))->>'evidenceId',true);
select set_config('t.g14',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','g14.png','image/png',10))->>'evidenceId',true);
reset role;
update hse.evidence_files set status='rejected', created_at=now()-interval '10 days', last_upload_activity_at=now()-interval '10 days', rejected_at=now()-interval '10 days' where id=current_setting('t.g14')::uuid; -- expired and past the 7 days
set local role sentriq_evidence_worker;
select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.g13')::uuid,'infected');
select extensions.lives_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.g14')::uuid,'infected')$$,'Q21 a late infected result on an expired (rejected) row is accepted');
reset role;
select extensions.is((select private.evidence_object_deletable(e) from hse.evidence_files e where e.id=current_setting('t.g14')::uuid),false,'Q22 that row is no longer in the 7 day deletion (it is infected now)');
select extensions.ok((select (api.evidence_worker_quarantine())::text like '%'||current_setting('t.g14')||'%'),'Q23 it is listed for quarantine');
set local role sentriq_evidence_worker;
select extensions.is(api.evidence_worker_quarantine_done(array[current_setting('t.g13')::uuid]),1,'Q24 g13 has no object anywhere: quarantine_done is accepted (nothing stays stuck)');
reset role;
select extensions.is((select note from hse.evidence_cleanup_log where evidence_id=current_setting('t.g13')::uuid and action='quarantined'),'object_missing','Q25 the log says object_missing');
select extensions.is((select (summary->>'objectFound') from audit.events where action_key='hse.evidence.quarantined' and record_id=current_setting('t.g13')::uuid),'false','Q26 the audit row says objectFound false');
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c3',true); set local role authenticated;
select extensions.is((select count(*)::int from storage.objects where bucket_id='sentriq-hse-quarantine'),0,'Q27 a reader (read permission) cannot see the quarantine object');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c1',true); set local role authenticated;
select extensions.is((select count(*)::int from storage.objects where bucket_id='sentriq-hse-quarantine'),0,'Q28 the platform owner (admin) cannot see it either');
reset role;
select extensions.is((select count(*)::int from pg_policies p where p.schemaname='storage' and p.tablename='objects' and not (coalesce(p.qual,'')||coalesce(p.with_check,'') like '%bucket_id = ''sentriq-hse-evidence''%' or (coalesce(p.qual,'')||coalesce(p.with_check,'') ~ 'private\.(is_evidence_worker|worker_may_move_object|worker_may_delete_object)\(' and coalesce(p.qual,'')||coalesce(p.with_check,'') !~ '\yOR\y'))),0,'Q29 every policy on storage.objects is bound to the evidence bucket (or requires the Worker Auth user of 086), so no user policy (reviewer, reader, uploader) reaches the quarantine bucket');
select extensions.ok((select (api.evidence_worker_quarantine())::text like '%'||current_setting('t.g11')||'%'),'Q31 positive control: g11 (infected, not quarantined) is listed for quarantine');
insert into hse.evidence_cleanup_log(tenant_id, evidence_id, storage_key, action) select tenant_id, id, storage_key, 'storage_deleted' from hse.evidence_files where id = current_setting('t.g11')::uuid; -- fixture: its object was already deleted
select extensions.ok((select (api.evidence_worker_quarantine())::text not like '%'||current_setting('t.g11')||'%'),'Q32 an infected row whose object was already deleted is no longer listed for quarantine');
-- ===== infected after confirm: a confirmed file reported infected later =====
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select set_config('t.g15',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','g15.png','image/png',10))->>'evidenceId',true);
reset role;
update hse.evidence_files set status='confirmed', confirmed_at=now() where id=current_setting('t.g15')::uuid;
set local role sentriq_evidence_worker;
select extensions.lives_ok($$select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.g15')::uuid,'infected')$$,'Q33 a confirmed file reported infected later is accepted');
reset role;
select extensions.is((select status from hse.evidence_files where id=current_setting('t.g15')::uuid),'rejected','Q34 it becomes rejected (users lose access to it)');
select extensions.ok((select (api.evidence_worker_quarantine())::text like '%'||current_setting('t.g15')||'%') and not private.evidence_object_deletable((select e from hse.evidence_files e where e.id=current_setting('t.g15')::uuid)),'Q35 it is listed for quarantine and is not in the 7 day deletion (30 day rule)');
-- ===== infected after confirm of a version that superseded an older one (documents current behaviour) =====
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select set_config('t.s1',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','s1.png','image/png',10))->>'evidenceId',true);
reset role;
update hse.evidence_files set status='confirmed', confirmed_at=now(), scan_state='clean' where id=current_setting('t.s1')::uuid;
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select set_config('t.s2',(api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','s2.png','image/png',10,null,current_setting('t.s1')::uuid))->>'evidenceId',true);
reset role;
update hse.evidence_files set status='confirmed', confirmed_at=now() where id=current_setting('t.s2')::uuid;
update hse.evidence_files set superseded_by=current_setting('t.s2')::uuid where id=current_setting('t.s1')::uuid;
set local role sentriq_evidence_worker;
select api.evidence_worker_report_scan('9a000000-0000-0000-0000-00000000000a',current_setting('t.s2')::uuid,'infected');
reset role;
select extensions.is((select status from hse.evidence_files where id=current_setting('t.s2')::uuid),'rejected','Q36 the newer version reported infected is rejected');
select extensions.is((select status||':'||(superseded_by=current_setting('t.s2')::uuid)::text from hse.evidence_files where id=current_setting('t.s1')::uuid),'confirmed:true','Q37 the older version stays confirmed and still points to the rejected newer one (NOT restored)');
select extensions.is((select count(*) from hse.evidence_files where id in (current_setting('t.s1')::uuid, current_setting('t.s2')::uuid) and status='confirmed' and superseded_by is null),0::bigint,'Q38 GAP, documented: the target now has no current evidence (older clean file is hidden by supersede, newer is rejected)');
select extensions.ok(not (api.evidence_worker_quarantine())::text like '%'||current_setting('t.s1')||'%' and (api.evidence_worker_quarantine())::text like '%'||current_setting('t.s2')||'%','Q39 only the infected newer file is quarantined; the older file is not');
select * from extensions.finish();
rollback;

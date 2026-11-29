-- 090 DRAFT test (HSE M05): evidence limits (20 files, 104,857,600 bytes across inspection, finding, action and follow-up evidence), per-file limits,
-- pending 24 h clock, rejected 7 d clock, infected 30 d from quarantine, clean evidence never auto-deleted. Needs 084, 085, 089, 090. Rolled back at the end.
begin;
select extensions.plan(39);
insert into auth.users(id,aud,role,email,encrypted_password,email_confirmed_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at) values
 ('00000000-0000-0000-0000-0000000090d1','authenticated','authenticated','u90@example.test','',now(),'{}','{}',now(),now());
insert into core.tenants(id,name,created_by) values ('90c00000-0000-0000-0000-00000000000c','L90 T','00000000-0000-0000-0000-0000000090d1');
insert into core.sites(id,tenant_id,name,code) values ('90c30000-0000-0000-0000-0000000000a1','90c00000-0000-0000-0000-00000000000c','S','L9');
-- parents: 8 inspections (A..H); each has one finding, one action and one follow-up (fixture rows, inserted with triggers off)
set local session_replication_role = replica;
insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,status,current_stage,submitted_at)
select ('90a0000' || n || '-0000-0000-0000-000000000001')::uuid,'90c00000-0000-0000-0000-00000000000c','90c30000-0000-0000-0000-0000000000a1','90b00000-0000-0000-0000-000000000001','90b00000-0000-0000-0000-000000000002','Insp '||n,'90b00000-0000-0000-0000-000000000003','submitted','reviewer_1',now() from generate_series(1,8) n;
insert into hse.findings(id,tenant_id,site_id,inspection_id,title,created_by)
select ('90f0000' || n || '-0000-0000-0000-000000000001')::uuid,'90c00000-0000-0000-0000-00000000000c','90c30000-0000-0000-0000-0000000000a1',('90a0000' || n || '-0000-0000-0000-000000000001')::uuid,'F'||n,'00000000-0000-0000-0000-0000000090d1' from generate_series(1,8) n;
insert into hse.corrective_actions(id,tenant_id,site_id,finding_id,inspection_id,title,owner_membership_id,created_by)
select ('90e0000' || n || '-0000-0000-0000-000000000001')::uuid,'90c00000-0000-0000-0000-00000000000c','90c30000-0000-0000-0000-0000000000a1',('90f0000' || n || '-0000-0000-0000-000000000001')::uuid,('90a0000' || n || '-0000-0000-0000-000000000001')::uuid,'A'||n,'90b00000-0000-0000-0000-000000000003','00000000-0000-0000-0000-0000000090d1' from generate_series(1,8) n;
insert into hse.follow_ups(id,tenant_id,action_id,title,owner_membership_id,due_at)
select ('9010000' || n || '-0000-0000-0000-000000000001')::uuid,'90c00000-0000-0000-0000-00000000000c',('90e0000' || n || '-0000-0000-0000-000000000001')::uuid,'U'||n,'90b00000-0000-0000-0000-000000000003',now() + interval '5 days' from generate_series(1,8) n;
set local session_replication_role = origin;
-- helper: insert one evidence row (the intake trigger runs: limits, quota inspection, clocks)
create function public.zz_ev(p_n int, p_type text, p_n_parent int, p_size bigint, p_ext text default 'pdf') returns void language sql as $f$
 insert into hse.evidence_files(tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,uploaded_by)
 values ('90c00000-0000-0000-0000-00000000000c','90c30000-0000-0000-0000-0000000000a1',p_type,
  (case p_type when 'inspection' then '90a0000' when 'finding' then '90f0000' when 'action' then '90e0000' else '9010000' end || p_n_parent || '-0000-0000-0000-000000000001')::uuid,
  'k90/' || p_type || p_n_parent || '/' || p_n, 'f' || p_n || '.' || p_ext, case p_ext when 'png' then 'image/png' else 'application/pdf' end, p_size, '00000000-0000-0000-0000-0000000090d1') $f$;
create function public.zz_n(p_ins int) returns int language sql as $f$ select count(*)::int from hse.evidence_files where quota_inspection_id = ('90a0000' || p_ins || '-0000-0000-0000-000000000001')::uuid $f$;
-- columns
select extensions.is((select count(*)::int from information_schema.columns where table_schema='hse' and table_name='evidence_files' and column_name in ('quota_inspection_id','last_upload_activity_at','rejected_at')),3,'C1 the three new columns exist');
-- quota inspection is set by the server for all four link types
select public.zz_ev(1,'inspection',1,1000); select public.zz_ev(2,'finding',1,1000); select public.zz_ev(3,'action',1,1000); select public.zz_ev(4,'follow_up',1,1000);
select extensions.is((select count(*)::int from hse.evidence_files where quota_inspection_id = '90a00001-0000-0000-0000-000000000001' and linked_record_type='inspection'),1,'Q1 inspection evidence counts against its inspection');
select extensions.is((select count(*)::int from hse.evidence_files where quota_inspection_id = '90a00001-0000-0000-0000-000000000001' and linked_record_type='finding'),1,'Q2 finding evidence counts against the inspection of the finding');
select extensions.is((select count(*)::int from hse.evidence_files where quota_inspection_id = '90a00001-0000-0000-0000-000000000001' and linked_record_type='action'),1,'Q3 action attachment counts against the inspection of the action');
select extensions.is((select count(*)::int from hse.evidence_files where quota_inspection_id = '90a00001-0000-0000-0000-000000000001' and linked_record_type='follow_up'),1,'Q4 follow-up attachment counts against the inspection of the action');
select extensions.is((select string_agg(coalesce(inspection_id::text,'null'), ',' order by linked_record_type) from hse.evidence_files where quota_inspection_id = '90a00001-0000-0000-0000-000000000001'),'null,90a00001-0000-0000-0000-000000000001,null,90a00001-0000-0000-0000-000000000001','Q5 inspection_id keeps its old meaning (set for inspection and finding, null for action and follow-up)');
select extensions.is((select last_upload_activity_at from hse.evidence_files where storage_key='k90/inspection1/1') = now(),true,'Q6 a new row starts its activity clock now');
-- file count: 4 rows exist on inspection 1; add 16 mixed rows = 20, the 21st is refused
select public.zz_ev(n, (array['inspection','finding','action','follow_up'])[1 + n % 4], 1, 1000) from generate_series(5,20) n;
select extensions.is(public.zz_n(1),20,'L1 positive control: 20 files on one inspection across the four link types');
select extensions.throws_ok($$select public.zz_ev(21,'follow_up',1,1000)$$,'22023','evidence_inspection_full','L2 the 21st file (a follow-up attachment) is refused');
select extensions.throws_ok($$select public.zz_ev(22,'inspection',1,1000)$$,'22023','evidence_inspection_full','L3 the 21st file (inspection evidence) is refused');
select extensions.throws_ok($$select public.zz_ev(23,'action',1,1000)$$,'22023','evidence_inspection_full','L4 the 21st file (an action attachment) is refused');
select extensions.lives_ok($$select public.zz_ev(24,'inspection',2,1000)$$,'L5 another inspection has its own count');
-- bytes: inspection 3 gets four 25 MiB files (two on the inspection, one on a follow-up, one on an action) = 104,857,600 exactly
select public.zz_ev(30,'inspection',3,26214400); select public.zz_ev(31,'finding',3,26214400); select public.zz_ev(32,'follow_up',3,26214400);
select extensions.lives_ok($$select public.zz_ev(33,'action',3,26214400)$$,'B1 positive control: the total reaches exactly 104,857,600 bytes');
select extensions.is((select sum(size_bytes)::bigint from hse.evidence_files where quota_inspection_id='90a00003-0000-0000-0000-000000000001'),104857600::bigint,'B2 the fixture total is 104,857,600');
select extensions.throws_ok($$select public.zz_ev(34,'inspection',3,1)$$,'22023','evidence_inspection_bytes_exceeded','B3 one more byte on the inspection is refused');
select extensions.throws_ok($$select public.zz_ev(35,'follow_up',3,1)$$,'22023','evidence_inspection_bytes_exceeded','B4 one more byte on a follow-up is refused (follow-up bytes count)');
select extensions.throws_ok($$select public.zz_ev(36,'action',3,1)$$,'22023','evidence_inspection_bytes_exceeded','B5 one more byte on an action is refused (action bytes count)');
-- bytes counted only from follow-up and action (inspection 4): 2 x 25 MiB on a follow-up and 2 x 25 MiB on an action, then 1 byte on the inspection
select public.zz_ev(40,'follow_up',4,26214400); select public.zz_ev(41,'follow_up',4,26214400); select public.zz_ev(42,'action',4,26214400); select public.zz_ev(43,'action',4,26214400);
select extensions.throws_ok($$select public.zz_ev(44,'inspection',4,1)$$,'22023','evidence_inspection_bytes_exceeded','B6 action and follow-up bytes alone fill the inspection');
-- per-file limits
select extensions.lives_ok($$select public.zz_ev(50,'inspection',5,10485760,'png')$$,'P1 positive control: a photo of 10 MB (10,485,760) is accepted');
select extensions.throws_ok($$select public.zz_ev(51,'inspection',5,10485761,'png')$$,'22023','evidence_photo_too_large','P2 a photo of 10 MB plus 1 byte is refused');
select extensions.lives_ok($$select public.zz_ev(52,'inspection',5,26214400,'pdf')$$,'P3 positive control: a file of 25 MB (26,214,400) is accepted');
select extensions.throws_ok($$select public.zz_ev(53,'inspection',5,26214401,'pdf')$$,'22023','evidence_file_too_large','P4 a file of 25 MB plus 1 byte is refused');
-- pending clock: 24 h from the last activity
select public.zz_ev(n,'inspection',6,1000) from generate_series(60,79) n;
update hse.evidence_files set last_upload_activity_at = now() - interval '25 hours' where storage_key = 'k90/inspection6/60';
update hse.evidence_files set last_upload_activity_at = now() - interval '23 hours' where storage_key = 'k90/inspection6/61';
select extensions.lives_ok($$select public.zz_ev(80,'inspection',6,1000)$$,'K1 a pending file idle for 25 h no longer counts (19 counted, the 20th is accepted)');
select extensions.throws_ok($$select public.zz_ev(81,'inspection',6,1000)$$,'22023','evidence_inspection_full','K2 a pending file idle for 23 h still counts (the 21st is refused)');
-- the rejected clock reads the real rejection time, not created_at
update hse.evidence_files set status='rejected' where storage_key = 'k90/inspection6/62';
select extensions.is((select rejected_at is not null and rejected_at = now() from hse.evidence_files where storage_key='k90/inspection6/62'),true,'R1 a status change to rejected stamps rejected_at now');
select extensions.is((select rejected_at is null from hse.evidence_files where storage_key='k90/inspection6/63'),true,'R2 a pending row has no rejected_at');
-- clean scan stamps the activity
update hse.evidence_files set last_upload_activity_at = now() - interval '2 hours' where storage_key='k90/inspection6/63';
update hse.evidence_files set scan_state='clean' where storage_key='k90/inspection6/63';
select extensions.is((select last_upload_activity_at = now() from hse.evidence_files where storage_key='k90/inspection6/63'),true,'K3 a clean scan result stamps the activity time now');
-- cleanup of expired pending files
select extensions.is((api.evidence_worker_cleanup(true, 200) ->> 'expiredRejected')::int,1,'K4 worker dry run: exactly one pending file is expired (60, idle 25 h); 61 (23 h) is not');
select extensions.is((select status from hse.evidence_files where storage_key='k90/inspection6/60'),'pending','K5 the dry run changes nothing');
select api.evidence_worker_cleanup(false, 200);
select extensions.is((select status || ':' || (rejected_at = now())::text from hse.evidence_files where storage_key='k90/inspection6/60'),'rejected:true','K6 the real run rejects the expired file and stamps rejected_at');
select extensions.is((select status from hse.evidence_files where storage_key='k90/inspection6/61'),'pending','K7 the 23 h file stays pending');
select extensions.is((select count(*)::int from audit.events where action_key='hse.evidence.expired' and record_type='hse.evidence_files' and record_id=(select id from hse.evidence_files where storage_key='k90/inspection6/60')),1,'K8 the expiry writes one audit row');
-- rejected 7 days: fixtures with ages (rejected_at and created_at differ on purpose)
insert into hse.evidence_files(id,tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,uploaded_by) values
 ('90d00001-0000-0000-0000-000000000001','90c00000-0000-0000-0000-00000000000c','90c30000-0000-0000-0000-0000000000a1','inspection','90a00007-0000-0000-0000-000000000001','k90/d1','d1.pdf','application/pdf',10,'00000000-0000-0000-0000-0000000090d1'),
 ('90d00002-0000-0000-0000-000000000001','90c00000-0000-0000-0000-00000000000c','90c30000-0000-0000-0000-0000000000a1','inspection','90a00007-0000-0000-0000-000000000001','k90/d2','d2.pdf','application/pdf',10,'00000000-0000-0000-0000-0000000090d1'),
 ('90d00003-0000-0000-0000-000000000001','90c00000-0000-0000-0000-00000000000c','90c30000-0000-0000-0000-0000000000a1','inspection','90a00007-0000-0000-0000-000000000001','k90/d3','d3.pdf','application/pdf',10,'00000000-0000-0000-0000-0000000090d1'),
 ('90d00004-0000-0000-0000-000000000001','90c00000-0000-0000-0000-00000000000c','90c30000-0000-0000-0000-0000000000a1','inspection','90a00007-0000-0000-0000-000000000001','k90/d4','d4.pdf','application/pdf',10,'00000000-0000-0000-0000-0000000090d1'),
 ('90d00005-0000-0000-0000-000000000001','90c00000-0000-0000-0000-00000000000c','90c30000-0000-0000-0000-0000000000a1','inspection','90a00007-0000-0000-0000-000000000001','k90/d5','d5.pdf','application/pdf',10,'00000000-0000-0000-0000-0000000090d1'),
 ('90d00006-0000-0000-0000-000000000001','90c00000-0000-0000-0000-00000000000c','90c30000-0000-0000-0000-0000000000a1','inspection','90a00007-0000-0000-0000-000000000001','k90/d6','d6.pdf','application/pdf',10,'00000000-0000-0000-0000-0000000090d1');
update hse.evidence_files set status='rejected' where id::text like '90d0000_%' and id <> '90d00006-0000-0000-0000-000000000001';
-- d1 rejected 8 days ago, d2 rejected 6 days ago, d3 created 10 days ago but rejected just now, d4 infected, d5 infected and quarantined 31 days ago, d6 confirmed 40 days old
update hse.evidence_files set rejected_at = now() - interval '8 days', created_at = now() - interval '9 days' where id='90d00001-0000-0000-0000-000000000001';
update hse.evidence_files set rejected_at = now() - interval '6 days', created_at = now() - interval '9 days' where id='90d00002-0000-0000-0000-000000000001';
update hse.evidence_files set created_at = now() - interval '10 days' where id='90d00003-0000-0000-0000-000000000001';
update hse.evidence_files set rejected_at = now() - interval '40 days', created_at = now() - interval '40 days' where id in ('90d00004-0000-0000-0000-000000000001','90d00005-0000-0000-0000-000000000001');
update hse.evidence_files set status='confirmed', confirmed_at = now() - interval '40 days', created_at = now() - interval '40 days', last_upload_activity_at = now() - interval '40 days' where id='90d00006-0000-0000-0000-000000000001';
insert into hse.evidence_scan_results(tenant_id,evidence_id,state,scanned_at) values
 ('90c00000-0000-0000-0000-00000000000c','90d00004-0000-0000-0000-000000000001','infected',now() - interval '40 days'),
 ('90c00000-0000-0000-0000-00000000000c','90d00005-0000-0000-0000-000000000001','infected',now() - interval '40 days');
insert into hse.evidence_cleanup_log(tenant_id,evidence_id,storage_key,action,done_at) values
 ('90c00000-0000-0000-0000-00000000000c','90d00004-0000-0000-0000-000000000001','k90/d4','quarantined',now() - interval '29 days'),
 ('90c00000-0000-0000-0000-00000000000c','90d00005-0000-0000-0000-000000000001','k90/d5','quarantined',now() - interval '31 days');
select extensions.is((select string_agg(storage_key, ',' order by storage_key) from hse.evidence_files e where private.evidence_object_deletable(e) and e.storage_key like 'k90/d%'),'k90/d1','D1 rejected files: deletable only when rejected_at is older than 7 days (d1 yes, d2 6 days no, d3 old created_at but rejected now no)');
select extensions.is((select string_agg(storage_key, ',' order by storage_key) from hse.evidence_files e where private.evidence_infected_deletable(e) and e.storage_key like 'k90/d%'),'k90/d5','D2 infected files: deletable 30 days after the quarantine time (d5 31 days yes, d4 29 days no even though scanned 40 days ago)');
select extensions.is((select count(*)::int from hse.evidence_files e where e.id='90d00006-0000-0000-0000-000000000001' and (private.evidence_object_deletable(e) or private.evidence_infected_deletable(e))),0,'D3 a confirmed (clean) file is never deletable, even 40 days old');
select extensions.is((api.evidence_worker_cleanup(true, 200) -> 'storageKeys')::text,'["k90/d1"]','D4 worker dry run lists only d1 for the evidence bucket');
select extensions.is((api.evidence_worker_cleanup(true, 200) -> 'quarantineKeys')::text,'["k90/d5"]','D5 worker dry run lists only d5 for quarantine');
insert into hse.evidence_cleanup_log(tenant_id,evidence_id,storage_key,action) values ('90c00000-0000-0000-0000-00000000000c','90d00001-0000-0000-0000-000000000001','k90/d1','storage_deleted');
select extensions.is((api.evidence_worker_cleanup(true, 200) -> 'storageKeys')::text,'[]','D6 after the deletion is logged the file is not listed again (hash, reason and time stay in the row and the log)');
select extensions.is((select sha256 is null and size_bytes = 10 and status = 'rejected' from hse.evidence_files where id='90d00001-0000-0000-0000-000000000001'),true,'D7 the evidence row stays after the object is gone (record kept)');
select * from extensions.finish();
rollback;

-- D7/D8/N3: only the SQL-level block is asserted; positive-path deletion coverage (Storage API deletion) is Not Proven (untested).
-- 089 DRAFT test: Worker Storage rights are bound to the DB cleanup predicates, and the Worker check fails closed. Needs 084, 085, 086, 089.
begin;
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
grant select, insert, update, delete on storage.objects to authenticated, anon; -- test fixture only (the local stub has no grant; real Supabase has); rows are filtered by row level security (rolled back)
create function public.zz_rows(q text) returns int language plpgsql as $f$ declare n int; begin execute q; get diagnostics n = row_count; return n; end $f$; -- test helper (rolled back)
grant execute on function public.zz_rows(text) to authenticated;
create function public.zz_err(q text) returns text language plpgsql as $f$ begin execute q; return 'ok'; exception when others then return 'ERR/'||sqlstate||'/'||sqlerrm; end $f$; -- test helper (rolled back)
grant execute on function public.zz_err(text) to authenticated;
select extensions.plan(32);
insert into auth.users(id,aud,role,email,encrypted_password,email_confirmed_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at) values
 ('00000000-0000-0000-0000-0000000089d1','authenticated','authenticated','worker@example.test','',now(),'{}','{}',now(),now()),
 ('00000000-0000-0000-0000-0000000089d2','authenticated','authenticated','normal@example.test','',now(),'{}','{}',now(),now());
insert into core.tenants(id,name,created_by) values ('89c00000-0000-0000-0000-00000000000c','Bind T','00000000-0000-0000-0000-0000000089d2');
insert into core.sites(id,tenant_id,name,code) values ('89c30000-0000-0000-0000-0000000000a1','89c00000-0000-0000-0000-00000000000c','S','BS');
insert into private.evidence_worker_users(user_id) values ('00000000-0000-0000-0000-0000000089d1');
set local session_replication_role = replica;
insert into hse.evidence_files(id,tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,status,uploaded_by,created_at,confirmed_at)
select ('89c4' || lpad(n::text,4,'0') || '-0000-0000-0000-0000000000e1')::uuid, '89c00000-0000-0000-0000-00000000000c','89c30000-0000-0000-0000-0000000000a1','finding','89c50000-0000-0000-0000-0000000000f1','k/'||k,k||'.png','image/png',10,st,'00000000-0000-0000-0000-0000000089d2', now() - age, case when st='confirmed' then now() end
from (values (1,'r1','rejected',interval '10 days'),(2,'r2','rejected',interval '1 hour'),(3,'r3','confirmed',interval '10 days'),(4,'r4','rejected',interval '10 days'),(5,'r5','rejected',interval '10 days'),
             (6,'i1','rejected',interval '2 hours'),(7,'i2','rejected',interval '40 days'),(8,'i3','rejected',interval '3 days'),(9,'i4','rejected',interval '2 hours'),(10,'i5','rejected',interval '2 hours'),(11,'r6','confirmed',interval '2 hours')) v(n,k,st,age);
insert into hse.evidence_scan_results(tenant_id,evidence_id,state,scanned_at) values
 ('89c00000-0000-0000-0000-00000000000c','89c40006-0000-0000-0000-0000000000e1','infected',now()),
 ('89c00000-0000-0000-0000-00000000000c','89c40007-0000-0000-0000-0000000000e1','infected',now() - interval '31 days'),
 ('89c00000-0000-0000-0000-00000000000c','89c40008-0000-0000-0000-0000000000e1','infected',now() - interval '1 day'),
 ('89c00000-0000-0000-0000-00000000000c','89c40009-0000-0000-0000-0000000000e1','infected',now()),
 ('89c00000-0000-0000-0000-00000000000c','89c40010-0000-0000-0000-0000000000e1','infected',now());
insert into hse.evidence_cleanup_log(tenant_id,evidence_id,storage_key,action) values
 ('89c00000-0000-0000-0000-00000000000c','89c40007-0000-0000-0000-0000000000e1','k/i2','quarantined'),
 ('89c00000-0000-0000-0000-00000000000c','89c40008-0000-0000-0000-0000000000e1','k/i3','quarantined');
-- 090: the clocks read last_upload_activity_at, rejected_at and the quarantine log time, so the fixture sets them to the same age as created_at / the scan time
update hse.evidence_files set last_upload_activity_at = created_at, rejected_at = case when status = 'rejected' then created_at end where tenant_id = '89c00000-0000-0000-0000-00000000000c';
update hse.evidence_cleanup_log l set done_at = (select max(r.scanned_at) from hse.evidence_scan_results r where r.evidence_id = l.evidence_id) where l.action = 'quarantined' and l.tenant_id = '89c00000-0000-0000-0000-00000000000c';
set local session_replication_role = origin;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) values
 ('sentriq-hse-evidence','k/r1',null,null,'{}'),('sentriq-hse-evidence','k/r2',null,null,'{}'),('sentriq-hse-evidence','k/r3',null,null,'{}'),('sentriq-hse-quarantine','k/r4',null,null,'{}'),('sentriq-hse-evidence','k/r5',null,null,'{}'),
 ('sentriq-hse-evidence','k/i1',null,null,'{}'),('sentriq-hse-quarantine','k/i2',null,null,'{}'),('sentriq-hse-quarantine','k/i3',null,null,'{}'),('sentriq-hse-evidence','k/orphan',null,null,'{}'),
 ('sentriq-hse-evidence','k/i4',null,null,'{}'),('sentriq-hse-evidence','k/i5',null,null,'{}'),('sentriq-hse-quarantine','k/i5',null,null,'{}'),('sentriq-hse-evidence','k/r6',null,null,'{}'),('sentriq-hse-quarantine','k/r6',null,null,'{}');
-- fixture control (as owner): the predicates see the rows as intended
select extensions.is((select string_agg(e.storage_key, ',' order by e.storage_key) from hse.evidence_files e where private.evidence_object_deletable(e)),'k/r1,k/r4,k/r5','F1 fixture: object_deletable is true for r1 r4 r5 only');
select extensions.is((select string_agg(e.storage_key, ',' order by e.storage_key) from hse.evidence_files e where private.evidence_quarantine_due(e)),'k/i1,k/i4,k/i5','F2 fixture: quarantine_due is true for i1 i4 i5 only');
select extensions.is((select string_agg(e.storage_key, ',') from hse.evidence_files e where private.evidence_infected_deletable(e)),'k/i2','F3 fixture: infected_deletable is true for i2 only');
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000089d1',true); set local role authenticated;
select extensions.is((select count(*)::int from storage.objects where bucket_id in ('sentriq-hse-evidence','sentriq-hse-quarantine')),14,'W1 positive control: the Worker reads all 14 objects (all-tenant read kept)');
select extensions.is(public.zz_err($q$delete from storage.objects where bucket_id='sentriq-hse-evidence' and name='k/r2'$q$),'ERR/42501/Direct deletion from storage tables is not allowed. Use the Storage API instead.','D1 evidence bucket: a rejected file inside its 7 days is not deletable (SQL deletion blocked by the storage stack (42501))');
select extensions.is(public.zz_err($q$delete from storage.objects where bucket_id='sentriq-hse-evidence' and name='k/r3'$q$),'ERR/42501/Direct deletion from storage tables is not allowed. Use the Storage API instead.','D2 evidence bucket: a confirmed file is not deletable (SQL deletion blocked by the storage stack (42501))');
select extensions.is(public.zz_err($q$delete from storage.objects where bucket_id='sentriq-hse-evidence' and name='k/i1'$q$),'ERR/42501/Direct deletion from storage tables is not allowed. Use the Storage API instead.','D3 evidence bucket: an infected file is not deletable there, it must be moved (SQL deletion blocked by the storage stack (42501))');
select extensions.is(public.zz_err($q$delete from storage.objects where bucket_id='sentriq-hse-evidence' and name='k/orphan'$q$),'ERR/42501/Direct deletion from storage tables is not allowed. Use the Storage API instead.','D4 evidence bucket: an object with no evidence row is not deletable (SQL deletion blocked by the storage stack (42501))');
select extensions.is(public.zz_err($q$delete from storage.objects where bucket_id='sentriq-hse-quarantine' and name='k/r4'$q$),'ERR/42501/Direct deletion from storage tables is not allowed. Use the Storage API instead.','D5 quarantine bucket: a file that is only object_deletable (not infected) is not deletable there (SQL deletion blocked by the storage stack (42501))');
select extensions.is(public.zz_err($q$delete from storage.objects where bucket_id='sentriq-hse-quarantine' and name='k/i3'$q$),'ERR/42501/Direct deletion from storage tables is not allowed. Use the Storage API instead.','D6 quarantine bucket: an infected file inside its 30 days is not deletable (SQL deletion blocked by the storage stack (42501))');
select extensions.is(public.zz_err($q$delete from storage.objects where bucket_id='sentriq-hse-evidence' and name='k/r1'$q$),'ERR/42501/Direct deletion from storage tables is not allowed. Use the Storage API instead.','D7 SQL deletion blocked by the storage stack (42501) even for a due deletion (the deletable predicate itself is covered by F1; the Storage API positive path is Not Proven)');
select extensions.is(public.zz_err($q$delete from storage.objects where bucket_id='sentriq-hse-quarantine' and name='k/i2'$q$),'ERR/42501/Direct deletion from storage tables is not allowed. Use the Storage API instead.','D8 SQL deletion blocked by the storage stack (42501) even for a due quarantine deletion (the predicate itself is covered by F3; the Storage API positive path is Not Proven)');
select extensions.is(public.zz_err($q$delete from storage.objects where bucket_id='sentriq-hse-evidence' and name='k/i4'$q$),'ERR/42501/Direct deletion from storage tables is not allowed. Use the Storage API instead.','N1 fallback: an infected file due for quarantine is NOT deletable in the evidence bucket when no copy exists in quarantine (SQL deletion blocked by the storage stack (42501))');
select extensions.is(public.zz_err($q$delete from storage.objects where bucket_id='sentriq-hse-evidence' and name='k/r6'$q$),'ERR/42501/Direct deletion from storage tables is not allowed. Use the Storage API instead.','N2 fallback: a confirmed file is NOT deletable even if a quarantine object with that name exists (SQL deletion blocked by the storage stack (42501))');
select extensions.is(public.zz_err($q$delete from storage.objects where bucket_id='sentriq-hse-evidence' and name='k/i5'$q$),'ERR/42501/Direct deletion from storage tables is not allowed. Use the Storage API instead.','N3 SQL deletion blocked by the storage stack (42501) even for this due deletion (the fallback predicate itself is covered by F1 and F2; the Storage API positive path is Not Proven)');
select extensions.is(public.zz_rows($q$update storage.objects set bucket_id='sentriq-hse-quarantine' where bucket_id='sentriq-hse-evidence' and name='k/r5'$q$),0,'M1 move: a not infected file cannot be moved');
select extensions.is(public.zz_rows($q$update storage.objects set bucket_id='sentriq-hse-quarantine' where bucket_id='sentriq-hse-evidence' and name='k/r3'$q$),0,'M2 move: a confirmed file cannot be moved');
select extensions.throws_ok($$update storage.objects set bucket_id='zz-other' where bucket_id='sentriq-hse-evidence' and name='k/i1'$$,'42501',null,'M3 move: an infected file cannot be moved into another bucket');
select extensions.is(public.zz_rows($q$update storage.objects set bucket_id='sentriq-hse-quarantine' where bucket_id='sentriq-hse-evidence' and name='k/i1'$q$),1,'M4 positive control: an infected file due for quarantine is moved');
select extensions.is(public.zz_rows($q$update storage.objects set bucket_id='sentriq-hse-evidence' where bucket_id='sentriq-hse-quarantine' and name='k/i3'$q$),0,'M5 move: nothing moves out of quarantine');
select extensions.lives_ok($$insert into storage.objects(bucket_id,name) values ('sentriq-hse-quarantine','k/copy')$$,'I1 the quarantine insert (copy) policy is unchanged');
reset role;
select extensions.is((select count(*)::int from storage.objects where bucket_id='sentriq-hse-evidence' and name in ('k/r1')),1,'S1 no direct delete removed anything: r1 is still there (the stack blocked every SQL delete)');
select extensions.is((select string_agg(bucket_id||'/'||name, ',' order by name) from storage.objects where name in ('k/i1','k/i2','k/r2','k/r5')),'sentriq-hse-quarantine/k/i1,sentriq-hse-quarantine/k/i2,sentriq-hse-evidence/k/r2,sentriq-hse-evidence/k/r5','S2 state after: i1 moved; i2, r2 and r5 untouched (the stack blocked the direct deletes)');
-- a normal user cannot use any of it
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000089d2',true); set local role authenticated;
select extensions.is(public.zz_err($q$delete from storage.objects where bucket_id in ('sentriq-hse-evidence','sentriq-hse-quarantine') and name in ('k/r4','k/r5')$q$),'ERR/42501/Direct deletion from storage tables is not allowed. Use the Storage API instead.','U1 a normal user cannot delete deletable objects (SQL deletion blocked by the storage stack (42501))');
select extensions.is((select private.worker_may_delete_object('sentriq-hse-evidence','k/r5')),false,'U2 the helper is false for a normal user even for a deletable object');
select extensions.is((select private.worker_may_move_object('k/i1')),false,'U3 the move helper is false for a normal user even for a file due for quarantine');
reset role;
-- fail closed: the Worker user gets a membership later
insert into iam.memberships(id,tenant_id,user_id,member_role,status,email) values ('89c20000-0000-0000-0000-000000000001','89c00000-0000-0000-0000-00000000000c','00000000-0000-0000-0000-0000000089d1','employee','active','w@test.invalid');
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000089d1',true); set local role authenticated;
select extensions.is((select private.is_evidence_worker()),false,'C1 with a membership is_evidence_worker is false (fail closed)');
select extensions.is((select count(*)::int from storage.objects where bucket_id in ('sentriq-hse-evidence','sentriq-hse-quarantine')),0,'C2 and the Worker reads nothing');
select extensions.is(public.zz_err($q$delete from storage.objects where bucket_id='sentriq-hse-evidence' and name='k/r5'$q$),'ERR/42501/Direct deletion from storage tables is not allowed. Use the Storage API instead.','C3 and deletes nothing (SQL deletion blocked by the storage stack (42501))');
reset role;
select extensions.is((select count(*)::int from pg_policies p where p.schemaname='storage' and p.tablename='objects' and p.policyname like 'sentriq_evidence_worker_%'),4,'P1 exactly 4 Worker policies');
select extensions.is((select count(*)::int from pg_policies p where p.schemaname='storage' and p.tablename='objects' and p.policyname in ('sentriq_evidence_worker_delete','sentriq_evidence_worker_move') and (coalesce(p.qual,'')||coalesce(p.with_check,'')) like '%worker_may_%'),2,'P2 delete and move policies use the bound helpers');
select extensions.is((has_function_privilege('anon','private.worker_may_delete_object(text,text)','execute')::text||'/'||has_function_privilege('anon','private.worker_may_move_object(text)','execute')::text||'/'||has_function_privilege('authenticated','private.worker_may_move_object(text)','execute')::text),'false/false/true','P3 helper grants: authenticated only, not anon');
select * from extensions.finish();
rollback;

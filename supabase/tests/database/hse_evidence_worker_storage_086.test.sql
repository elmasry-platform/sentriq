-- 086 DRAFT test: Storage rights of the Worker Auth user. Needs 084, 085, 086 and 089 (089 binds the Worker delete and move rights to the DB predicates; W9, W11, W12, U4 and U5 were adjusted for it, the full per-row rules are tested in hse_worker_storage_bind_089.test.sql).
begin;
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
grant select, insert, update, delete on storage.objects to authenticated, anon; -- test fixture only: the local stub has no grant (real Supabase has); rows are then filtered by row level security (rolled back)
create function public.zz_rows(q text) returns int language plpgsql as $f$ declare n int; begin execute q; get diagnostics n = row_count; return n; end $f$; -- test helper (rolled back)
grant execute on function public.zz_rows(text) to authenticated;
create function public.zz_err(q text) returns text language plpgsql as $f$ begin execute q; return 'ok'; exception when others then return 'ERR/'||sqlstate||'/'||sqlerrm; end $f$; -- test helper (rolled back)
grant execute on function public.zz_err(text) to authenticated;
select extensions.plan(26);
insert into auth.users(id,aud,role,email,encrypted_password,email_confirmed_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at) values
 ('00000000-0000-0000-0000-0000000009d1','authenticated','authenticated','worker@example.test','',now(),'{}','{}',now(),now()),
 ('00000000-0000-0000-0000-0000000009d2','authenticated','authenticated','normal@example.test','',now(),'{}','{}',now(),now()),
 ('00000000-0000-0000-0000-0000000009d3','authenticated','authenticated','member@example.test','',now(),'{}','{}',now(),now());
insert into core.tenants(id,name,created_by) values ('9c000000-0000-0000-0000-00000000000c','Worker T','00000000-0000-0000-0000-0000000009d2');
insert into iam.memberships(id,tenant_id,user_id,member_role,status,email) values ('9c200000-0000-0000-0000-000000000001','9c000000-0000-0000-0000-00000000000c','00000000-0000-0000-0000-0000000009d3','employee','active','member@example.test');
insert into core.sites(id,tenant_id,name,code) values ('9c300000-0000-0000-0000-0000000000a1','9c000000-0000-0000-0000-00000000000c','S','WS');
-- the dedicated user is registered; a user with a membership is refused
insert into private.evidence_worker_users(user_id) values ('00000000-0000-0000-0000-0000000009d1');
select extensions.throws_ok($$insert into private.evidence_worker_users(user_id) values ('00000000-0000-0000-0000-0000000009d3')$$,'42501','evidence_worker_user_has_membership','R1 a user with a tenant membership cannot be registered as the Worker user');
select extensions.throws_ok($$insert into private.evidence_worker_users(user_id) values ('00000000-0000-0000-0000-0000000009d2')$$,'23505',null,'R2 only one Worker user can be registered');
-- fixtures: one evidence row (tenant data) and objects in three buckets
set local session_replication_role = replica;
insert into hse.evidence_files(id,tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,status,uploaded_by)
 values ('9c400000-0000-0000-0000-0000000000e1','9c000000-0000-0000-0000-00000000000c','9c300000-0000-0000-0000-0000000000a1','finding','9c500000-0000-0000-0000-0000000000f1','9c000000-0000-0000-0000-00000000000c/9c300000-0000-0000-0000-0000000000a1/e1.png','e1.png','image/png',10,'confirmed','00000000-0000-0000-0000-0000000009d2');
set local session_replication_role = origin;
insert into storage.buckets(id,name,public) values ('zz-other','zz-other',false) on conflict (id) do nothing;
insert into storage.objects(bucket_id,name,owner,owner_id,metadata) values
 ('sentriq-hse-evidence','t/s/ev1',null,null,'{}'),('sentriq-hse-evidence','t/s/ev2',null,null,'{}'),('sentriq-hse-quarantine','t/s/q1',null,null,'{}'),('zz-other','t/s/o1',null,null,'{}');
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.is((select count(*)::int from storage.objects where bucket_id='sentriq-hse-evidence'),2,'W1 positive control: the Worker user reads the evidence bucket');
select extensions.is((select count(*)::int from storage.objects where bucket_id='sentriq-hse-quarantine'),1,'W2 and the quarantine bucket');
select extensions.is((select count(*)::int from storage.objects where bucket_id='zz-other'),0,'W3 it does not see any other bucket');
select extensions.is(public.zz_rows($q$update storage.objects set name=name||'x' where bucket_id='zz-other'$q$),0,'W4 it cannot update an object in another bucket');
select extensions.is(public.zz_err($q$delete from storage.objects where bucket_id='zz-other'$q$),'ERR/42501/Direct deletion from storage tables is not allowed. Use the Storage API instead.','W5 it cannot delete an object in another bucket (SQL deletion blocked by the storage stack (42501))');
select extensions.throws_ok($$insert into storage.objects(bucket_id,name) values ('zz-other','t/s/o2')$$,'42501',null,'W6 it cannot write into another bucket');
select extensions.throws_ok($$insert into storage.objects(bucket_id,name) values ('sentriq-hse-evidence','t/s/ev3')$$,'42501',null,'W7 it cannot write into the evidence bucket (users upload there, the Worker does not)');
select extensions.lives_ok($$insert into storage.objects(bucket_id,name) values ('sentriq-hse-quarantine','t/s/q2')$$,'W8 it can write into the quarantine bucket (copy)');
select extensions.is(public.zz_rows($q$update storage.objects set bucket_id='sentriq-hse-quarantine' where bucket_id='sentriq-hse-evidence' and name='t/s/ev1'$q$),0,'W9 it cannot move an object that has no infected evidence row (089 binds the move to private.evidence_quarantine_due)');
select extensions.is(public.zz_rows($q$update storage.objects set bucket_id='sentriq-hse-evidence' where bucket_id='sentriq-hse-quarantine' and name='t/s/q1'$q$),0,'W10 it cannot move an object out of quarantine');
select extensions.is(public.zz_rows($q$update storage.objects set bucket_id='zz-other' where bucket_id='sentriq-hse-evidence' and name='t/s/ev2'$q$),0,'W11 it cannot move an evidence object into another bucket (no row is allowed to change)');
select extensions.is(public.zz_err($q$delete from storage.objects where bucket_id in ('sentriq-hse-evidence','sentriq-hse-quarantine') and name in ('t/s/ev2','t/s/q1')$q$),'ERR/42501/Direct deletion from storage tables is not allowed. Use the Storage API instead.','W12 it cannot delete objects that have no deletable evidence row (089; the stack blocks every direct delete before RLS)');
select extensions.is((select count(*)::int from hse.evidence_files),0,'W13 it cannot read another tenant row (hse.evidence_files)');
select extensions.is((select count(*)::int from core.tenants),0,'W14 it sees no tenant');
select extensions.throws_ok($$select api.evidence_get_download('9c000000-0000-0000-0000-00000000000c','9c400000-0000-0000-0000-0000000000e1')$$,'42501','insufficient_privilege','W15 the app function refuses it (no membership, no permission)');
select extensions.is((select private.is_platform_owner()),false,'W16 it is not a platform owner');
reset role;
select extensions.is((select count(*)::int from iam.memberships where user_id='00000000-0000-0000-0000-0000000009d1'),0,'W17 it has no membership (so the app guards refuse its login)');
-- a normal user (uploader of the row, no membership needed for this check) cannot touch quarantine
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d2',true); set local role authenticated;
select extensions.is((select count(*)::int from storage.objects where bucket_id='sentriq-hse-quarantine'),0,'U1 a normal user sees nothing in quarantine');
select extensions.throws_ok($$insert into storage.objects(bucket_id,name) values ('sentriq-hse-quarantine','t/s/u1')$$,'42501',null,'U2 a normal user cannot write into quarantine');
select extensions.is(public.zz_rows($q$update storage.objects set name=name||'x' where bucket_id='sentriq-hse-quarantine'$q$)::text||'/'||public.zz_err($q$delete from storage.objects where bucket_id='sentriq-hse-quarantine'$q$),'0/ERR/42501/Direct deletion from storage tables is not allowed. Use the Storage API instead.','U3 a normal user cannot update (0 rows) or delete (SQL deletion blocked by the storage stack (42501)) in quarantine');
reset role;
select extensions.is((select count(*)::int from pg_policies p where p.schemaname='storage' and p.tablename='objects' and 'authenticated'=any(p.roles) and (coalesce(p.qual,'')||coalesce(p.with_check,'')) like '%sentriq-hse-quarantine%' and (coalesce(p.qual,'')||coalesce(p.with_check,'')) not like '%is_evidence_worker%' and (coalesce(p.qual,'')||coalesce(p.with_check,'')) not like '%worker_may_%'),0,'U4 every policy that names the quarantine bucket also requires the Worker user');
select extensions.is((select count(*)::int from pg_policies p where p.schemaname='storage' and p.tablename='objects' and not ((coalesce(p.qual,'')||coalesce(p.with_check,'')) like '%bucket_id = ''sentriq-hse-evidence''%' or (coalesce(p.qual,'')||coalesce(p.with_check,'')) like '%is_evidence_worker%' or (coalesce(p.qual,'')||coalesce(p.with_check,'')) like '%worker_may_%')),0,'U5 no policy on storage.objects reaches any other bucket');
-- alert query (runbook, and the Worker's first call): a registered Worker user must have no membership. The guard trigger runs only at registry insert, so this is the ongoing check.
select extensions.is((select count(*)::int from private.evidence_worker_users w join iam.memberships m on m.user_id = w.user_id),0,'A1 alert query: the registered Worker user has no membership (0 rows)');
insert into iam.memberships(id,tenant_id,user_id,member_role,status,email) values ('9c200000-0000-0000-0000-000000000009','9c000000-0000-0000-0000-00000000000c','00000000-0000-0000-0000-0000000009d1','employee','active','w@test.invalid');
select extensions.is((select count(*)::int from private.evidence_worker_users w join iam.memberships m on m.user_id = w.user_id),1,'A2 positive control: after a membership is added later (the trigger does not fire) the alert query returns 1');
select * from extensions.finish();
rollback;

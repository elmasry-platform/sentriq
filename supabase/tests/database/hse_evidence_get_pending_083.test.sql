-- 083 DRAFT test: api.evidence_get_pending (read-only, uploader only, authenticated only). Needs 068 and the 083 file applied (or folded into 068).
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
select extensions.plan(25);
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
select extensions.lives_ok($$select set_config('t.p1',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','p1.png','image/png',10))->>'evidenceId'),true)$$,'setup p1: the intent is accepted');
select extensions.lives_ok($$select set_config('t.cf',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','cf.png','image/png',10))->>'evidenceId'),true)$$,'setup cf: the intent is accepted');
select extensions.lives_ok($$select set_config('t.rj',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','rj.png','image/png',10))->>'evidenceId'),true)$$,'setup rj: the intent is accepted');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c5',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.p5',(select (api.evidence_create_intent('9a000000-0000-0000-0000-00000000000a','finding','97000000-0000-0000-0000-0000000000a1','p5.png','image/png',10))->>'evidenceId'),true)$$,'setup p5: the intent is accepted');
reset role;
update hse.evidence_files set status='confirmed', confirmed_at=now() where id=current_setting('t.cf', true)::uuid;
update hse.evidence_files set status='rejected' where id=current_setting('t.rj', true)::uuid;
select set_config('t.aud',(select count(*) from audit.events)::text,true);
select set_config('t.efn',(select count(*) from hse.evidence_files)::text,true);
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.is(((api.evidence_get_pending('9a000000-0000-0000-0000-00000000000a',current_setting('t.p1', true)::uuid))->>'status'),'pending','P1 the uploader gets the status of its own pending file');
select extensions.is(((api.evidence_get_pending('9a000000-0000-0000-0000-00000000000a',current_setting('t.p1', true)::uuid))->>'fileName'),'p1.png','P2 file name');
select extensions.is(((api.evidence_get_pending('9a000000-0000-0000-0000-00000000000a',current_setting('t.p1', true)::uuid))->>'mimeType'),'image/png','P3 declared mime type');
select extensions.is(((api.evidence_get_pending('9a000000-0000-0000-0000-00000000000a',current_setting('t.p1', true)::uuid))->>'sizeBytes'),'10','P4 size');
select extensions.is(((api.evidence_get_pending('9a000000-0000-0000-0000-00000000000a',current_setting('t.p1', true)::uuid))->>'storageKey'),(select storage_key from (select storage_key from hse.evidence_files where id=current_setting('t.p1', true)::uuid) q),'P5 the object name equals the row key');
select extensions.is((select array(select jsonb_object_keys(api.evidence_get_pending('9a000000-0000-0000-0000-00000000000a',current_setting('t.p1', true)::uuid)) order by 1)),array['fileName','mimeType','sizeBytes','status','storageKey'],'P6 exactly five keys (no hash, no scan state, no ids of others)');
select extensions.is(((api.evidence_get_pending('9a000000-0000-0000-0000-00000000000a',current_setting('t.cf', true)::uuid))->>'status'),'confirmed','P7 a confirmed file: the status is returned as is (the Backend refuses it)');
select extensions.is(((api.evidence_get_pending('9a000000-0000-0000-0000-00000000000a',current_setting('t.rj', true)::uuid))->>'status'),'rejected','P8 a rejected file: the status is returned as is');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c5',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_get_pending('9a000000-0000-0000-0000-00000000000a',current_setting('t.p1', true)::uuid) $$,'22023','evidence_not_found','P9 another uploader of the same tenant and site: evidence_not_found');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c3',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_get_pending('9a000000-0000-0000-0000-00000000000a',current_setting('t.p1', true)::uuid) $$,'22023','evidence_not_found','P10 a reader: evidence_not_found');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c4',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_get_pending('9a000000-0000-0000-0000-00000000000a',current_setting('t.p1', true)::uuid) $$,'22023','evidence_not_found','P11 an uploader of another tenant: evidence_not_found');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c2',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_get_pending('9b000000-0000-0000-0000-00000000000b',current_setting('t.p1', true)::uuid) $$,'22023','evidence_not_found','P12 the right id with another tenant id: evidence_not_found');
select extensions.throws_ok($$ select api.evidence_get_pending('9a000000-0000-0000-0000-00000000000a','9a000000-0000-0000-0000-00000000dead') $$,'22023','evidence_not_found','P13 an unknown id gives the same evidence_not_found (no id oracle)');
reset role; set local role anon;
select extensions.throws_ok($$ select api.evidence_get_pending('9a000000-0000-0000-0000-00000000000a',current_setting('t.p1', true)::uuid) $$,'42501','permission denied for function evidence_get_pending','P15 anon is refused');
reset role; set local role service_role;
select extensions.throws_ok($$ select api.evidence_get_pending('9a000000-0000-0000-0000-00000000000a',current_setting('t.p1', true)::uuid) $$,'42501','permission denied for function evidence_get_pending','P16 service_role is refused (it has no grant)');
reset role;
select extensions.is((select count(*)::text from audit.events),current_setting('t.aud'),'P14 no audit row was written by all the calls above');
select extensions.is((select count(*)::text from hse.evidence_files),current_setting('t.efn'),'P17 no evidence row was added or removed by the calls above');
select extensions.is((select has_function_privilege('authenticated','api.evidence_get_pending(uuid,uuid)','execute')),true,'P18 authenticated has execute');
select extensions.is((select p.prosecdef from pg_proc p where p.oid='api.evidence_get_pending(uuid,uuid)'::regprocedure),true,'P19 security definer');
select extensions.is((select p.proconfig::text from pg_proc p where p.oid='api.evidence_get_pending(uuid,uuid)'::regprocedure),'{"search_path=\"\""}','P20 search_path is empty');
delete from iam.membership_roles where membership_id='92000000-0000-0000-0000-000000000004';
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c5',true); set local role authenticated;
select extensions.throws_ok($$ select api.evidence_get_pending('9a000000-0000-0000-0000-00000000000a',current_setting('t.p5', true)::uuid) $$,'42501','insufficient_privilege','P21 an uploader who lost the upload permission gets 42501 (same check as confirm)');
reset role;
select * from extensions.finish();
rollback;

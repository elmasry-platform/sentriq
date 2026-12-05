-- 070 (HSE M04 gaps): review queue view, flagged ids and photo refs in views, findings read for review-key holders. Embeds the rollback and the migration. Needs 068 applied. Rolled back at the end.
begin;
select extensions.plan(22);
grant usage on schema extensions to anon, authenticated, service_role;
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
grant execute on all functions in schema extensions to anon, authenticated, service_role;
reset role;
insert into auth.users(id) values ('00000000-0000-0000-0000-0000000009d1'),('00000000-0000-0000-0000-0000000009e3'),('00000000-0000-0000-0000-0000000009e4'),('00000000-0000-0000-0000-0000000009e5'),('00000000-0000-0000-0000-0000000009e6') on conflict do nothing;
insert into iam.memberships(id,tenant_id,user_id,member_role,status) values ('92000000-0000-0000-0000-0000000000a9','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009d1','company_superadmin','active'),('92000000-0000-0000-0000-0000000000b3','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009e3','employee','active'),('92000000-0000-0000-0000-0000000000b4','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009e4','employee','active'),('92000000-0000-0000-0000-0000000000b5','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009e5','employee','active'),('92000000-0000-0000-0000-0000000000b6','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009e6','employee','active');
set local session_replication_role = replica;
insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,status,current_stage,answers,submitted_at)
 select '95000000-0000-0000-0000-000000000001','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1',v.id,'Q1','92000000-0000-0000-0000-0000000000a9','submitted','reviewer_1','[]'::jsonb,now()-interval '5 hours' from hse.form_versions v where v.template_id='94000000-0000-0000-0000-0000000000a1' limit 1;
insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,status,current_stage,answers)
 select '95000000-0000-0000-0000-000000000002','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1',v.id,'Q2 draft','92000000-0000-0000-0000-0000000000a9','draft','reviewer_1','[]'::jsonb from hse.form_versions v where v.template_id='94000000-0000-0000-0000-0000000000a1' limit 1;
insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,status,current_stage,answers,submitted_at)
 select '95000000-0000-0000-0000-000000000003','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1',v.id,'Q3 other','92000000-0000-0000-0000-0000000000a9','in_review','reviewer_1','[]'::jsonb,now() from hse.form_versions v where v.template_id='94000000-0000-0000-0000-0000000000a1' limit 1;
insert into hse.findings(id,tenant_id,site_id,inspection_id,question_id,title,description,priority,status,created_by,photo_refs) values
 ('96000000-0000-0000-0000-000000000001','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','95000000-0000-0000-0000-000000000001','q1','Finding one','d','high','open','00000000-0000-0000-0000-0000000009d1',array['ph-1','ph-2']),
 ('96000000-0000-0000-0000-000000000002','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','95000000-0000-0000-0000-000000000003','q1','Finding two (other inspection)','d','low','open','00000000-0000-0000-0000-0000000009d1','{}'),
 ('96000000-0000-0000-0000-000000000003','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','95000000-0000-0000-0000-000000000002','q1','Finding three (draft inspection)','d','low','open','00000000-0000-0000-0000-0000000009d1','{}');
insert into hse.inspection_reviews(id,tenant_id,inspection_id,stage,decision,actor_user_id,reason,revision,flagged_question_ids)
 values ('97000000-0000-0000-0000-000000000001','9a000000-0000-0000-0000-00000000000a','95000000-0000-0000-0000-000000000001','reviewer_1','returned','00000000-0000-0000-0000-0000000009d1','needs work now',1,array['q1','q2']);
set local session_replication_role = origin;
reset role;
insert into iam.site_access(tenant_id,membership_id,site_id,granted_by) values ('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-0000000000b3','93000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000009d1'),('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-0000000000b4','93000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000009d1'),('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-0000000000b5','93000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000009d1'),('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-0000000000b6','93000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000009d1');
insert into iam.org_unit_access(tenant_id,membership_id,org_unit_id,granted_by) select '9a000000-0000-0000-0000-00000000000a',m,s.org_unit_id,'00000000-0000-0000-0000-0000000009d1' from core.sites s, (values ('92000000-0000-0000-0000-0000000000b3'::uuid),('92000000-0000-0000-0000-0000000000b4'::uuid),('92000000-0000-0000-0000-0000000000b5'::uuid),('92000000-0000-0000-0000-0000000000b6'::uuid)) v(m) where s.id='93000000-0000-0000-0000-0000000000a1' and s.org_unit_id is not null;
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true);
insert into iam.member_permission_decisions(tenant_id,membership_id,permission_key,decision,scope_kind,task_kind,task_id,can_read,granted_by,reason)
 values ('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-0000000000b3','hse.inspections.review','allow','assigned_task','review','95000000-0000-0000-0000-000000000001',true,'00000000-0000-0000-0000-0000000009d1','test review task');
insert into iam.member_permission_decisions(tenant_id,membership_id,permission_key,decision,scope_kind,task_kind,task_id,can_read,granted_by,reason)
 values ('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-0000000000b5','hse.inspections.review.reviewer_1','allow','assigned_task','review','95000000-0000-0000-0000-000000000001',true,'00000000-0000-0000-0000-0000000009d1','test stage key');
insert into iam.member_permission_decisions(tenant_id,membership_id,permission_key,decision,scope_kind,site_id,can_read,granted_by,reason)
 values ('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-0000000000b6','hse.findings.read','allow','site','93000000-0000-0000-0000-0000000000a1',true,'00000000-0000-0000-0000-0000000009d1','test findings read');
insert into iam.task_assignments(tenant_id,membership_id,task_kind,task_id,assigned_by,site_id) values ('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-0000000000b3','review','95000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000009d1','93000000-0000-0000-0000-0000000000a1'),('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-0000000000b5','review','95000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000009d1','93000000-0000-0000-0000-0000000000a1');
reset role;
-- BEGIN EMBEDDED 070 ROLLBACK
-- Rollback of 070. Restores the 067 findings read policy and the previous views. No data is lost.
drop policy if exists findings_read on hse.findings;
create policy findings_read on hse.findings for select to authenticated using (
  private.can_access_hse(tenant_id, 'hse.findings.read', site_id)
  or private.can_access_hse(tenant_id, 'hse.findings.manage', site_id));
drop view if exists api.v_review_queue;
drop function if exists private.template_title(uuid, uuid);
drop view if exists api.v_findings;
create view api.v_findings with (security_invoker = true) as
select id, tenant_id as "workspaceId", site_id as "siteId", inspection_id as "inspectionId", question_id as "questionId",
       title, description, priority, status, created_at as "createdAt"
  from hse.findings;
drop view if exists api.v_inspection_reviews;
create view api.v_inspection_reviews with (security_invoker = true) as
select id, tenant_id as "workspaceId", inspection_id as "inspectionId", stage, decision, actor_user_id as "actorId",
       reason, revision, created_at as at
  from hse.inspection_reviews;
grant select on api.v_findings, api.v_inspection_reviews to authenticated;
-- END EMBEDDED 070 ROLLBACK
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009e3',true); set local role authenticated;
select extensions.is(((select count(*)::int from hse.inspections where id='95000000-0000-0000-0000-000000000001')),1,'B1 positive control: the reviewer sees the assigned inspection');
select extensions.is(((select count(*)::int from api.v_findings)),0,'B2 before 070: a reviewer with only the review key sees no findings');
reset role;
-- BEGIN EMBEDDED 070
-- 070 (HSE M04 gaps): review queue view, flagged question ids and photo refs in views, findings read for reviewers.
-- Views and one read policy only. No table change, no iam change, no new permission key.

-- 1. Review queue. The template title comes from a small definer helper, because a reviewer cannot read form_templates directly.
create or replace function private.template_title(p_tenant_id uuid, p_template_id uuid) returns jsonb
language sql stable security definer set search_path = '' as $f$
  select t.title from hse.form_templates t where t.tenant_id = p_tenant_id and t.id = p_template_id
$f$;
revoke all on function private.template_title(uuid, uuid) from public;
grant execute on function private.template_title(uuid, uuid) to authenticated;

-- Review queue: submitted and in_review inspections the caller may see (inspections RLS applies).
create or replace view api.v_review_queue with (security_invoker = true) as
select i.id,
       i.tenant_id as "workspaceId",
       i.site_id as "siteId",
       i.template_id as "templateId",
       private.template_title(i.tenant_id, i.template_id) as "templateTitle",
       i.title,
       i.status,
       i.current_stage as "currentStage",
       i.inspector_membership_id as "inspectorMembershipId",
       i.revision,
       i.submitted_at as "submittedAt",
       floor(extract(epoch from (now() - i.submitted_at)) / 3600)::integer as "waitingHours",
       (private.can_access_hse(i.tenant_id, 'hse.inspections.review', i.site_id, false, 'review', i.id)
        or private.can_access_hse(i.tenant_id, 'hse.inspections.review.' || i.current_stage, i.site_id, false, 'review', i.id)) as "assignedToMe"
  from hse.inspections i
 where i.status in ('submitted', 'in_review');
grant select on api.v_review_queue to authenticated;

-- 2a. Reviews view gets the flagged question ids (new column at the end).
create or replace view api.v_inspection_reviews with (security_invoker = true) as
select id,
       tenant_id as "workspaceId",
       inspection_id as "inspectionId",
       stage,
       decision,
       actor_user_id as "actorId",
       reason,
       revision,
       created_at as at,
       flagged_question_ids as "flaggedQuestionIds"
  from hse.inspection_reviews;

-- 2b. Findings view gets the photo refs (new column at the end).
create or replace view api.v_findings with (security_invoker = true) as
select id,
       tenant_id as "workspaceId",
       site_id as "siteId",
       inspection_id as "inspectionId",
       question_id as "questionId",
       title,
       description,
       priority,
       status,
       created_at as "createdAt",
       photo_refs as "photoRefs"
  from hse.findings;

-- 3. A reviewer with only the review key reads the findings of the inspections they can review.
drop policy if exists findings_read on hse.findings;
create policy findings_read on hse.findings for select to authenticated using (
  private.can_access_hse(tenant_id, 'hse.findings.read', site_id)
  or private.can_access_hse(tenant_id, 'hse.findings.manage', site_id)
  or (exists (
        select 1 from hse.inspections i
         where i.tenant_id = findings.tenant_id and i.id = findings.inspection_id
           and (private.can_access_hse(i.tenant_id, 'hse.inspections.review', i.site_id, false, 'review', i.id)
             or private.can_access_hse(i.tenant_id, 'hse.inspections.review.' || i.current_stage, i.site_id, false, 'review', i.id)))));
-- END EMBEDDED 070
reset role;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009e3',true); set local role authenticated;
select extensions.is(((select count(*)::int from api.v_findings)),1,'F1 after 070: the reviewer sees the finding of the inspection they review');
select extensions.is(((select string_agg(id::text,',') from api.v_findings)),'96000000-0000-0000-0000-000000000001','F2 and only that one (not the other inspection, not the draft one)');
select extensions.is(((select string_agg("photoRefs"::text,';') from api.v_findings where id='96000000-0000-0000-0000-000000000001')),'{ph-1,ph-2}','F3 v_findings returns photoRefs');
select extensions.is(((select count(*)::int from hse.findings where id='96000000-0000-0000-0000-000000000002')),0,'F4 the finding of an inspection they do not review stays hidden');
select extensions.is(((select count(*)::int from hse.findings where id='96000000-0000-0000-0000-000000000003')),0,'F5 a finding of a draft inspection stays hidden');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009e5',true); set local role authenticated;
select extensions.is(((select count(*)::int from api.v_findings)),1,'F9 a reviewer holding only the stage key reads the finding of the inspection');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009e6',true); set local role authenticated;
select extensions.is(((select count(*)::int from api.v_findings where -- 202612040003: finding …03 belongs to a Draft inspection of another inspector, so a findings.read holder no longer reads it (was 3).
id in ('96000000-0000-0000-0000-000000000001','96000000-0000-0000-0000-000000000002','96000000-0000-0000-0000-000000000003'))),2,'F10 a holder of findings.read still reads the site findings of submitted inspections (old path kept); the finding of another inspector''s draft (…03) is no longer readable (202612040003)');
reset role;
select extensions.is(((private.template_title('9b000000-0000-0000-0000-00000000000b','94000000-0000-0000-0000-0000000000a1') is null)::text),'true','T1 the title helper does not cross tenants');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009e4',true); set local role authenticated;
select extensions.is(((select count(*)::int from api.v_findings)),0,'F7 negative control: an employee with no key sees no findings');
select extensions.is(((select count(*)::int from api.v_review_queue)),0,'Q1 negative control: an employee with no key sees an empty queue');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009e3',true); set local role authenticated;
select extensions.is(((select count(*)::int from api.v_review_queue)),1,'Q2 the reviewer sees only the inspection they review in the queue');
select extensions.is(((select "assignedToMe"::text||'/'||"templateTitle"||'/'||status||'/'||"currentStage" from api.v_review_queue)),('true/'||'{"en": "T"}'||'/submitted/reviewer_1'),'Q3 queue row: assignedToMe, template title, status and stage');
select extensions.is(((select ("waitingHours" between 4 and 6)::text from api.v_review_queue)),'true','Q4 waitingHours counts from submittedAt (5 hours)');
select extensions.is(((select "flaggedQuestionIds"::text from api.v_inspection_reviews where "inspectionId"='95000000-0000-0000-0000-000000000001')),'{q1,q2}','V1 v_inspection_reviews returns flaggedQuestionIds');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.is(((select count(*)::int from api.v_review_queue where id in ('95000000-0000-0000-0000-000000000001','95000000-0000-0000-0000-000000000002','95000000-0000-0000-0000-000000000003'))),2,'Q5 a manager sees the submitted and the in_review inspection, not the draft');
select extensions.is(((select count(*)::int from api.v_review_queue where "assignedToMe" and id in ('95000000-0000-0000-0000-000000000001','95000000-0000-0000-0000-000000000002','95000000-0000-0000-0000-000000000003'))),2,'Q6 superadmin is assigned to both by default');
select extensions.is(((select count(*)::int from api.v_findings where id in ('96000000-0000-0000-0000-000000000001','96000000-0000-0000-0000-000000000002','96000000-0000-0000-0000-000000000003'))),3,'F8 a manager still sees all 3 findings');
reset role;
-- BEGIN EMBEDDED 070 ROLLBACK
-- Rollback of 070. Restores the 067 findings read policy and the previous views. No data is lost.
drop policy if exists findings_read on hse.findings;
create policy findings_read on hse.findings for select to authenticated using (
  private.can_access_hse(tenant_id, 'hse.findings.read', site_id)
  or private.can_access_hse(tenant_id, 'hse.findings.manage', site_id));
drop view if exists api.v_review_queue;
drop function if exists private.template_title(uuid, uuid);
drop view if exists api.v_findings;
create view api.v_findings with (security_invoker = true) as
select id, tenant_id as "workspaceId", site_id as "siteId", inspection_id as "inspectionId", question_id as "questionId",
       title, description, priority, status, created_at as "createdAt"
  from hse.findings;
drop view if exists api.v_inspection_reviews;
create view api.v_inspection_reviews with (security_invoker = true) as
select id, tenant_id as "workspaceId", inspection_id as "inspectionId", stage, decision, actor_user_id as "actorId",
       reason, revision, created_at as at
  from hse.inspection_reviews;
grant select on api.v_findings, api.v_inspection_reviews to authenticated;
-- END EMBEDDED 070 ROLLBACK
select extensions.is(((to_regclass('api.v_review_queue') is null)::text),'true','Z1 rollback drops the queue view');
select extensions.is(((select count(*)::int from information_schema.columns where table_schema='api' and ((table_name='v_findings' and column_name='photoRefs') or (table_name='v_inspection_reviews' and column_name='flaggedQuestionIds')))),0,'Z2 rollback restores the previous view columns');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009e3',true); set local role authenticated;
select extensions.is(((select count(*)::int from api.v_findings)),0,'Z3 rollback restores the old findings read rule');
reset role;
select * from extensions.finish();
rollback;

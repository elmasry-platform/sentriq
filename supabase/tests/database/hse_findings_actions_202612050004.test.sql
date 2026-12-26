-- 202612050004 hse_findings_actions: pgTAP security & functional regression suite for
-- findings derivation on submit (202612050004), action write RPCs + iam.task_assignments sync,
-- assignee-ownership enforcement in private.guard_action_update() (F-DB-04), history read access
-- in updates_read (F-DB-05), hierarchy-safe private.actor_display_name (F-DB-03 / 202612050005),
-- and SECURITY INVOKER dashboard/report aggregates (202612050006 / 202612050007).
begin;
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
select extensions.plan(38);

insert into auth.users(id,aud,role,email,email_confirmed_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at) values
 ('f5000000-0000-0000-0000-000000000001','authenticated','authenticated','fa-owner@example.test',now(),'{}','{}',now(),now()),
 ('f5000000-0000-0000-0000-000000000002','authenticated','authenticated','fa-sa@example.test',now(),'{}','{}',now(),now()),
 ('f5000000-0000-0000-0000-000000000003','authenticated','authenticated','fa-ca@example.test',now(),'{}','{}',now(),now()),
 ('f5000000-0000-0000-0000-000000000004','authenticated','authenticated','fa-insp@example.test',now(),'{}','{}',now(),now()),
 ('f5000000-0000-0000-0000-000000000005','authenticated','authenticated','fa-empa@example.test',now(),'{}','{}',now(),now()),
 ('f5000000-0000-0000-0000-000000000006','authenticated','authenticated','fa-empb@example.test',now(),'{}','{}',now(),now()),
 ('f5000000-0000-0000-0000-000000000007','authenticated','authenticated','fa-empc@example.test',now(),'{}','{}',now(),now()),
 ('f5000000-0000-0000-0000-000000000008','authenticated','authenticated','fa-rev@example.test',now(),'{}','{}',now(),now()),
 ('f5000000-0000-0000-0000-000000000009','authenticated','authenticated','fa-mgr@example.test',now(),'{}','{}',now(),now()),
 ('f5000000-0000-0000-0000-000000000010','authenticated','authenticated','fa-other@example.test',now(),'{}','{}',now(),now());

select private.bootstrap_platform_owner('f5000000-0000-0000-0000-000000000001');
select set_config('request.jwt.claim.sub','f5000000-0000-0000-0000-000000000001',true);
select set_config('request.jwt.claim.role','authenticated',true);

insert into core.tenants(id,name,created_by) values
 ('f5100000-0000-0000-0000-00000000000a','FA Tenant A','f5000000-0000-0000-0000-000000000001'),
 ('f5100000-0000-0000-0000-00000000000b','FA Tenant B','f5000000-0000-0000-0000-000000000001');

insert into iam.memberships(id,tenant_id,user_id,member_role,status,email,display_name) values
 ('f5200000-0000-0000-0000-000000000002','f5100000-0000-0000-0000-00000000000a','f5000000-0000-0000-0000-000000000002','company_superadmin','active','fa-sa@example.test',null),
 ('f5200000-0000-0000-0000-000000000003','f5100000-0000-0000-0000-00000000000a','f5000000-0000-0000-0000-000000000003','company_admin','active','fa-ca@example.test',null),
 ('f5200000-0000-0000-0000-000000000004','f5100000-0000-0000-0000-00000000000a','f5000000-0000-0000-0000-000000000004','employee','active','fa-insp@example.test','Inspector One'),
 ('f5200000-0000-0000-0000-000000000005','f5100000-0000-0000-0000-00000000000a','f5000000-0000-0000-0000-000000000005','employee','active','fa-empa@example.test',null),
 ('f5200000-0000-0000-0000-000000000006','f5100000-0000-0000-0000-00000000000a','f5000000-0000-0000-0000-000000000006','employee','active','fa-empb@example.test',null),
 ('f5200000-0000-0000-0000-000000000007','f5100000-0000-0000-0000-00000000000a','f5000000-0000-0000-0000-000000000007','employee','active','fa-empc@example.test',null),
 ('f5200000-0000-0000-0000-000000000008','f5100000-0000-0000-0000-00000000000a','f5000000-0000-0000-0000-000000000008','employee','active','fa-rev@example.test','Closure Rev'),
 ('f5200000-0000-0000-0000-000000000009','f5100000-0000-0000-0000-00000000000a','f5000000-0000-0000-0000-000000000009','employee','active','fa-mgr@example.test','Action Mgr'),
 ('f5200000-0000-0000-0000-000000000010','f5100000-0000-0000-0000-00000000000b','f5000000-0000-0000-0000-000000000010','company_superadmin','active','fa-other@example.test',null);

insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment) values
 ('f5100000-0000-0000-0000-00000000000a','hse',now()-interval '1 day',now()+interval '30 days','f5000000-0000-0000-0000-000000000001','FA fixture','complimentary'),
 ('f5100000-0000-0000-0000-00000000000b','hse',now()-interval '1 day',now()+interval '30 days','f5000000-0000-0000-0000-000000000001','FA fixture','complimentary');

insert into core.sites(id,tenant_id,name,code) values
 ('f5300000-0000-0000-0000-0000000000a1','f5100000-0000-0000-0000-00000000000a','FA Site A','FAA'),
 ('f5300000-0000-0000-0000-0000000000b1','f5100000-0000-0000-0000-00000000000b','FA Site B','FAB');

insert into iam.site_access(tenant_id,membership_id,site_id,granted_by)
select 'f5100000-0000-0000-0000-00000000000a',m,'f5300000-0000-0000-0000-0000000000a1','f5000000-0000-0000-0000-000000000001'
from unnest(array[
  'f5200000-0000-0000-0000-000000000003'::uuid,
  'f5200000-0000-0000-0000-000000000004'::uuid,
  'f5200000-0000-0000-0000-000000000005'::uuid,
  'f5200000-0000-0000-0000-000000000006'::uuid,
  'f5200000-0000-0000-0000-000000000007'::uuid,
  'f5200000-0000-0000-0000-000000000008'::uuid,
  'f5200000-0000-0000-0000-000000000009'::uuid
]) as v(m);

insert into iam.org_unit_access(tenant_id,membership_id,org_unit_id,granted_by)
select s.tenant_id,v.m,s.org_unit_id,'f5000000-0000-0000-0000-000000000001'
from core.sites s,
unnest(array[
  'f5200000-0000-0000-0000-000000000003'::uuid,
  'f5200000-0000-0000-0000-000000000004'::uuid,
  'f5200000-0000-0000-0000-000000000005'::uuid,
  'f5200000-0000-0000-0000-000000000006'::uuid,
  'f5200000-0000-0000-0000-000000000007'::uuid,
  'f5200000-0000-0000-0000-000000000008'::uuid,
  'f5200000-0000-0000-0000-000000000009'::uuid
]) as v(m)
where s.id='f5300000-0000-0000-0000-0000000000a1' and s.org_unit_id is not null;

-- Functional roles for employee personas
insert into iam.roles(tenant_id,role_key,label,role_family,created_by) values
 ('f5100000-0000-0000-0000-00000000000a','fa_insp','FA Inspector','employee','f5000000-0000-0000-0000-000000000001'),
 ('f5100000-0000-0000-0000-00000000000a','fa_empa','FA Emp A','employee','f5000000-0000-0000-0000-000000000001'),
 ('f5100000-0000-0000-0000-00000000000a','fa_empb','FA Emp B','employee','f5000000-0000-0000-0000-000000000001'),
 ('f5100000-0000-0000-0000-00000000000a','fa_empc','FA Emp C','employee','f5000000-0000-0000-0000-000000000001'),
 ('f5100000-0000-0000-0000-00000000000a','fa_rev','FA Closure Rev','employee','f5000000-0000-0000-0000-000000000001'),
 ('f5100000-0000-0000-0000-00000000000a','fa_mgr','FA Action Mgr','employee','f5000000-0000-0000-0000-000000000001');

insert into iam.role_permissions(role_id,permission_key,scope_kind,can_read,can_write)
select r.id,p.k,p.sc,true,p.w
from iam.roles r
join (values
 ('fa_insp','hse.inspections.create','tenant',true),
 ('fa_insp','hse.inspections.read','tenant',false),
 ('fa_insp','hse.findings.read','tenant',false),
 ('fa_empa','hse.actions.update_assigned','assigned_task',true),
 ('fa_empa','hse.actions.read','assigned_task',false),
 ('fa_empb','hse.actions.update_assigned','tenant',true),
 ('fa_empb','hse.actions.read','tenant',false),
 ('fa_empc','hse.actions.update_assigned','tenant',true),
 ('fa_rev','hse.actions.close_review','tenant',true),
 ('fa_mgr','hse.actions.manage','tenant',true),
 ('fa_mgr','hse.findings.manage','tenant',true),
 ('fa_mgr','hse.findings.read','tenant',false),
 ('fa_mgr','hse.dashboard.read','tenant',false),
 ('fa_mgr','hse.reports.read','tenant',false), -- SEC-06: the two reports require it
 ('fa_mgr','hse.inspections.read','tenant',false)
) p(rk,k,sc,w) on p.rk=r.role_key
where r.tenant_id='f5100000-0000-0000-0000-00000000000a';

insert into iam.role_versions(tenant_id,role_id,version_no,role_family,status,created_by,published_at)
select tenant_id,id,1,role_family,'published','f5000000-0000-0000-0000-000000000001',now()
from iam.roles where tenant_id='f5100000-0000-0000-0000-00000000000a' and role_key like 'fa\_%';

alter table iam.role_version_permissions disable trigger role_version_permission_immutable;
insert into iam.role_version_permissions(role_version_id,permission_key,scope_kind,can_read,can_write)
select rv.id,rp.permission_key,rp.scope_kind,rp.can_read,rp.can_write
from iam.role_versions rv
join iam.role_permissions rp on rp.role_id=rv.role_id
join iam.roles r on r.id=rv.role_id
where r.tenant_id='f5100000-0000-0000-0000-00000000000a' and r.role_key like 'fa\_%';
alter table iam.role_version_permissions enable trigger role_version_permission_immutable;

insert into iam.membership_roles(tenant_id,membership_id,role_id,role_version_id,granted_by)
select r.tenant_id,m.id,r.id,rv.id,'f5000000-0000-0000-0000-000000000001'
from iam.roles r
join iam.role_versions rv on rv.role_id=r.id and rv.version_no=1
join iam.memberships m on m.tenant_id=r.tenant_id and m.email='fa-'||substr(r.role_key,4)||'@example.test'
where r.tenant_id='f5100000-0000-0000-0000-00000000000a' and r.role_key like 'fa\_%';

-- Grant company_admin (ca_mem) actions.read and explicit independent final_reviewer at site A
select set_config('sentriq.migration_runner','on',true);
insert into iam.member_permission_decisions(tenant_id,membership_id,permission_key,decision,scope_kind,site_id,can_read,can_write,granted_by,reason) values
 ('f5100000-0000-0000-0000-00000000000a','f5200000-0000-0000-0000-000000000003','hse.actions.read','allow','site','f5300000-0000-0000-0000-0000000000a1',true,false,'f5000000-0000-0000-0000-000000000001','FA CA fixture'),
 ('f5100000-0000-0000-0000-00000000000a','f5200000-0000-0000-0000-000000000003','hse.inspections.review.final_reviewer','allow','site','f5300000-0000-0000-0000-0000000000a1',true,true,'f5000000-0000-0000-0000-000000000001','FA default reviewer fixture');
select set_config('sentriq.migration_runner','off',true);

-- Form template, version, draft inspection to submit, and confidential draft inspection
set local session_replication_role = replica;
insert into hse.form_templates(id,tenant_id,title,category,status,revision,definition,owner_membership_id,created_by) values
 ('f5400000-0000-0000-0000-000000000001','f5100000-0000-0000-0000-00000000000a','{"en":"Safety Walk"}','Safety','published',1,'{}','f5200000-0000-0000-0000-000000000002','f5000000-0000-0000-0000-000000000001');

insert into hse.form_versions(id,tenant_id,template_id,version,snapshot,published_by) values
 ('f5500000-0000-0000-0000-000000000001','f5100000-0000-0000-0000-00000000000a','f5400000-0000-0000-0000-000000000001',1,
  $${
    "definition": {
      "questions": [
        {
          "id": "q1",
          "type": "single_select",
          "title": {"en": "Panel cover intact?"},
          "config": {
            "choices": [
              {"id": "c_bad", "label": {"en": "Exposed live wire"}, "finding": true, "score": 0},
              {"id": "c_ok", "label": {"en": "Covered"}, "finding": false, "score": 10}
            ]
          }
        },
        {
          "id": "q2",
          "type": "multi_select",
          "title": {"en": "Machine guards"},
          "scoring": {"weight": 5},
          "config": {
            "choices": [
              {"id": "m_bad", "label": {"en": "Missing guard"}, "finding": true},
              {"id": "m_ok", "label": {"en": "Interlock working"}, "finding": false}
            ]
          }
        },
        {
          "id": "q3",
          "type": "boolean",
          "title": {"en": "Exit clear?"},
          "config": {
            "findingOn": true,
            "noMeaning": "negative",
            "yesLabel": {"en": "Clear"},
            "noLabel": {"en": "Blocked exit"}
          }
        }
      ]
    }
  }$$::jsonb,
  'f5000000-0000-0000-0000-000000000001');

insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,status,answers,revision,current_stage,submitted_at) values
 ('f5600000-0000-0000-0000-000000000001','f5100000-0000-0000-0000-00000000000a','f5300000-0000-0000-0000-0000000000a1','f5400000-0000-0000-0000-000000000001','f5500000-0000-0000-0000-000000000001','Submit Walk','f5200000-0000-0000-0000-000000000004','draft',
  '[{"questionId":"q1","value":"c_bad"},{"questionId":"q2","value":["m_bad","m_ok"]},{"questionId":"q3","value":false}]'::jsonb,1,null,null),
 ('f5600000-0000-0000-0000-000000000002','f5100000-0000-0000-0000-00000000000a','f5300000-0000-0000-0000-0000000000a1','f5400000-0000-0000-0000-000000000001','f5500000-0000-0000-0000-000000000001','Secret Draft','f5200000-0000-0000-0000-000000000004','draft','[]'::jsonb,1,null,null);

insert into hse.findings(id,tenant_id,site_id,inspection_id,question_id,title,description,priority,status,created_by) values
 ('f5700000-0000-0000-0000-000000000099','f5100000-0000-0000-0000-00000000000a','f5300000-0000-0000-0000-0000000000a1','f5600000-0000-0000-0000-000000000002','q1','Secret Draft Finding','Hidden','high','open','f5000000-0000-0000-0000-000000000004');
set local session_replication_role = origin;

create temporary table fa_state(act1 uuid, act2 uuid, find2 uuid) on commit drop;
grant select,insert,update on table pg_temp.fa_state to authenticated;
insert into pg_temp.fa_state values (null, null, null);

-- 1) Inspector submits inspection -> inspection_derive_findings fires
reset role; select set_config('request.jwt.claim.sub','f5000000-0000-0000-0000-000000000004',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$update hse.inspections set status='submitted', revision=revision+1 where id='f5600000-0000-0000-0000-000000000001'$$,'FA01 inspector submits inspection and trigger derives findings');
select extensions.is((select count(*)::int from hse.findings where inspection_id='f5600000-0000-0000-0000-000000000001'),3,'FA02 exactly 3 findings derived (single_select, multi_select, negative boolean)');
select extensions.is((select string_agg(question_id||':'||priority||':'||coalesce(description,''),',' order by question_id) from hse.findings where inspection_id='f5600000-0000-0000-0000-000000000001'),'q1:critical:Exposed live wire,q2:high:Missing guard,q3:medium:Blocked exit','FA03 derived finding severities and descriptions match choice scores, weights, and boolean labels');

reset role;
select extensions.is(private.derive_inspection_findings('f5100000-0000-0000-0000-00000000000a','f5600000-0000-0000-0000-000000000001','f5000000-0000-0000-0000-000000000004'),0,'FA04 derive_inspection_findings is idempotent when called again');
update pg_temp.fa_state set find2 = (select id from hse.findings where inspection_id='f5600000-0000-0000-0000-000000000001' and question_id='q2');

-- 2) Manager tests draft finding denial & api.action_create + iam.task_assignments sync
select set_config('request.jwt.claim.sub','f5000000-0000-0000-0000-000000000009',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.action_create('f5100000-0000-0000-0000-00000000000a','f5700000-0000-0000-0000-000000000099','f5200000-0000-0000-0000-000000000005')$$,'22023','finding_not_found','FA05 api.action_create refuses finding on another inspectors draft inspection');
select extensions.lives_ok($$update pg_temp.fa_state set act1 = api.action_create('f5100000-0000-0000-0000-00000000000a',(select id from hse.findings where inspection_id='f5600000-0000-0000-0000-000000000001' and question_id='q1'),'f5200000-0000-0000-0000-000000000005')$$,'FA06 manager creates corrective action for emp_a');
select extensions.is((select status from hse.findings where inspection_id='f5600000-0000-0000-0000-000000000001' and question_id='q1'),'action_created','FA07 finding status advances to action_created');
reset role;
select extensions.is((select count(*)::int from iam.task_assignments where tenant_id='f5100000-0000-0000-0000-00000000000a' and membership_id='f5200000-0000-0000-0000-000000000005' and task_kind='action' and task_id=(select act1 from pg_temp.fa_state) and active),1,'FA08 api.action_create syncs active iam.task_assignments row for assignee');

-- 3) F-DB-04 regression: emp_b (tenant-scoped update_assigned) cannot mutate emp_a's action OR probe revision
select set_config('request.jwt.claim.sub','f5000000-0000-0000-0000-000000000006',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.action_create('f5100000-0000-0000-0000-00000000000a',(select find2 from pg_temp.fa_state),'f5200000-0000-0000-0000-000000000006')$$,'42501','action_manage_not_permitted','FA09 non-manager cannot call api.action_create');
select extensions.throws_ok($$select api.action_update('f5100000-0000-0000-0000-00000000000a',(select act1 from pg_temp.fa_state),999,'in_progress')$$,'42501','insufficient_privilege','FA10 tenant-scoped update_assigned rejects non-owner BEFORE revision check (no revision oracle)');
select extensions.throws_ok($$select api.action_update('f5100000-0000-0000-0000-00000000000a',(select act1 from pg_temp.fa_state),1,'in_progress')$$,'42501','insufficient_privilege','FA11 tenant-scoped update_assigned cannot move another members action even with matching revision');
select extensions.throws_ok($$select api.action_update('f5100000-0000-0000-0000-00000000000a','f5700000-0000-0000-0000-000000000099'::uuid,1,'in_progress')$$,'22023','action_not_found','FA12 non-existent action returns action_not_found');

-- 4) emp_c (tenant-scoped update_assigned ONLY, no read) cannot comment on emp_a's action
reset role; select set_config('request.jwt.claim.sub','f5000000-0000-0000-0000-000000000007',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.action_comment('f5100000-0000-0000-0000-00000000000a',(select act1 from pg_temp.fa_state),'unauthorized comment')$$,'42501','action_read_not_permitted','FA13 update_assigned holder cannot comment on another members action');

-- 5) emp_a (assigned_task-scoped assignee) sees act1, transitions open -> in_progress -> closure_requested, comments, hits 409 on wrong revision
reset role; select set_config('request.jwt.claim.sub','f5000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select count(*)::int from api.v_actions where id=(select act1 from pg_temp.fa_state)),1,'FA14 assigned_task owner sees action via api.v_actions');
select extensions.is(api.action_update('f5100000-0000-0000-0000-00000000000a',(select act1 from pg_temp.fa_state),1,'in_progress'),2,'FA15 owner transitions open -> in_progress (revision 2)');
select extensions.is(api.action_update('f5100000-0000-0000-0000-00000000000a',(select act1 from pg_temp.fa_state),2,'closure_requested'),3,'FA16 owner transitions in_progress -> closure_requested (revision 3)');
select extensions.lives_ok($$select api.action_comment('f5100000-0000-0000-0000-00000000000a',(select act1 from pg_temp.fa_state),'Fix verified by assignee')$$,'FA17 owner comments via api.action_comment');
select extensions.throws_ok($$select api.action_update('f5100000-0000-0000-0000-00000000000a',(select act1 from pg_temp.fa_state),1,'in_progress')$$,'SY001','action_revision_conflict','FA18 stale expected_revision returns action_revision_conflict for authorized owner');

-- 6) F-DB-05 + reassignment: manager reads history via api.v_action_updates and reassigns act2 to emp_b
reset role; select set_config('request.jwt.claim.sub','f5000000-0000-0000-0000-000000000009',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.ok((select count(*)::int from api.v_action_updates where "actionId"=(select act1 from pg_temp.fa_state))>=4,'FA19 manager with hse.actions.manage (no .read) sees action history in api.v_action_updates');
select extensions.lives_ok($$update pg_temp.fa_state set act2 = api.action_create('f5100000-0000-0000-0000-00000000000a',(select id from hse.findings where inspection_id='f5600000-0000-0000-0000-000000000001' and question_id='q2'),'f5200000-0000-0000-0000-000000000005')$$,'FA20 manager creates second action assigned to emp_a');
select extensions.is(api.action_update('f5100000-0000-0000-0000-00000000000a',(select act2 from pg_temp.fa_state),1,null,'f5200000-0000-0000-0000-000000000006'),2,'FA21 manager reassigns act2 from emp_a to emp_b');
reset role;
select extensions.is(
  (select count(*) filter (where membership_id='f5200000-0000-0000-0000-000000000006' and active)::int
     ||':'||count(*) filter (where membership_id='f5200000-0000-0000-0000-000000000005' and active)::int
   from iam.task_assignments where tenant_id='f5100000-0000-0000-0000-00000000000a' and task_kind='action' and task_id=(select act2 from pg_temp.fa_state)),
  '1:0',
  'FA22 reassignment activates emp_b assignment and deactivates emp_a assignment');

-- 7) F-DB-05 closure reviewer (close_review ONLY, no .read): reads updates, comments, closes act1
select set_config('request.jwt.claim.sub','f5000000-0000-0000-0000-000000000008',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.ok((select count(*)::int from api.v_action_updates where "actionId"=(select act1 from pg_temp.fa_state))>=4,'FA23 closure reviewer with close_review only sees action history in api.v_action_updates');
select extensions.lives_ok($$select api.action_comment('f5100000-0000-0000-0000-00000000000a',(select act1 from pg_temp.fa_state),'Closure check ok')$$,'FA24 closure reviewer adds comment');
select extensions.is(api.action_update('f5100000-0000-0000-0000-00000000000a',(select act1 from pg_temp.fa_state),3,'closed'),4,'FA25 closure reviewer closes action (revision 4)');
reset role;
select extensions.is((select status from hse.corrective_actions where id=(select act1 from pg_temp.fa_state)),'closed','FA26 act1 persisted status is closed');

-- 8) F-DB-03 email/hierarchy leak regression on private.actor_display_name & api.v_action_updates
select set_config('request.jwt.claim.sub','f5000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.action_comment('f5100000-0000-0000-0000-00000000000a',(select act1 from pg_temp.fa_state),'Superadmin note')$$,'FA27 superadmin posts comment with null display_name');
select extensions.is((select "actorName" from api.v_action_updates where "actionId"=(select act1 from pg_temp.fa_state) and comment='Superadmin note'),'fa-sa@example.test','FA28 superadmin sees own email fallback on self comment');

reset role; select set_config('request.jwt.claim.sub','f5000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select "actorName" from api.v_action_updates where "actionId"=(select act1 from pg_temp.fa_state) and comment='Superadmin note'),null,'FA29 company_admin sees NULL (never superadmin email) when superadmin display_name is NULL');
select extensions.is((select "actorName" from api.v_action_updates where "actionId"=(select act1 from pg_temp.fa_state) and comment='Fix verified by assignee'),'fa-empa@example.test','FA30 company_admin still sees employee email fallback per migration 054 hierarchy');

reset role; select set_config('request.jwt.claim.sub','f5000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select "actorName" from api.v_action_updates where "actionId"=(select act1 from pg_temp.fa_state) and comment='Superadmin note'),null,'FA31 employee sees NULL (never superadmin email) when superadmin display_name is NULL');

reset role;
update iam.memberships set display_name='Chief Safety' where id='f5200000-0000-0000-0000-000000000002';
select set_config('request.jwt.claim.sub','f5000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select "actorName" from api.v_action_updates where "actionId"=(select act1 from pg_temp.fa_state) and comment='Superadmin note'),'Chief Safety','FA32 company_admin sees superadmin display_name once set');

reset role; select set_config('request.jwt.claim.sub','f5000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select "actorName" from api.v_action_updates where "actionId"=(select act1 from pg_temp.fa_state) and comment='Superadmin note'),'Chief Safety','FA33 employee sees superadmin display_name once set');

-- 9) Cross-tenant & SECURITY INVOKER dashboard/reports checks (202612050006/0007)
reset role; select set_config('request.jwt.claim.sub','f5000000-0000-0000-0000-000000000010',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(private.actor_display_name('f5100000-0000-0000-0000-00000000000a','f5000000-0000-0000-0000-000000000002','f5200000-0000-0000-0000-000000000002'),null,'FA34 cross-tenant caller gets NULL from private.actor_display_name');
select extensions.is(api.dashboard_summary('f5100000-0000-0000-0000-00000000000a')->>'findingsTotal','0','FA35 cross-tenant caller sees 0 findings in api.dashboard_summary');

reset role; select set_config('request.jwt.claim.sub','f5000000-0000-0000-0000-000000000009',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(
  (api.dashboard_summary('f5100000-0000-0000-0000-00000000000a')->>'findingsTotal')
  ||':'||(api.dashboard_summary('f5100000-0000-0000-0000-00000000000a')->>'actionsTotal')
  ||':'||(api.dashboard_summary('f5100000-0000-0000-0000-00000000000a')->'recentInspections'->0->>'inspectorName'),
  '3:2:Inspector One',
  'FA36 dashboard_summary counts only submitted findings (excludes secret draft), includes 2 actions, and resolves recent inspectorName');
select extensions.is(
  (select count(*)::int from api.report_findings('f5100000-0000-0000-0000-00000000000a'))
  ||':'||(select count(*)::int from api.report_actions('f5100000-0000-0000-0000-00000000000a')),
  '3:2',
  'FA37 report_findings and report_actions respect draft confidentiality and return matching counts');

-- 10) reviewStages = 0 submit path auto-approves cleanly and still fires inspection_derive_findings
reset role;
set local session_replication_role = replica;
insert into hse.form_versions(id,tenant_id,template_id,version,snapshot,published_by) values
 ('f5500000-0000-0000-0000-000000000002','f5100000-0000-0000-0000-00000000000a','f5400000-0000-0000-0000-000000000001',2,
  $${"definition":{"reviewStages":0,"questions":[{"id":"q1","type":"single_select","title":{"en":"Zero-stage Gate"},"config":{"choices":[{"id":"c_bad","label":{"en":"Defect found"},"finding":true,"score":50}]}}]}}$$::jsonb,
  'f5000000-0000-0000-0000-000000000001');
insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,status,answers,revision,current_stage,submitted_at) values
 ('f5600000-0000-0000-0000-000000000003','f5100000-0000-0000-0000-00000000000a','f5300000-0000-0000-0000-0000000000a1','f5400000-0000-0000-0000-000000000001','f5500000-0000-0000-0000-000000000002','Zero-Stage Walk','f5200000-0000-0000-0000-000000000004','draft',
  '[{"questionId":"q1","value":"c_bad"}]'::jsonb,1,null,null);
set local session_replication_role = origin;
select set_config('request.jwt.claim.sub','f5000000-0000-0000-0000-000000000004',true); select set_config('request.jwt.claims','',true); set local role authenticated;
update hse.inspections set status='submitted', revision=revision+1 where id='f5600000-0000-0000-0000-000000000003';
reset role;
select extensions.is(
  (select i.status||':'||(select count(*)::int from hse.findings f where f.inspection_id=i.id) from hse.inspections i where i.id='f5600000-0000-0000-0000-000000000003'),
  'approved:1',
  'FA38 reviewStages=0 submit transitions directly to approved and still derives findings');

select * from extensions.finish();
rollback;

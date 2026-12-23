-- SEC-06 (202612230002): reports and dashboards answer only for the sites and records the caller may read.
--
-- Every assertion about access runs as the real `authenticated` (or `anon`) role with the JWT claims PostgREST sets, and
-- the first two assertions prove that role can neither bypass row-level security nor act as a superuser. The only
-- statements run as the owner are the fixture and the helper side of the policy comparison in section 8.
--
-- Fixture: Company A has Site 1 and Site 2, Company B has Site 3. Every name, title and code carries its site (S1-, S2-,
-- S3-), so a leak is visible as text and not only as a count.
begin;
select extensions.plan(126);
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;

-- 01 platform owner, 02 subowner, 03 superadmin A, 04 inspector site 1, 05 inspector site 2, 06 People `export` only,
-- 07 plain member, 08 superadmin B, 09 reviewer by assignment, 10 action assignee, 11 admin on both sites with the report
-- key on site 1 only, 12 superadmin A with a site 2 deny on findings, 13 stage reviewer, 14 no membership anywhere,
-- 15 company-scoped keys and both sites but not Site 2's org unit, 16 the global safety_officer role on both sites.
insert into auth.users(id,aud,role,email,email_confirmed_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at)
select ('60000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','sec06-'||i||'@example.test',now(),'{}','{}',now(),now()
  from generate_series(1,16) i;
select private.bootstrap_platform_owner('60000000-0000-0000-0000-000000000001');
insert into iam.platform_operators(user_id,operator_role,active,created_by)
values ('60000000-0000-0000-0000-000000000002','subowner',true,'60000000-0000-0000-0000-000000000001');
select set_config('request.jwt.claim.sub','60000000-0000-0000-0000-000000000001',true);
select set_config('request.jwt.claim.role','authenticated',true);

insert into core.tenants(id,name,created_by) values
 ('61000000-0000-0000-0000-00000000000a','SEC06 Company A','60000000-0000-0000-0000-000000000001'),
 ('61000000-0000-0000-0000-00000000000b','SEC06 Company B','60000000-0000-0000-0000-000000000001');
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment)
select t,'hse',now()-interval '1 day',now()+interval '30 days','60000000-0000-0000-0000-000000000001','SEC06 fixture','complimentary'
  from unnest(array['61000000-0000-0000-0000-00000000000a','61000000-0000-0000-0000-00000000000b']::uuid[]) t;
insert into core.org_units(id,tenant_id,name) values ('6a000000-0000-0000-0000-000000000002','61000000-0000-0000-0000-00000000000a','SEC06 Unit 2');
insert into core.sites(id,tenant_id,name,code) values
 ('63000000-0000-0000-0000-000000000001','61000000-0000-0000-0000-00000000000a','S1-Site','S1'),
 ('63000000-0000-0000-0000-000000000002','61000000-0000-0000-0000-00000000000a','S2-Site','S2'),
 ('63000000-0000-0000-0000-000000000003','61000000-0000-0000-0000-00000000000b','S3-Site','S3');

insert into iam.memberships(id,tenant_id,user_id,member_role,status,email,display_name)
select ('62000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,
       case when i=8 then '61000000-0000-0000-0000-00000000000b' else '61000000-0000-0000-0000-00000000000a' end::uuid,
       ('60000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,
       case when i in (3,8,12) then 'company_superadmin' when i=11 then 'company_admin' else 'employee' end,
       'active','sec06-'||i||'@example.test',
       case i when 4 then 'S1-Inspector' when 5 then 'S2-Inspector' else 'Member '||i end
  from generate_series(3,16) i where i<>14;

insert into iam.site_access(tenant_id,membership_id,site_id,granted_by)
select '61000000-0000-0000-0000-00000000000a',('62000000-0000-0000-0000-'||lpad(m::text,12,'0'))::uuid,
       ('63000000-0000-0000-0000-'||lpad(s::text,12,'0'))::uuid,'60000000-0000-0000-0000-000000000001'
  from (values (4,1),(5,2),(6,1),(7,1),(9,1),(9,2),(10,1),(10,2),(11,1),(11,2),(13,1),(15,1),(15,2),(16,1),(16,2)) v(m,s);
update core.sites set org_unit_id='6a000000-0000-0000-0000-000000000002' where id='63000000-0000-0000-0000-000000000002';
insert into iam.org_unit_access(tenant_id,membership_id,org_unit_id,granted_by)
select distinct s.tenant_id,sa.membership_id,s.org_unit_id,'60000000-0000-0000-0000-000000000001'::uuid
  from core.sites s join iam.site_access sa on sa.tenant_id=s.tenant_id and sa.site_id=s.id
 where s.tenant_id='61000000-0000-0000-0000-00000000000a' and s.org_unit_id is not null
   and sa.membership_id not in ('62000000-0000-0000-0000-000000000015','62000000-0000-0000-0000-000000000016');
insert into iam.membership_roles(tenant_id,membership_id,role_id,granted_by)
select '61000000-0000-0000-0000-00000000000a','62000000-0000-0000-0000-000000000016',id,'60000000-0000-0000-0000-000000000001' from iam.roles where tenant_id is null and role_key='safety_officer';

-- Inspector 1 holds company-scoped keys and is limited by site access alone, which is the shape the audit reproduced.
-- Inspector 2 holds the same keys scoped to Site 2.
select set_config('sentriq.migration_runner','on',true);
insert into iam.member_permission_decisions(tenant_id,membership_id,permission_key,decision,scope_kind,site_id,task_kind,task_id,can_read,can_write,granted_by,reason)
select '61000000-0000-0000-0000-00000000000a',('62000000-0000-0000-0000-'||lpad(m::text,12,'0'))::uuid,k,d,
       case when tid is not null then 'assigned_task' when s is not null then 'site' else 'tenant' end,
       ('63000000-0000-0000-0000-'||lpad(s::text,12,'0'))::uuid,tk,tid::uuid,d='allow',d='allow' and w,
       '60000000-0000-0000-0000-000000000001','SEC06 fixture'
  from (
    select 4 m,k,'allow' d,null::int s,null::text tk,null::text tid,false w
      from unnest(array['hse.inspections.read','hse.findings.read','hse.actions.read','hse.dashboard.read','hse.reports.read']) k
    union all select 5,k,'allow',2,null,null,false
      from unnest(array['hse.inspections.read','hse.findings.read','hse.actions.read','hse.dashboard.read','hse.reports.read']) k
    union all select 15,k,'allow',null,null,null,false
      from unnest(array['hse.inspections.read','hse.findings.read','hse.actions.read','hse.dashboard.read','hse.reports.read']) k
    union all select 6,k,'allow',null,null,null,true
      from unnest(array['export','hse.inspections.read','hse.findings.read','hse.actions.read','hse.dashboard.read']) k
    union all select 9,'hse.inspections.review','allow',null,'review','66000000-0000-0000-0000-000000000021',false
    union all select 10,'hse.actions.update_assigned','allow',null,'action','68000000-0000-0000-0000-000000000021',true
    union all select 11,k,'allow',null,null,null,false
      from unnest(array['hse.inspections.read','hse.findings.read','hse.actions.read','hse.dashboard.read','hse.audit.read']) k
    union all select 11,'hse.reports.read','allow',1,null,null,false
    union all select 12,'hse.findings.read','deny',2,null,null,false
    union all select 12,'hse.findings.manage','deny',2,null,null,false
    union all select 12,'hse.inspections.review','deny',2,null,null,false
    union all select 12,'hse.inspections.review.reviewer_1','deny',2,null,null,false
    union all select 13,'hse.inspections.review.reviewer_1','allow',null,null,null,false
  ) g;
select set_config('sentriq.migration_runner','off',true);

set local session_replication_role = replica;
insert into iam.task_assignments(tenant_id,membership_id,task_kind,task_id,assigned_by,site_id) values
 ('61000000-0000-0000-0000-00000000000a','62000000-0000-0000-0000-000000000009','review','66000000-0000-0000-0000-000000000021','60000000-0000-0000-0000-000000000001','63000000-0000-0000-0000-000000000002'),
 ('61000000-0000-0000-0000-00000000000a','62000000-0000-0000-0000-000000000010','action','68000000-0000-0000-0000-000000000021','60000000-0000-0000-0000-000000000001','63000000-0000-0000-0000-000000000002');
insert into hse.form_templates(id,tenant_id,title,category,status,revision,definition,owner_membership_id,created_by)
select ('64000000-0000-0000-0000-'||lpad(n::text,12,'0'))::uuid,t::uuid,'{"en":"Form"}','Safety','published',1,'{}',o::uuid,'60000000-0000-0000-0000-000000000001'
  from (values (1,'61000000-0000-0000-0000-00000000000a','62000000-0000-0000-0000-000000000003'),(2,'61000000-0000-0000-0000-00000000000b','62000000-0000-0000-0000-000000000008')) v(n,t,o);
insert into hse.form_versions(id,tenant_id,template_id,version,snapshot,published_by)
select ('65000000-0000-0000-0000-'||right(id::text,12))::uuid,tenant_id,id,1,'{}',created_by from hse.form_templates where id::text like '64000000-%';

-- Inspections: two at Site 1 plus a confidential draft there, three at Site 2, one at Site 3.
insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,inspector_name,status,current_stage,submitted_at,code)
select ('66000000-0000-0000-0000-'||lpad(n::text,12,'0'))::uuid,
       case when s=3 then '61000000-0000-0000-0000-00000000000b' else '61000000-0000-0000-0000-00000000000a' end::uuid,
       ('63000000-0000-0000-0000-'||lpad(s::text,12,'0'))::uuid,
       ('64000000-0000-0000-0000-'||lpad(case when s=3 then '2' else '1' end,12,'0'))::uuid,
       ('65000000-0000-0000-0000-'||lpad(case when s=3 then '2' else '1' end,12,'0'))::uuid,
       'S'||s||'-Inspection '||n,('62000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'S'||s||'-Inspector',st,stg,
       case when st='draft' then null else now() end,'S'||s||'-INS-'||n
  from (values (11,1,4,'submitted','reviewer_1'),(12,1,4,'approved',null),(13,1,3,'draft',null),
               (21,2,5,'submitted','reviewer_1'),(22,2,5,'approved',null),(23,2,5,'approved',null),
               (31,3,8,'submitted','reviewer_1')) v(n,s,i,st,stg);
insert into hse.findings(id,tenant_id,site_id,inspection_id,question_id,title,status,severity,priority,owner_name,created_by,code)
select ('67000000-0000-0000-0000-'||lpad(n::text,12,'0'))::uuid,i.tenant_id,i.site_id,i.id,'q'||n,'S'||s||'-Finding '||n,st,sev,'high','S'||s||'-Owner Person',
       '60000000-0000-0000-0000-000000000001','S'||s||'-FND-'||n
  from (values (11,1,11,'open','critical'),(12,1,12,'closed','low'),(13,1,13,'open','critical'),
               (21,2,21,'open','critical'),(22,2,22,'open','critical'),(23,2,22,'under_review','low'),(24,2,23,'resolved','low'),(25,2,23,'closed','low'),
               (31,3,31,'open','low')) v(n,s,ins,st,sev)
  join hse.inspections i on i.id=('66000000-0000-0000-0000-'||lpad(ins::text,12,'0'))::uuid;
insert into hse.corrective_actions(id,tenant_id,site_id,finding_id,inspection_id,title,status,priority,assignee_name,reviewer_name,owner_membership_id,due_date,created_by,code,source_finding_code,source_inspection_code)
select ('68000000-0000-0000-0000-'||lpad(n::text,12,'0'))::uuid,f.tenant_id,f.site_id,f.id,f.inspection_id,'S'||s||'-Action '||n,st,'high','S'||s||'-Assignee Person','S'||s||'-Reviewer Person',
       case when s=3 then '62000000-0000-0000-0000-000000000008' else '62000000-0000-0000-0000-000000000003' end::uuid,
       current_date-5,'60000000-0000-0000-0000-000000000001','S'||s||'-ACT-'||n,f.code,'S'||s||'-INS'
  from (values (11,1,11,'open'),(21,2,21,'open'),(22,2,22,'in_progress'),(23,2,23,'closed'),(31,3,31,'open')) v(n,s,fn,st)
  join hse.findings f on f.id=('67000000-0000-0000-0000-'||lpad(fn::text,12,'0'))::uuid;
insert into hse.people(id,tenant_id,display_name,person_kind,created_by,primary_site_id)
select ('69000000-0000-0000-0000-'||lpad(n::text,12,'0'))::uuid,'61000000-0000-0000-0000-00000000000a','S'||s||'-Worker '||n,'contractor',
       '60000000-0000-0000-0000-000000000001',('63000000-0000-0000-0000-'||lpad(s::text,12,'0'))::uuid
  from (values (11,1),(21,2),(22,2)) v(n,s);
insert into hse.person_engagements(tenant_id,person_id,engagement_type,site_id,created_by,requires_internal_supervisor)
select p.tenant_id,p.id,'contractor_worker',p.primary_site_id,p.created_by,true from hse.people p where p.id::text like '69000000-%';
insert into audit.events(tenant_id,actor_user_id,actor_membership_id,scope_kind,action_key,record_type,record_id,summary)
select '61000000-0000-0000-0000-00000000000a',('60000000-0000-0000-0000-'||lpad((s+3)::text,12,'0'))::uuid,('62000000-0000-0000-0000-'||lpad((s+3)::text,12,'0'))::uuid,'tenant','S'||s||'-event','finding',
       ('67000000-0000-0000-0000-'||lpad(n::text,12,'0'))::uuid,'{}'
  from (values (11,1),(21,2),(22,2)) v(n,s);
set local session_replication_role = origin;

create function pg_temp.act_as(p_user int) returns void language plpgsql as $f$
begin
  perform set_config('request.jwt.claim.sub','',true);
  perform set_config('request.jwt.claim.role','',true);
  perform set_config('request.jwt.claims',case when p_user is null then json_build_object('role','anon')
    else json_build_object('sub','60000000-0000-0000-0000-'||lpad(p_user::text,12,'0'),'role','authenticated','aud','authenticated','aal','aal1','session_id',gen_random_uuid()) end::text,true);
end $f$;
-- 'n' rows and which site markers appear anywhere in the payload: '2|S1' is two rows, all of them Site 1.
create function pg_temp.seen(p jsonb) returns text language sql as $f$
  select case jsonb_typeof(p) when 'array' then jsonb_array_length(p)::text else 'obj' end || '|' ||
         coalesce((select string_agg(distinct m[1],',' order by m[1]) from regexp_matches(p::text,'(S[123])-','g') m),'none')
$f$;
create function pg_temp.report(p_dataset text, p_site int default null, p_tenant text default 'a') returns text language plpgsql as $f$
begin
  return pg_temp.seen(api.report_rows(('61000000-0000-0000-0000-00000000000'||p_tenant)::uuid,p_dataset,('63000000-0000-0000-0000-'||lpad(p_site::text,12,'0'))::uuid));
exception when insufficient_privilege then return 'denied';
end $f$;
create function pg_temp.listing(p_kind text, p_site int default null, p_tenant text default 'a') returns text language plpgsql as $f$
declare v jsonb;
begin
  execute format('select coalesce(jsonb_agg(to_jsonb(r)),''[]'') from api.%I($1,$2) r','report_'||p_kind) into v
    using ('61000000-0000-0000-0000-00000000000'||p_tenant)::uuid,('63000000-0000-0000-0000-'||lpad(p_site::text,12,'0'))::uuid;
  return pg_temp.seen(v);
exception when insufficient_privilege then return 'denied';
end $f$;
-- findings total/open/underReview/closed, actions total, inspections total, site markers.
create function pg_temp.overview(p_site int default null, p_tenant text default 'a') returns text language plpgsql as $f$
declare v jsonb;
begin
  v := api.hse_dashboard_overview(('61000000-0000-0000-0000-00000000000'||p_tenant)::uuid,('63000000-0000-0000-0000-'||lpad(p_site::text,12,'0'))::uuid);
  return concat_ws('/',v#>>'{findings,total}',v#>>'{findings,open}',v#>>'{findings,underReview}',v#>>'{findings,closed}')
    ||' '||(v#>>'{actions,total}')||' '||(v#>>'{inspections,total}')||' '||split_part(pg_temp.seen(v),'|',2);
exception when insufficient_privilege then return 'denied';
end $f$;
create function pg_temp.home(p_tenant text default 'a') returns text language plpgsql as $f$
declare v jsonb;
begin
  v := api.hse_dashboard_company_home(('61000000-0000-0000-0000-00000000000'||p_tenant)::uuid);
  return jsonb_array_length(v->'siteRollups')||' '||coalesce((select sum((r->>'openFindingsCount')::int) from jsonb_array_elements(v->'siteRollups') r),0)
    ||' '||(v#>>'{readiness,steps,1,detailEn}')||' '||(v#>>'{readiness,steps,4,detailEn}')||' '||split_part(pg_temp.seen(v),'|',2);
exception when insufficient_privilege then return 'denied';
end $f$;
create function pg_temp.view_seen(p_view text) returns text language plpgsql as $f$
declare v jsonb;
begin
  execute format('select coalesce(jsonb_agg(to_jsonb(r)),''[]'') from api.%I r where "workspaceId" in (''61000000-0000-0000-0000-00000000000a'',''61000000-0000-0000-0000-00000000000b'')',p_view) into v;
  return pg_temp.seen(v);
end $f$;
grant execute on all functions in schema pg_temp to authenticated, anon;

-- ===== 1. The role under test cannot bypass anything =====
select pg_temp.act_as(4); set local role authenticated;
select extensions.is(current_user::text||':'||(select rolsuper or rolbypassrls from pg_roles where rolname=current_user)::text,'authenticated:false','S01 the role under test is authenticated, not a superuser, and cannot bypass RLS');
select extensions.is(auth.uid(),'60000000-0000-0000-0000-000000000004'::uuid,'S02 the caller identity comes from the JWT claims');

-- ===== 2. Site 1 inspector =====
select extensions.is(pg_temp.view_seen('v_findings'),'2|S1','S03 lists Site 1 findings, and only those');
select extensions.is((select count(*) from hse.findings where site_id='63000000-0000-0000-0000-000000000002'),0::bigint,'S04 listing Site 2 findings returns nothing');
select extensions.is(pg_temp.view_seen('v_inspections'),'2|S1','S05 lists Site 1 inspections, and not the confidential draft');
select extensions.is(pg_temp.view_seen('v_actions'),'1|S1','S06 lists Site 1 actions');
select extensions.is(pg_temp.report('findings'),'2|S1','S07 the findings export carries only Site 1 rows and names, with no site filter given');
select extensions.is(pg_temp.report('actions'),'1|S1','S08 the actions export carries only Site 1 rows and names');
select extensions.is(pg_temp.report('inspections'),'2|S1','S09 the inspections export carries only Site 1 rows and names');
select extensions.is(pg_temp.report('findings',2),'0|none','S10 asking the findings export for Site 2 returns nothing');
select extensions.is(pg_temp.report('actions',2),'0|none','S11 asking the actions export for Site 2 returns nothing');
select extensions.is(pg_temp.report('inspections',2),'0|none','S12 asking the inspections export for Site 2 returns nothing');
select extensions.is(pg_temp.report('findings',1),'2|S1','S13 a Site 1 filter still answers Site 1');
select extensions.ok((coalesce(api.report_rows('61000000-0000-0000-0000-00000000000a','findings')::text,'')||coalesce(api.report_rows('61000000-0000-0000-0000-00000000000a','actions')::text,'')
  ||coalesce(api.report_rows('61000000-0000-0000-0000-00000000000a','inspections')::text,'')) not like '%S2-%','S14 no Site 2 person name appears in any export');
select extensions.is(pg_temp.listing('findings'),'2|S1','S15 api.report_findings is limited to Site 1');
select extensions.is(pg_temp.listing('actions'),'1|S1','S16 api.report_actions is limited to Site 1');
select extensions.is(pg_temp.listing('findings',2),'0|none','S17 api.report_findings for Site 2 returns nothing');
select extensions.is(pg_temp.overview(),'2/1/0/1 1 2 S1','S18 every overview count is Site 1 only');
select extensions.is(pg_temp.overview(2),'0/0/0/0 0 0 none','S19 overview counts for Site 2 are empty, with no site name');
select extensions.is(pg_temp.home(),'1 1 1 operational sites 1 engagements have no supervisor S1','S20 company home shows one site, its open findings, and no Site 2 activity');
select extensions.is((select concat_ws('/',d->>'findingsTotal',d->>'actionsTotal',d->>'inspectionsTotal') from api.dashboard_summary('61000000-0000-0000-0000-00000000000a') d),'2/1/2','S21 dashboard_summary counts are Site 1 only');
select extensions.is((api.hse_dashboard_overview('61000000-0000-0000-0000-00000000000a')#>>'{findings,total}')::bigint,(select count(*) from hse.findings where tenant_id='61000000-0000-0000-0000-00000000000a'),'S22 the findings total equals the findings this inspector can list');
select extensions.is((api.hse_dashboard_overview('61000000-0000-0000-0000-00000000000a')#>>'{actions,total}')::bigint,(select count(*) from hse.corrective_actions where tenant_id='61000000-0000-0000-0000-00000000000a'),'S23 the actions total equals the actions this inspector can list');
select extensions.is((api.hse_dashboard_overview('61000000-0000-0000-0000-00000000000a')#>>'{inspections,total}')::bigint,(select count(*) from hse.inspections where tenant_id='61000000-0000-0000-0000-00000000000a'),'S24 the inspections total equals the inspections this inspector can list');
select extensions.is((select count(*) from jsonb_array_elements(api.hse_dashboard_overview('61000000-0000-0000-0000-00000000000a')#>'{charts,completionBySite}')),1::bigint,'S25 the per-site chart names one site');

-- ===== 3. Cross-tenant and argument manipulation =====
select extensions.is(pg_temp.report('findings',null,'b'),'denied','S26 Company B findings export refused');
select extensions.is(pg_temp.report('actions',3,'b'),'denied','S27 Company B actions export refused with its own site');
select extensions.is(pg_temp.report('findings',3),'0|none','S28 a Company B site under Company A returns nothing');
select extensions.is(pg_temp.listing('findings',null,'b'),'denied','S29 api.report_findings refuses Company B');
select extensions.is(pg_temp.listing('actions',null,'b'),'denied','S30 api.report_actions refuses Company B');
select extensions.is(pg_temp.overview(null,'b'),'denied','S31 Company B overview refused');
select extensions.is(pg_temp.home('b'),'denied','S32 Company B home refused');
select extensions.is(api.dashboard_summary('61000000-0000-0000-0000-00000000000b')->>'findingsTotal','0','S33 dashboard_summary counts nothing for Company B');
select extensions.throws_ok($$select api.report_rows('61000000-0000-0000-0000-00000000000a','people')$$,'22023','validation_failed','S34 a dataset outside the three is refused');
select extensions.throws_ok($$select api.report_rows('61000000-0000-0000-0000-00000000000a','findings'' or ''1''=''1')$$,'22023','validation_failed','S35 an injected dataset name is refused');
select extensions.throws_ok($$select api.report_rows(null,'findings')$$,'42501','capability_denied','S36 a null company is refused');
select extensions.throws_ok($$select private.hse_visible_findings('61000000-0000-0000-0000-00000000000a')$$,'42501',null,'S37 the row helper cannot be called by a user');
select extensions.throws_ok($$select private.hse_sites_allowed('61000000-0000-0000-0000-00000000000a',array['hse.findings.read'])$$,'42501',null,'S38 the scope helper cannot be called by a user');

-- ===== 4. Site 2 inspector, whose permissions are scoped to the site =====
reset role; select pg_temp.act_as(5); set local role authenticated;
select extensions.is(pg_temp.view_seen('v_findings'),'5|S2','S39 the Site 2 inspector lists Site 2 findings');
select extensions.is(pg_temp.report('findings'),'5|S2','S40 the Site 2 findings export is Site 2 only');
select extensions.is(pg_temp.report('actions'),'3|S2','S41 the Site 2 actions export is Site 2 only');
select extensions.is(pg_temp.report('actions',1),'0|none','S42 the Site 2 inspector gets nothing for Site 1');
select extensions.is(pg_temp.overview(),'5/2/1/2 3 3 S2','S43 the Site 2 overview is Site 2 only');

-- ===== 5. No reporting permission =====
reset role; select pg_temp.act_as(6); set local role authenticated;
select extensions.ok((select allowed from api.route_authorize('61000000-0000-0000-0000-00000000000a','62000000-0000-0000-0000-000000000006','export','read')),'S44 this member does hold the People `export` key');
select extensions.ok(not (select allowed from api.route_authorize('61000000-0000-0000-0000-00000000000a','62000000-0000-0000-0000-000000000006','hse.reports.read','read')),'S45 and the route guard does not read it as hse.reports.read');
select extensions.is(pg_temp.report('findings'),'denied','S46 People `export` does not open the findings export');
select extensions.is(pg_temp.report('actions'),'denied','S47 nor the actions export');
select extensions.is(pg_temp.report('inspections',1),'denied','S48 nor the inspections export, own site included');
select extensions.is(pg_temp.listing('findings'),'denied','S49 nor api.report_findings');
select extensions.is(pg_temp.listing('actions'),'denied','S50 nor api.report_actions');
select extensions.is(pg_temp.overview(),'2/1/0/1 1 2 S1','S51 the dashboard permission still opens the dashboard, at Site 1');
reset role; select pg_temp.act_as(7); set local role authenticated;
select extensions.is(pg_temp.report('findings'),'denied','S52 a member with no HSE permission cannot export');
select extensions.is(pg_temp.overview(),'denied','S53 nor read the HSE overview by calling the RPC');
select extensions.is(pg_temp.home(),'1 0 1 operational sites 1 engagements have no supervisor S1','S54 company home still opens for a member, at their own site, counting no finding they cannot read');
reset role; select pg_temp.act_as(14); set local role authenticated;
select extensions.is(pg_temp.report('findings')||pg_temp.overview()||pg_temp.home(),'denieddenieddenied','S55 a signed-in user with no membership is refused everywhere');

-- ===== 6. Company-wide and mixed scopes =====
reset role; select pg_temp.act_as(3); set local role authenticated;
select extensions.is(pg_temp.report('findings'),'8|S1,S2','S56 the company superadmin exports the whole of Company A');
select extensions.is(pg_temp.report('actions'),'4|S1,S2','S57 actions too');
select extensions.is(pg_temp.report('findings',2),'5|S2','S58 and a site filter narrows it');
select extensions.is(pg_temp.overview(),'8/4/1/3 4 6 S1,S2','S59 the overview is company-wide');
select extensions.is(pg_temp.home(),'2 4 2 operational sites 3 engagements have no supervisor S1,S2','S60 company home is company-wide');
select extensions.is(pg_temp.report('findings',null,'b')||pg_temp.overview(null,'b'),'denieddenied','S61 and Company B stays closed');
reset role; select pg_temp.act_as(8); set local role authenticated;
select extensions.is(pg_temp.report('findings',null,'b')||' '||pg_temp.report('findings'),'1|S3 denied','S62 the Company B superadmin has Company B only');
reset role; select pg_temp.act_as(11); set local role authenticated;
select extensions.is(pg_temp.view_seen('v_findings')||' '||pg_temp.report('findings')||' '||pg_temp.listing('findings'),'7|S1,S2 2|S1 2|S1','S63 a report key held at one of two readable sites exports that site only');
reset role; select pg_temp.act_as(12); set local role authenticated;
select extensions.is(pg_temp.report('findings')||' '||pg_temp.report('actions'),'3|S1 4|S1,S2','S64 a site-level deny on a superadmin reaches the export');
reset role; select pg_temp.act_as(15); set local role authenticated;
select extensions.is(pg_temp.report('findings')||' '||pg_temp.listing('findings')||' '||pg_temp.overview(),'2|S1 2|S1 2/1/0/1 1 2 S1','S83 a site whose org unit the caller does not hold stays out of reports and record counts');
reset role; select pg_temp.act_as(16); set local role authenticated;
select extensions.is(pg_temp.report('findings')||' '||split_part(pg_temp.overview(),' ',1),'denied 7/3/1/3','S84 the global safety officer role reads findings and the dashboard, and holds no report permission');

-- ===== 7. Anonymous, service role, platform operators =====
reset role; select pg_temp.act_as(null); set local role anon;
select extensions.throws_ok($$select api.report_rows('61000000-0000-0000-0000-00000000000a','findings')$$,'42501',null,'S65 anon cannot run the export');
select extensions.throws_ok($$select * from api.report_findings('61000000-0000-0000-0000-00000000000a')$$,'42501',null,'S66 anon cannot run report_findings');
select extensions.throws_ok($$select api.hse_dashboard_overview('61000000-0000-0000-0000-00000000000a')$$,'42501',null,'S67 anon cannot run the overview');
select extensions.throws_ok($$select api.hse_dashboard_company_home('61000000-0000-0000-0000-00000000000a')$$,'42501',null,'S68 anon cannot run company home');
reset role;
select extensions.is((select count(*) from pg_proc p join pg_namespace n on n.oid=p.pronamespace cross join unnest(array['anon','service_role']) r
  where ((n.nspname='api' and p.proname in ('report_rows','report_findings','report_actions','hse_dashboard_overview','hse_dashboard_company_home','dashboard_summary'))
      or (n.nspname='private' and p.proname in ('hse_company_wide','hse_accessible_sites','hse_sites_allowed','hse_dashboard_sites','hse_own_task_ids','hse_review_stage_sites','hse_visible_inspections','hse_visible_findings','hse_visible_actions','hse_report_sites','assert_hse_dashboard')))
    and has_function_privilege(r,p.oid,'execute')),0::bigint,'S69 neither anon nor service_role may run any of them');
select extensions.is((select count(*) from pg_proc p join pg_namespace n on n.oid=p.pronamespace
  where n.nspname in ('api','private') and p.prosecdef and p.proname ~ '^(report_rows|hse_dashboard|hse_company_wide|hse_accessible|hse_sites_allowed|hse_own_task|hse_review_stage|hse_visible|hse_report_sites|assert_hse)'
    and not coalesce(p.proconfig,'{}') @> array['search_path=""']),0::bigint,'S70 every definer function involved keeps the empty search_path');

-- ===== Platform entry is required for direct RPCs =====
reset role; select pg_temp.act_as(1); set local role authenticated;
select extensions.throws_ok($$select api.assert_tenant_id('61000000-0000-0000-0000-00000000000a')$$,'42501',null,'S105 operator 1 without entry cannot call api.assert_tenant_id');
select extensions.throws_ok($$select api.report_rows('61000000-0000-0000-0000-00000000000a','findings')$$,'42501',null,'S106 operator 1 without entry cannot call api.report_rows');
select extensions.throws_ok($$select api.hse_dashboard_overview('61000000-0000-0000-0000-00000000000a')$$,'42501',null,'S107 operator 1 without entry cannot call api.hse_dashboard_overview');
select extensions.throws_ok($$select api.hse_dashboard_company_home('61000000-0000-0000-0000-00000000000a')$$,'42501',null,'S108 operator 1 without entry cannot call api.hse_dashboard_company_home');
select extensions.throws_ok($$select api.report_findings('61000000-0000-0000-0000-00000000000a')$$,'42501',null,'S109 operator 1 without entry cannot call api.report_findings');
select extensions.throws_ok($$select api.report_actions('61000000-0000-0000-0000-00000000000a')$$,'42501',null,'S110 operator 1 without entry cannot call api.report_actions');
select api.platform_enter_company('61000000-0000-0000-0000-00000000000a');
select extensions.throws_ok($$select api.report_rows('61000000-0000-0000-0000-00000000000b','findings')$$,'42501',null,'S111 operator 1 cannot use A entry for B');
select extensions.is(api.authorize('61000000-0000-0000-0000-00000000000a','hse.reports.read','write'),false,'S112 operator 1 entry is read-only');
select api.platform_enter_company('61000000-0000-0000-0000-00000000000b');
select extensions.is(pg_temp.report('findings')||' '||pg_temp.report('actions')||' '||pg_temp.report('inspections')||' '||pg_temp.report('findings',null,'b'),'8|S1,S2 4|S1,S2 6|S1,S2 1|S3','S71 the Platform Owner keeps every company');
select extensions.is(pg_temp.overview()||' '||pg_temp.home(),'8/4/1/3 4 6 S1,S2 2 4 2 operational sites 3 engagements have no supervisor S1,S2','S72 and both dashboards company-wide');
reset role; select pg_temp.act_as(2); set local role authenticated;
select extensions.throws_ok($$select api.assert_tenant_id('61000000-0000-0000-0000-00000000000a')$$,'42501',null,'S113 operator 2 without entry cannot call api.assert_tenant_id');
select extensions.throws_ok($$select api.report_rows('61000000-0000-0000-0000-00000000000a','findings')$$,'42501',null,'S114 operator 2 without entry cannot call api.report_rows');
select extensions.throws_ok($$select api.hse_dashboard_overview('61000000-0000-0000-0000-00000000000a')$$,'42501',null,'S115 operator 2 without entry cannot call api.hse_dashboard_overview');
select extensions.throws_ok($$select api.hse_dashboard_company_home('61000000-0000-0000-0000-00000000000a')$$,'42501',null,'S116 operator 2 without entry cannot call api.hse_dashboard_company_home');
select extensions.throws_ok($$select api.report_findings('61000000-0000-0000-0000-00000000000a')$$,'42501',null,'S117 operator 2 without entry cannot call api.report_findings');
select extensions.throws_ok($$select api.report_actions('61000000-0000-0000-0000-00000000000a')$$,'42501',null,'S118 operator 2 without entry cannot call api.report_actions');
select api.platform_enter_company('61000000-0000-0000-0000-00000000000a');
select extensions.throws_ok($$select api.report_rows('61000000-0000-0000-0000-00000000000b','findings')$$,'42501',null,'S119 operator 2 cannot use A entry for B');
select extensions.is(api.authorize('61000000-0000-0000-0000-00000000000a','hse.reports.read','write'),false,'S120 operator 2 entry is read-only');
select api.platform_enter_company('61000000-0000-0000-0000-00000000000b');
select extensions.is(pg_temp.report('findings')||' '||pg_temp.report('actions')||' '||pg_temp.report('inspections')||' '||pg_temp.report('findings',null,'b'),'8|S1,S2 4|S1,S2 6|S1,S2 1|S3','S73 the Subowner keeps every company');
select extensions.is(pg_temp.overview()||' '||pg_temp.home(),'8/4/1/3 4 6 S1,S2 2 4 2 operational sites 3 engagements have no supervisor S1,S2','S74 and both dashboards company-wide');
reset role;

-- ===== 8. The helpers return exactly what the read policies return =====
-- For every member of Company A: the ids the live policies let that member select, against the ids the helper answers.
-- A change to a policy that is not carried into the helper fails here.
create function pg_temp.policy_diff(p_table text, p_helper text) returns text language plpgsql as $f$
declare u int; v_rls uuid[]; v_helper uuid[]; v_out text := ''; v_rows int := 0;
begin
  for u in 3..16 loop
    continue when u in (8,14);
    perform pg_temp.act_as(u);
    set local role authenticated;
    execute format('select coalesce(array_agg(id order by id),''{}'') from hse.%I where tenant_id=$1',p_table) into v_rls using '61000000-0000-0000-0000-00000000000a'::uuid;
    reset role;
    execute format('select coalesce(array_agg(id order by id),''{}'') from private.%I($1)',p_helper) into v_helper using '61000000-0000-0000-0000-00000000000a'::uuid;
    v_rows := v_rows + cardinality(v_rls);
    if v_rls is distinct from v_helper then v_out := v_out||format(' user %s: policy %s, helper %s;',u,cardinality(v_rls),cardinality(v_helper)); end if;
  end loop;
  return v_rows||' rows'||v_out;
exception when undefined_function then
  reset role;
  return 'helper missing';
end $f$;
select extensions.is(pg_temp.policy_diff('inspections','hse_visible_inspections'),'29 rows','S75 inspections: helper equals policy for twelve members');
select extensions.is(pg_temp.policy_diff('findings','hse_visible_findings'),'38 rows','S76 findings: helper equals policy for twelve members');
select extensions.is(pg_temp.policy_diff('corrective_actions','hse_visible_actions'),'23 rows','S77 actions: helper equals policy for twelve members');
select pg_temp.act_as(9); set local role authenticated;
select extensions.is(pg_temp.view_seen('v_inspections')||' '||pg_temp.report('findings'),'1|S2 denied','S78 an assigned reviewer sees the assigned inspection only, and the assignment is not a report permission');
reset role; select pg_temp.act_as(10); set local role authenticated;
select extensions.is(pg_temp.view_seen('v_actions')||' '||pg_temp.report('actions'),'1|S2 denied','S79 an action assignee sees the assigned action only, and cannot export');

-- ===== 8b. Scope-aware route_authorize and my_capabilities (SEC-06) =====
create function pg_temp.ra(p_mem int, p_cap text, p_site int default null, p_tenant text default 'a') returns text language sql as $f$
  select r.allowed::text||'|'||coalesce(r.reason_key,'')
    from api.route_authorize(
      ('61000000-0000-0000-0000-00000000000'||p_tenant)::uuid,
      case when p_mem is null then null else ('62000000-0000-0000-0000-'||lpad(p_mem::text,12,'0'))::uuid end,
      p_cap,
      'read',
      case when p_site is null then null else ('63000000-0000-0000-0000-'||lpad(p_site::text,12,'0'))::uuid end
    ) r limit 1
$f$;
grant execute on function pg_temp.ra(int,text,int,text) to authenticated, anon;

reset role; select pg_temp.act_as(11); set local role authenticated;
select extensions.is(pg_temp.ra(11,'hse.reports.read'),'true|site_scoped_allow','S85 site-scoped hse.reports.read allows unfiltered route_authorize');
select extensions.is(pg_temp.ra(11,'hse.reports.read',1),'true|allowed','S86 site-scoped hse.reports.read allows Site 1');
select extensions.is(pg_temp.ra(11,'hse.reports.read',2),'false|inherited_deny','S87 site-scoped hse.reports.read denies Site 2');
select extensions.is(pg_temp.ra(11,'hse.reports.read',3),'false|site_not_in_tenant','S88 cross-tenant Site 3 is denied');
select extensions.is((select effective||'|'||reason_key||'|'||scope_type||'|'||coalesce(scope_detail,'') from api.my_capabilities('61000000-0000-0000-0000-00000000000a') where capability_key='hse.reports.read'),
  'allowed|site_scoped_allow|site|63000000-0000-0000-0000-000000000001','S89 tenant-wide envelope surfaces site-scoped hse.reports.read');
select extensions.is((select effective from api.my_capabilities('61000000-0000-0000-0000-00000000000a','63000000-0000-0000-0000-000000000001') where capability_key='hse.reports.read'),
  'allowed','S90 site-scoped envelope allows Site 1');
select extensions.is((select effective from api.my_capabilities('61000000-0000-0000-0000-00000000000a','63000000-0000-0000-0000-000000000002') where capability_key='hse.reports.read'),
  'denied','S91 site-scoped envelope denies Site 2');

reset role; select pg_temp.act_as(5); set local role authenticated;
select extensions.is(pg_temp.ra(5,'hse.reports.read'),'true|site_scoped_allow','S92 Inspector 5 unfiltered hse.reports.read allowed');
select extensions.is(pg_temp.ra(5,'hse.reports.read',2),'true|allowed','S93 Inspector 5 Site 2 hse.reports.read allowed');
select extensions.is(pg_temp.ra(5,'hse.reports.read',1),'false|inherited_deny','S94 Inspector 5 Site 1 hse.reports.read denied');
select extensions.is(pg_temp.ra(5,'hse.dashboard.read'),'true|site_scoped_allow','S95 Inspector 5 unfiltered hse.dashboard.read allowed');

reset role;
insert into iam.company_access_rules(tenant_id,person_id,capability_key,scope_type,scope_id,rule,created_by)
values ('61000000-0000-0000-0000-00000000000a','62000000-0000-0000-0000-000000000007','hse.reports.read','site','63000000-0000-0000-0000-000000000001','allowed','60000000-0000-0000-0000-000000000001');
select pg_temp.act_as(7); set local role authenticated;
select extensions.is(pg_temp.ra(7,'hse.reports.read')||' '||pg_temp.ra(7,'hse.reports.read',1)||' '||pg_temp.ra(7,'hse.reports.read',2),
  'true|site_scoped_allow true|explicit_allow false|inherited_deny','S96 company_access_rules site allow opens unfiltered and Site 1 only');
select extensions.is((select effective||'|'||reason_key||'|'||scope_type||'|'||coalesce(scope_detail,'') from api.my_capabilities('61000000-0000-0000-0000-00000000000a') where capability_key='hse.reports.read'),
  'allowed|site_scoped_allow|site|63000000-0000-0000-0000-000000000001','S97 company_access_rules site allow surfaces in my_capabilities');
select extensions.is(pg_temp.report('findings')||' '||pg_temp.listing('findings'),'0|none 0|none','S98 company_access_rules site allow passes hse.reports.read gate on report_rows and report_findings');
reset role;
update iam.site_access set active=false where membership_id='62000000-0000-0000-0000-000000000007' and site_id='63000000-0000-0000-0000-000000000001';
select pg_temp.act_as(7); set local role authenticated;
select extensions.is(pg_temp.ra(7,'hse.reports.read')||' '||pg_temp.ra(7,'hse.reports.read',1),'false|inherited_deny false|inherited_deny','S99 losing site_access revokes site-scoped route_authorize immediately');
reset role;
update iam.site_access set active=true where membership_id='62000000-0000-0000-0000-000000000007' and site_id='63000000-0000-0000-0000-000000000001';
delete from iam.company_access_rules where tenant_id='61000000-0000-0000-0000-00000000000a' and person_id='62000000-0000-0000-0000-000000000007' and capability_key='hse.reports.read';

select pg_temp.act_as(3); set local role authenticated;
select extensions.is(pg_temp.ra(3,'hse.reports.read')||' '||pg_temp.ra(3,'hse.reports.read',1)||' '||pg_temp.ra(3,'hse.reports.read',2)||' '||pg_temp.ra(3,'hse.reports.read',3),
  'true|inherited_allow true|inherited_allow true|inherited_allow false|site_not_in_tenant','S100 Company A Superadmin retains company-wide route_authorize and denies Site 3');

reset role; select pg_temp.act_as(1); set local role authenticated;
select api.platform_enter_company('61000000-0000-0000-0000-00000000000a');
select extensions.is(pg_temp.ra(null,'hse.reports.read')||' '||pg_temp.ra(null,'hse.reports.read',1)||' '||pg_temp.ra(null,'hse.reports.read',2)||' '||pg_temp.ra(null,'hse.reports.read',3),
  'true|allowed true|allowed true|allowed false|site_not_in_tenant','S101 Platform Owner keeps entered-company route_authorize across Company A sites');

reset role; select pg_temp.act_as(2); set local role authenticated;
select api.platform_enter_company('61000000-0000-0000-0000-00000000000a');
select extensions.is(pg_temp.ra(null,'hse.reports.read')||' '||pg_temp.ra(null,'hse.reports.read',1)||' '||pg_temp.ra(null,'hse.reports.read',2)||' '||pg_temp.ra(null,'hse.reports.read',3),
  'true|allowed true|allowed true|allowed false|site_not_in_tenant','S102 Platform Subowner keeps entered-company route_authorize across Company A sites');

reset role; select pg_temp.act_as(11); set local role authenticated;
select extensions.is((select effective from api.my_capabilities('61000000-0000-0000-0000-00000000000a','63000000-0000-0000-0000-000000000003') where capability_key='hse.reports.read'),
  'denied','S103 my_capabilities denies cross-tenant Site 3');

reset role;
select extensions.is(
  (has_function_privilege('authenticated','api.route_authorize(uuid,uuid,text,text,uuid)','execute')::text||'|'||
   has_function_privilege('anon','api.route_authorize(uuid,uuid,text,text,uuid)','execute')::text||'|'||
   has_function_privilege('service_role','api.route_authorize(uuid,uuid,text,text,uuid)','execute')::text),
  'true|false|false','S104 5-arg api.route_authorize ACL is authenticated only');

-- ===== 9. Revocation and suspension take effect at once =====
reset role;
update iam.site_access set active=false where membership_id='62000000-0000-0000-0000-000000000004';
select pg_temp.act_as(4); set local role authenticated;
select extensions.is(pg_temp.report('findings')||' '||pg_temp.overview(),'0|none 0/0/0/0 0 0 none','S80 removing the site access empties the export and the counts');
reset role;
update iam.memberships set status='suspended' where id='62000000-0000-0000-0000-000000000005';
select pg_temp.act_as(5); set local role authenticated;
select extensions.is(pg_temp.report('findings')||' '||pg_temp.overview(),'denied denied','S81 a suspended member is refused');
reset role;
select extensions.is((select count(*) from iam.permission_catalog where permission_key='hse.reports.read' and enabled),1::bigint,'S82 the reporting key is the catalogue''s own');


-- An entry never grants access to an unentitled HSE module.
reset role;
delete from core.entitlement_grants where tenant_id='61000000-0000-0000-0000-00000000000b' and module_key='hse';
select pg_temp.act_as(1); set local role authenticated;
select extensions.throws_ok($$select api.report_rows('61000000-0000-0000-0000-00000000000b','findings')$$,'42501',null,'S121 operator 1 cannot call api.report_rows without HSE entitlement');
select extensions.throws_ok($$select api.hse_dashboard_overview('61000000-0000-0000-0000-00000000000b')$$,'42501',null,'S122 operator 1 cannot call api.hse_dashboard_overview without HSE entitlement');
select extensions.throws_ok($$select api.hse_dashboard_company_home('61000000-0000-0000-0000-00000000000b')$$,'42501',null,'S123 operator 1 cannot call api.hse_dashboard_company_home without HSE entitlement');
reset role;
select pg_temp.act_as(2); set local role authenticated;
select extensions.throws_ok($$select api.report_rows('61000000-0000-0000-0000-00000000000b','findings')$$,'42501',null,'S124 operator 2 cannot call api.report_rows without HSE entitlement');
select extensions.throws_ok($$select api.hse_dashboard_overview('61000000-0000-0000-0000-00000000000b')$$,'42501',null,'S125 operator 2 cannot call api.hse_dashboard_overview without HSE entitlement');
select extensions.throws_ok($$select api.hse_dashboard_company_home('61000000-0000-0000-0000-00000000000b')$$,'42501',null,'S126 operator 2 cannot call api.hse_dashboard_company_home without HSE entitlement');
reset role;

select * from extensions.finish();
rollback;

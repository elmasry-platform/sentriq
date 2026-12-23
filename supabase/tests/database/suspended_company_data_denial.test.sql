-- A suspended company's members cannot read or change workspace data, with the application and its
-- auth guard entirely out of the picture.
--
-- Why this file exists: the backend guard (feat/suspended-company-workspace) fails OPEN when the status
-- read errors, and a guard that fails open cannot be the denial. So the denial has to be a property of
-- the database, and the question is whether it already is. It is: every workspace policy calls a
-- permission helper (private.can_access_hse, private.phase1_permission_allowed, private.can_access_core)
-- and each of those resolves the actor through `join core.tenants t ... and t.status='active'`. This
-- file measures that rather than asserting it from the migration text, and it measures it the way the
-- acceptance criterion words it: as the member, against the real tables and the real views the API
-- serves, with no request-level status lookup to fail open.
--
-- The fixture is deliberately a FULL member: an HSE entitlement on both tables, and a published role that
-- carries view_all, scope_assign and create_edit. Without that the baseline reads would be empty and every
-- denial below would pass for the wrong reason - an empty table looks exactly like a refusal.
--
-- The four things it pins:
--   * the workspace is closed to the member the moment the company is suspended (T08-T15);
--   * the evidence bucket follows, so a suspended company cannot write bytes even for an evidence row
--     that was already pending before the suspension (T16);
--   * api.my_capabilities refuses rather than answering an empty envelope, so the app cannot paint a
--     workspace for someone who can read nothing (T17);
--   * the control plane still manages the company (T20-T23), the denial is scoped to that one company
--     (T19), and it is a lock rather than damage: re-enabling restores reads and writes (T24-T25).
--
-- The one deliberate exception is T18: a member of a suspended company can still read that company's own
-- row (name and status), because private.is_active_member_of does not look at tenant status. That is what
-- lets the app name the company on the refusal screen.
--
-- Diagnostics: the DO blocks raise NOTICEs with the actual values and SQLSTATEs, because the CI log shows
-- only "Failed tests: <numbers>" and not the assertion messages.
--
-- No real company is touched: both tenants, both members and the operator are fixtures in this
-- transaction, and nothing here is committed.
begin;
select extensions.plan(27);
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
-- Match real Supabase: the API roles hold table privileges on storage.objects, so the denial in T16 is
-- RLS, not a missing grant.
grant select,insert,update,delete on storage.objects to anon, authenticated, service_role;

insert into auth.users(id,aud,role,email,encrypted_password,email_confirmed_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at) values
 ('a0000000-0000-0000-0000-000000000001','authenticated','authenticated','sc-operator@example.test','',now(),'{}','{}',now(),now()),
 ('a0000000-0000-0000-0000-000000000002','authenticated','authenticated','sc-member-a@example.test','',now(),'{}','{}',now(),now()),
 ('a0000000-0000-0000-0000-000000000003','authenticated','authenticated','sc-member-b@example.test','',now(),'{}','{}',now(),now());
select private.bootstrap_platform_owner('a0000000-0000-0000-0000-000000000001');

insert into core.tenants(id,code,name,created_by,timezone,primary_superadmin_email,profile_complete) values
 ('c1a00000-0000-0000-0000-00000000000a','SC-A','Suspend probe A','a0000000-0000-0000-0000-000000000001','Africa/Cairo','a@example.test',true),
 ('c1b00000-0000-0000-0000-00000000000b','SC-B','Suspend probe B','a0000000-0000-0000-0000-000000000001','Africa/Cairo','b@example.test',true);
insert into iam.memberships(id,tenant_id,user_id,member_role,status,display_name,email) values
 ('c4a00000-0000-0000-0000-000000000001','c1a00000-0000-0000-0000-00000000000a','a0000000-0000-0000-0000-000000000002','company_superadmin','active','Member A','sc-member-a@example.test'),
 ('c4b00000-0000-0000-0000-000000000001','c1b00000-0000-0000-0000-00000000000b','a0000000-0000-0000-0000-000000000003','company_superadmin','active','Member B','sc-member-b@example.test');

-- Both entitlement tables, because the two halves of the schema read different ones: can_access_hse reads
-- core.tenant_entitlements, and private.has_module_entitlement (behind the phase-1 helpers) reads
-- core.entitlement_grants.
insert into core.tenant_entitlements(tenant_id,module_key,status,changed_by)
 select x,'hse','active','a0000000-0000-0000-0000-000000000001'
 from (values ('c1a00000-0000-0000-0000-00000000000a'::uuid),('c1b00000-0000-0000-0000-00000000000b'::uuid)) v(x);
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment,source_kind,legacy_entitlement_id)
 select e.tenant_id,e.module_key,e.created_at,'infinity'::timestamptz,e.changed_by,'Synthetic suspended-company fixture','complimentary','legacy_backfill',e.id
 from core.tenant_entitlements e
 where e.tenant_id in ('c1a00000-0000-0000-0000-00000000000a','c1b00000-0000-0000-0000-00000000000b') and e.module_key='hse';

-- The members are company_superadmin, which is the arm both helpers short-circuit on: private.can_access_hse takes
-- `m.member_role='company_superadmin' or <permission row>`, and private.phase1_permission_allowed ends in the same
-- superadmin arm unless a iam.superadmin_capability_limits row narrows it (none here). So the fixture needs no role
-- and no per-member decision - and it cannot have one anyway: a management permission cannot live on a functional
-- role (private.guard_functional_role_permissions), and a member decision must be granted by someone who holds the
-- permission in that tenant (private.assert_permission_grantable), which the platform operator does not.
-- What it does need is the entitlement, on both tables: can_access_hse reads core.tenant_entitlements and
-- private.has_module_entitlement reads core.entitlement_grants.
insert into core.org_units(id,tenant_id,name) values
 ('c2a00000-0000-0000-0000-0000000000f1','c1a00000-0000-0000-0000-00000000000a','A operations'),
 ('c2b00000-0000-0000-0000-0000000000f1','c1b00000-0000-0000-0000-00000000000b','B operations');
insert into core.sites(id,tenant_id,org_unit_id,name,code) values
 ('c2a00000-0000-0000-0000-0000000000a1','c1a00000-0000-0000-0000-00000000000a','c2a00000-0000-0000-0000-0000000000f1','A site','SCA'),
 ('c2b00000-0000-0000-0000-0000000000b1','c1b00000-0000-0000-0000-00000000000b','c2b00000-0000-0000-0000-0000000000f1','B site','SCB');
insert into iam.site_access(tenant_id,membership_id,site_id,granted_by) values
 ('c1a00000-0000-0000-0000-00000000000a','c4a00000-0000-0000-0000-000000000001','c2a00000-0000-0000-0000-0000000000a1','a0000000-0000-0000-0000-000000000001'),
 ('c1b00000-0000-0000-0000-00000000000b','c4b00000-0000-0000-0000-000000000001','c2b00000-0000-0000-0000-0000000000b1','a0000000-0000-0000-0000-000000000001');

-- The inspection chain a finding hangs off. Fixture writes bypass the workflow triggers.
set local session_replication_role = replica;
insert into hse.form_templates(id,tenant_id,title,category,status,revision,definition,owner_membership_id,created_by) values
 ('c5a00000-0000-0000-0000-0000000000a1','c1a00000-0000-0000-0000-00000000000a','{"en":"T"}','t','published',1,'{}','c4a00000-0000-0000-0000-000000000001','a0000000-0000-0000-0000-000000000001'),
 ('c5b00000-0000-0000-0000-0000000000b1','c1b00000-0000-0000-0000-00000000000b','{"en":"T"}','t','published',1,'{}','c4b00000-0000-0000-0000-000000000001','a0000000-0000-0000-0000-000000000001');
insert into hse.form_versions(id,tenant_id,template_id,version,snapshot,published_by) values
 ('c6a00000-0000-0000-0000-0000000000a1','c1a00000-0000-0000-0000-00000000000a','c5a00000-0000-0000-0000-0000000000a1',1,'{}','a0000000-0000-0000-0000-000000000001'),
 ('c6b00000-0000-0000-0000-0000000000b1','c1b00000-0000-0000-0000-00000000000b','c5b00000-0000-0000-0000-0000000000b1',1,'{}','a0000000-0000-0000-0000-000000000001');
insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,status,current_stage,submitted_at) values
 ('c7a00000-0000-0000-0000-0000000000a1','c1a00000-0000-0000-0000-00000000000a','c2a00000-0000-0000-0000-0000000000a1','c5a00000-0000-0000-0000-0000000000a1','c6a00000-0000-0000-0000-0000000000a1','A inspection','c4a00000-0000-0000-0000-000000000001','submitted','reviewer_1',now()),
 ('c7b00000-0000-0000-0000-0000000000b1','c1b00000-0000-0000-0000-00000000000b','c2b00000-0000-0000-0000-0000000000b1','c5b00000-0000-0000-0000-0000000000b1','c6b00000-0000-0000-0000-0000000000b1','B inspection','c4b00000-0000-0000-0000-000000000001','submitted','reviewer_1',now());
insert into hse.findings(id,tenant_id,site_id,inspection_id,title,created_by) values
 ('c8a00000-0000-0000-0000-0000000000a1','c1a00000-0000-0000-0000-00000000000a','c2a00000-0000-0000-0000-0000000000a1','c7a00000-0000-0000-0000-0000000000a1','A finding','a0000000-0000-0000-0000-000000000001'),
 ('c8b00000-0000-0000-0000-0000000000b1','c1b00000-0000-0000-0000-00000000000b','c2b00000-0000-0000-0000-0000000000b1','c7b00000-0000-0000-0000-0000000000b1','B finding','a0000000-0000-0000-0000-000000000001');
insert into hse.people(id,tenant_id,display_name,person_kind,created_by,membership_id) values
 ('c9a00000-0000-0000-0000-0000000000a1','c1a00000-0000-0000-0000-00000000000a','A person','employee','a0000000-0000-0000-0000-000000000001','c4a00000-0000-0000-0000-000000000001'),
 ('c9b00000-0000-0000-0000-0000000000b1','c1b00000-0000-0000-0000-00000000000b','B person','employee','a0000000-0000-0000-0000-000000000001','c4b00000-0000-0000-0000-000000000001');
-- A pending upload that exists BEFORE the suspension: the object key the storage insert in T16 will use.
insert into hse.evidence_files(id,tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,uploaded_by,status) values
 ('caa00000-0000-0000-0000-0000000000a1','c1a00000-0000-0000-0000-00000000000a','c2a00000-0000-0000-0000-0000000000a1','finding','c8a00000-0000-0000-0000-0000000000a1','c1a00000-0000-0000-0000-00000000000a/c2a00000-0000-0000-0000-0000000000a1/pre-suspension.png','pre.png','image/png',10,'a0000000-0000-0000-0000-000000000002','pending');
set local session_replication_role = origin;
insert into storage.buckets(id,name,public) values ('sentriq-hse-evidence','sentriq-hse-evidence',false) on conflict do nothing;

-- Baseline: with the company active, the member really does reach this data. Without this the denials
-- below would prove nothing - an empty table looks exactly like a denial.
reset role;
select set_config('request.jwt.claim.sub','a0000000-0000-0000-0000-000000000002',true);
select set_config('request.jwt.claim.role','authenticated',true);
set local role authenticated;
do $$ begin
  raise notice 'BASELINE sites=% findings=% v_findings=% people=% org=% caps=%',
    (select count(*) from core.sites where tenant_id='c1a00000-0000-0000-0000-00000000000a'),
    (select count(*) from hse.findings where tenant_id='c1a00000-0000-0000-0000-00000000000a'),
    (select count(*) from api.v_findings where "workspaceId"='c1a00000-0000-0000-0000-00000000000a'),
    (select count(*) from hse.people where tenant_id='c1a00000-0000-0000-0000-00000000000a'),
    (select count(*) from core.org_units where tenant_id='c1a00000-0000-0000-0000-00000000000a'),
    (select count(*) from api.my_capabilities('c1a00000-0000-0000-0000-00000000000a'));
end $$;
select extensions.is((select count(*) from core.sites where tenant_id='c1a00000-0000-0000-0000-00000000000a'),1::bigint,'T01 an active company''s admin reads its sites');
select extensions.is((select count(*) from hse.findings where tenant_id='c1a00000-0000-0000-0000-00000000000a'),1::bigint,'T02 and reads its findings');
select extensions.is((select count(*) from api.v_findings where "workspaceId"='c1a00000-0000-0000-0000-00000000000a'),1::bigint,'T03 and reads them through the view the API serves');
select extensions.is((select count(*) from hse.people where tenant_id='c1a00000-0000-0000-0000-00000000000a'),1::bigint,'T04 and reads its people');
select extensions.ok((select count(*) from api.my_capabilities('c1a00000-0000-0000-0000-00000000000a')) > 0,'T05 and the capability envelope answers while the company is active');

-- The platform owner suspends it. This is the only write that changes state, and it is audited.
reset role;
select set_config('request.jwt.claim.sub','a0000000-0000-0000-0000-000000000001',true);
select set_config('request.jwt.claim.role','authenticated',true);
set local role authenticated;
select extensions.is(api.platform_company_status('c1a00000-0000-0000-0000-00000000000a','suspended','probe: suspended for the data-denial test')->>'status','suspended','T06 the platform owner suspends the company');
reset role;
select extensions.is((select count(*) from audit.events where tenant_id='c1a00000-0000-0000-0000-00000000000a' and action_key='platform.company.status.suspended' and note='probe: suspended for the data-denial test'),1::bigint,'T07 the suspension is audited with its reason');

-- Now the member again, with no request-level status lookup anywhere: whatever denies below is the
-- database, not the application.
select set_config('request.jwt.claim.sub','a0000000-0000-0000-0000-000000000002',true);
select set_config('request.jwt.claim.role','authenticated',true);
set local role authenticated;
do $$ begin
  raise notice 'SUSPENDED sites=% findings=% v_findings=% people=% org=% caps=%',
    (select count(*) from core.sites where tenant_id='c1a00000-0000-0000-0000-00000000000a'),
    (select count(*) from hse.findings where tenant_id='c1a00000-0000-0000-0000-00000000000a'),
    (select count(*) from api.v_findings where "workspaceId"='c1a00000-0000-0000-0000-00000000000a'),
    (select count(*) from hse.people where tenant_id='c1a00000-0000-0000-0000-00000000000a'),
    (select count(*) from core.org_units where tenant_id='c1a00000-0000-0000-0000-00000000000a'),
    (select count(*) from core.tenants where id='c1a00000-0000-0000-0000-00000000000a');
end $$;
select extensions.is((select count(*) from core.sites where tenant_id='c1a00000-0000-0000-0000-00000000000a'),0::bigint,'T08 a suspended company''s admin reads no sites');
select extensions.is((select count(*) from hse.findings where tenant_id='c1a00000-0000-0000-0000-00000000000a'),0::bigint,'T09 and no findings');
select extensions.is((select count(*) from api.v_findings where "workspaceId"='c1a00000-0000-0000-0000-00000000000a'),0::bigint,'T10 and the API view returns nothing either');
select extensions.is((select count(*) from hse.people where tenant_id='c1a00000-0000-0000-0000-00000000000a'),0::bigint,'T11 and no people');
select extensions.is((select count(*) from core.org_units where tenant_id='c1a00000-0000-0000-0000-00000000000a'),0::bigint,'T12 and no org units');
select extensions.throws_ok($$insert into hse.findings(tenant_id,site_id,inspection_id,title,created_by) values ('c1a00000-0000-0000-0000-00000000000a','c2a00000-0000-0000-0000-0000000000a1','c7a00000-0000-0000-0000-0000000000a1','smuggled finding','a0000000-0000-0000-0000-000000000002')$$,'42501',NULL,'T13 a suspended company''s admin cannot insert a finding');
with u as (
  update core.sites set name='renamed by a suspended company' where id='c2a00000-0000-0000-0000-0000000000a1' returning 1
) select extensions.is((select count(*) from u),0::bigint,'T14 and cannot update a site');
select extensions.throws_ok($$insert into hse.evidence_files(tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,uploaded_by) values ('c1a00000-0000-0000-0000-00000000000a','c2a00000-0000-0000-0000-0000000000a1','finding','c8a00000-0000-0000-0000-0000000000a1','c1a00000-0000-0000-0000-00000000000a/c2a00000-0000-0000-0000-0000000000a1/post-suspension.png','post.png','image/png',10,'a0000000-0000-0000-0000-000000000002')$$,'42501',NULL,'T15 and cannot register a new evidence file');
select extensions.throws_ok($$insert into storage.objects(bucket_id,name,owner) values ('sentriq-hse-evidence','c1a00000-0000-0000-0000-00000000000a/c2a00000-0000-0000-0000-0000000000a1/pre-suspension.png','a0000000-0000-0000-0000-000000000002')$$,'42501',NULL,'T16 and cannot write bytes for an evidence row that was pending before the suspension');
-- The structure RPCs are the second path into the same tables, and they are SECURITY DEFINER: they write as their
-- owner, so the RLS policies above never run for them. Their only gate is private.journey_can, which does not check
-- the company's status. These two assertions measure whether that is a real hole or only a code-reading worry.
do $$ declare v text; begin
  begin perform api.site_create('c1a00000-0000-0000-0000-00000000000a','RPC site',null,'RPCS','RPC city',null,null,'active'); v:='CREATED';
  exception when others then v := SQLSTATE || ' ' || SQLERRM; end;
  raise notice 'DIAG api.site_create -> %', v;
  begin perform api.org_unit_create('c1a00000-0000-0000-0000-00000000000a','RPC unit',null,'RPC unit',null,null,null); v:='CREATED';
  exception when others then v := SQLSTATE || ' ' || SQLERRM; end;
  raise notice 'DIAG api.org_unit_create -> %', v;
end $$;
select extensions.throws_ok($$select api.site_create('c1a00000-0000-0000-0000-00000000000a','RPC site 2',null,'RPCS2','RPC city',null,null,'active')$$,'42501',NULL,'T16a a suspended company''s admin cannot create a site through the RPC either');
select extensions.throws_ok($$select api.org_unit_create('c1a00000-0000-0000-0000-00000000000a','RPC unit 2',null,'RPC unit 2',null,null,null)$$,'42501',NULL,'T16b nor an org unit');
do $$ declare v text; begin
  begin
    insert into hse.findings(tenant_id,site_id,inspection_id,title,created_by) values ('c1a00000-0000-0000-0000-00000000000a','c2a00000-0000-0000-0000-0000000000a1','c7a00000-0000-0000-0000-0000000000a1','diag finding','a0000000-0000-0000-0000-000000000002');
    v := 'ALLOWED'; raise exception 'undo' using errcode='P0001';
  exception when sqlstate 'P0001' then null;
    when others then v := SQLSTATE || ' ' || SQLERRM; end;
  raise notice 'DIAG insert finding -> %', v;
  begin
    insert into storage.objects(bucket_id,name,owner) values ('sentriq-hse-evidence','c1a00000-0000-0000-0000-00000000000a/c2a00000-0000-0000-0000-0000000000a1/pre-suspension.png','a0000000-0000-0000-0000-000000000002');
    v := 'ALLOWED'; raise exception 'undo' using errcode='P0001';
  exception when sqlstate 'P0001' then null;
    when others then v := SQLSTATE || ' ' || SQLERRM; end;
  raise notice 'DIAG storage insert -> %', v;
  begin perform 1 from api.my_capabilities('c1a00000-0000-0000-0000-00000000000a'); v:='answered';
  exception when others then v := SQLSTATE || ' ' || SQLERRM; end;
  raise notice 'DIAG my_capabilities -> %', v;
end $$;
select extensions.throws_ok($$select * from api.my_capabilities('c1a00000-0000-0000-0000-00000000000a')$$,'42501',NULL,'T17 api.my_capabilities refuses instead of answering an empty envelope');
select extensions.is((select status from core.tenants where id='c1a00000-0000-0000-0000-00000000000a'),'suspended','T18 but the member can still read the company''s own row, name and status, for the refusal screen');

-- Scoped, not global: a member of another, active company is untouched by this suspension.
reset role;
select set_config('request.jwt.claim.sub','a0000000-0000-0000-0000-000000000003',true);
select set_config('request.jwt.claim.role','authenticated',true);
set local role authenticated;
do $$ begin raise notice 'CONTROL-B findings=%', (select count(*) from hse.findings where tenant_id='c1b00000-0000-0000-0000-00000000000b'); end $$;
select extensions.is((select count(*) from hse.findings where tenant_id='c1b00000-0000-0000-0000-00000000000b'),1::bigint,'T19 a member of another active company still reads their own findings');

-- The control plane still manages the suspended company.
reset role;
select set_config('request.jwt.claim.sub','a0000000-0000-0000-0000-000000000001',true);
select set_config('request.jwt.claim.role','authenticated',true);
set local role authenticated;
do $$ declare v text; begin
  begin v := (select r->>'status' from jsonb_array_elements(api.platform_list_companies(100,0)->'rows') r where r->>'id'='c1a00000-0000-0000-0000-00000000000a'); exception when others then v := SQLSTATE || ' ' || SQLERRM; end;
  raise notice 'OPERATOR platform_list_companies -> %', coalesce(v,'(no row)');
  begin perform api.platform_enter_company('c1a00000-0000-0000-0000-00000000000a'); v:='entered';
  exception when others then v := SQLSTATE || ' ' || SQLERRM; end;
  raise notice 'OPERATOR enter_company -> %', v;
end $$;
-- api.v_platform_companies is security_invoker over core.tenants and the restrictive platform read boundary makes it
-- return ZERO rows for a platform operator by design (202612200022 says so in its own header). The console's register is
-- api.platform_list_companies, which is definer, operator-gated, audited and unfiltered by status - so a suspended
-- company must still appear there, which is what the control plane needs to manage it.
select extensions.is((select r->>'status' from jsonb_array_elements(api.platform_list_companies(100,0)->'rows') r where r->>'id'='c1a00000-0000-0000-0000-00000000000a'),'suspended','T20 the platform register still lists the suspended company with its status');
select extensions.throws_ok($$select api.platform_enter_company('c1a00000-0000-0000-0000-00000000000a')$$,'22023',NULL,'T21 and the platform owner cannot enter it while it is suspended');
select extensions.is(api.platform_company_status('c1a00000-0000-0000-0000-00000000000a','active','probe: re-enabled after the data-denial test')->>'status','active','T22 the platform owner re-enables it');
reset role;
select extensions.is((select count(*) from audit.events where tenant_id='c1a00000-0000-0000-0000-00000000000a' and action_key='platform.company.status.active'),1::bigint,'T23 the re-enable is audited too');

-- A lock, not damage: everything the member had is still there and writable once the company is active.
select set_config('request.jwt.claim.sub','a0000000-0000-0000-0000-000000000002',true);
select set_config('request.jwt.claim.role','authenticated',true);
set local role authenticated;
do $$ begin raise notice 'RE-ENABLED findings=%', (select count(*) from hse.findings where tenant_id='c1a00000-0000-0000-0000-00000000000a'); end $$;
select extensions.is((select count(*) from hse.findings where tenant_id='c1a00000-0000-0000-0000-00000000000a'),1::bigint,'T24 re-enabling restores the member''s reads');
with u as (
  update core.sites set name='A site' where id='c2a00000-0000-0000-0000-0000000000a1' returning 1
) select extensions.is((select count(*) from u),1::bigint,'T25 and restores the member''s writes');

select * from extensions.finish();
rollback;

-- The state the deployed database is in when this branch arrives: rows already
-- carrying every value the older vocabularies allow. The chain has to apply over
-- these without rewriting them, so the seed puts one row in each.
--
-- Ids are fixed so the assertion can name what it expects. Nothing here is a
-- product fixture: it exists to be violated by a narrowing constraint.
begin;
-- Fixture rows, not a product path: the base guards that record an actor and check
-- permissions are bypassed the way the test suite's fixtures do it. The CHECK
-- constraints, which are what this run is about, still apply.
set local session_replication_role = replica;

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at) values
  ('f0000000-0000-0000-0000-00000000a001','authenticated','authenticated','legacy-owner@example.test',now(),now(),now()),
  ('f0000000-0000-0000-0000-00000000a002','authenticated','authenticated','legacy-admin@example.test',now(),now(),now()),
  ('f0000000-0000-0000-0000-00000000a003','authenticated','authenticated','legacy-employee@example.test',now(),now(),now());

-- The company's own superadmin is the actor for every seeded write, so the
-- triggers that record who did it see a verified company member.
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-00000000a001',true);
select set_config('request.jwt.claims','',true);

insert into core.tenants(id,name,status,created_by) values
  ('f1100001-0000-0000-0000-00000000b001','Legacy active','active','f0000000-0000-0000-0000-00000000a001'),
  ('f1200002-0000-0000-0000-00000000b002','Legacy suspended','suspended','f0000000-0000-0000-0000-00000000a001'),
  ('f1300003-0000-0000-0000-00000000b003','Legacy closed','closed','f0000000-0000-0000-0000-00000000a001');

insert into iam.memberships(id,tenant_id,user_id,member_role,status,email) values
  ('f2000000-0000-0000-0000-00000000c001','f1100001-0000-0000-0000-00000000b001','f0000000-0000-0000-0000-00000000a001','company_superadmin','active','legacy-owner@example.test'),
  ('f2000000-0000-0000-0000-00000000c002','f1100001-0000-0000-0000-00000000b001','f0000000-0000-0000-0000-00000000a002','company_admin','active','legacy-admin@example.test'),
  ('f2000000-0000-0000-0000-00000000c003','f1100001-0000-0000-0000-00000000b001','f0000000-0000-0000-0000-00000000a003','employee','active','legacy-employee@example.test');

insert into core.sites(id,tenant_id,name,code,status) values
  ('f3000000-0000-0000-0000-00000000d001','f1100001-0000-0000-0000-00000000b001','Legacy site active','LEG-A','active'),
  ('f3000000-0000-0000-0000-00000000d002','f1100001-0000-0000-0000-00000000b001','Legacy site inactive','LEG-B','inactive');

insert into hse.people(id,tenant_id,display_name,person_kind,status,created_by) values
  ('f4000000-0000-0000-0000-00000000e001','f1100001-0000-0000-0000-00000000b001','Active employee','employee','active','f0000000-0000-0000-0000-00000000a001'),
  ('f4000000-0000-0000-0000-00000000e002','f1100001-0000-0000-0000-00000000b001','Inactive visitor','visitor','inactive','f0000000-0000-0000-0000-00000000a001'),
  ('f4000000-0000-0000-0000-00000000e003','f1100001-0000-0000-0000-00000000b001','Temporary contractor','temporary','active','f0000000-0000-0000-0000-00000000a001');

insert into hse.person_engagements(id,tenant_id,person_id,site_id,engagement_type,status,created_by,starts_at,ends_at) values
  ('f5000000-0000-0000-0000-00000000f001','f1100001-0000-0000-0000-00000000b001','f4000000-0000-0000-0000-00000000e001','f3000000-0000-0000-0000-00000000d001','employee','active','f0000000-0000-0000-0000-00000000a001',now()-interval '400 days',null),
  ('f5000000-0000-0000-0000-00000000f002','f1100001-0000-0000-0000-00000000b001','f4000000-0000-0000-0000-00000000e002','f3000000-0000-0000-0000-00000000d001','visitor','ended','f0000000-0000-0000-0000-00000000a001',now()-interval '90 days',now()-interval '30 days'),
  ('f5000000-0000-0000-0000-00000000f003','f1100001-0000-0000-0000-00000000b001','f4000000-0000-0000-0000-00000000e003','f3000000-0000-0000-0000-00000000d001','temporary','cancelled','f0000000-0000-0000-0000-00000000a001',now()-interval '60 days',now()-interval '10 days');

-- The approval chain's five values, which 010 used to drop.
insert into hse.form_templates(id,tenant_id,title,category,status,owner_membership_id,created_by) values
  ('f6000000-0000-0000-0000-000000010001','f1100001-0000-0000-0000-00000000b001','{"en":"draft"}','audit','draft','f2000000-0000-0000-0000-00000000c001','f0000000-0000-0000-0000-00000000a001'),
  ('f6000000-0000-0000-0000-000000010002','f1100001-0000-0000-0000-00000000b001','{"en":"in approval"}','audit','in_approval','f2000000-0000-0000-0000-00000000c001','f0000000-0000-0000-0000-00000000a001'),
  ('f6000000-0000-0000-0000-000000010003','f1100001-0000-0000-0000-00000000b001','{"en":"published"}','audit','published','f2000000-0000-0000-0000-00000000c001','f0000000-0000-0000-0000-00000000a001'),
  ('f6000000-0000-0000-0000-000000010004','f1100001-0000-0000-0000-00000000b001','{"en":"retired"}','audit','retired','f2000000-0000-0000-0000-00000000c001','f0000000-0000-0000-0000-00000000a001'),
  ('f6000000-0000-0000-0000-000000010005','f1100001-0000-0000-0000-00000000b001','{"en":"archived"}','audit','archived','f2000000-0000-0000-0000-00000000c001','f0000000-0000-0000-0000-00000000a001');

insert into hse.form_versions(id,tenant_id,template_id,version,snapshot,published_by)
select ('f7000000-0000-0000-0000-00000002'||lpad(n::text,4,'0'))::uuid, 'f1100001-0000-0000-0000-00000000b001',
       ('f6000000-0000-0000-0000-00000001'||lpad(n::text,4,'0'))::uuid, 1, '{}'::jsonb, 'f0000000-0000-0000-0000-00000000a001'
  from generate_series(1,5) n;

insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,status,submitted_at)
select ('f8000000-0000-0000-0000-00000003'||lpad(n::text,4,'0'))::uuid, 'f1100001-0000-0000-0000-00000000b001',
       'f3000000-0000-0000-0000-00000000d001',
       ('f6000000-0000-0000-0000-00000001'||lpad(n::text,4,'0'))::uuid,
       ('f7000000-0000-0000-0000-00000002'||lpad(n::text,4,'0'))::uuid,
       'Legacy inspection '||st.status, 'f2000000-0000-0000-0000-00000000c003', st.status,
       case when st.status = 'draft' then null else now() end
  from (values (1,'draft'),(2,'submitted'),(3,'in_review'),(4,'returned'),(5,'approved')) st(n,status);

insert into hse.findings(id,tenant_id,site_id,inspection_id,title,priority,status,created_by,photo_refs)
select ('f9000000-0000-0000-0000-00000004'||lpad(n::text,4,'0'))::uuid, 'f1100001-0000-0000-0000-00000000b001',
       'f3000000-0000-0000-0000-00000000d001',
       ('f8000000-0000-0000-0000-00000003'||lpad(n::text,4,'0'))::uuid,
       'Legacy finding '||st.status, st.priority, st.status, 'f0000000-0000-0000-0000-00000000a001', '{}'::text[]
  from (values (1,'open','low'),(2,'action_created','high'),(3,'resolved','critical')) st(n,status,priority);

insert into hse.corrective_actions(id,tenant_id,site_id,finding_id,inspection_id,title,owner_membership_id,priority,status,created_by)
select ('fa000000-0000-0000-0000-00000005'||lpad(n::text,4,'0'))::uuid, 'f1100001-0000-0000-0000-00000000b001',
       'f3000000-0000-0000-0000-00000000d001',
       ('f9000000-0000-0000-0000-00000004'||lpad(n::text,4,'0'))::uuid,
       ('f8000000-0000-0000-0000-00000003'||lpad(n::text,4,'0'))::uuid,
       'Legacy action '||st.status, 'f2000000-0000-0000-0000-00000000c002', st.priority, st.status,
       'f0000000-0000-0000-0000-00000000a001'
  from (values (1,'open','low'),(2,'in_progress','medium'),(3,'closure_requested','high'),(4,'closed','critical')) st(n,status,priority);

-- A second tenant with the same shape, so the per-tenant numbering reaches the same
-- numbers in both. A unique index on a code alone fails here; one on (tenant_id, code)
-- does not. This is the collision staging found with 19 codes across 4 tenants.
insert into hse.form_templates(id,tenant_id,title,category,status,owner_membership_id,created_by) values
  ('f6000000-0000-0000-0000-000000011001','f1200002-0000-0000-0000-00000000b002','{"en":"draft"}','audit','draft','f2000000-0000-0000-0000-00000000c001','f0000000-0000-0000-0000-00000000a001'),
  ('f6000000-0000-0000-0000-000000011002','f1200002-0000-0000-0000-00000000b002','{"en":"in approval"}','audit','in_approval','f2000000-0000-0000-0000-00000000c001','f0000000-0000-0000-0000-00000000a001'),
  ('f6000000-0000-0000-0000-000000011003','f1200002-0000-0000-0000-00000000b002','{"en":"published"}','audit','published','f2000000-0000-0000-0000-00000000c001','f0000000-0000-0000-0000-00000000a001'),
  ('f6000000-0000-0000-0000-000000011004','f1200002-0000-0000-0000-00000000b002','{"en":"retired"}','audit','retired','f2000000-0000-0000-0000-00000000c001','f0000000-0000-0000-0000-00000000a001'),
  ('f6000000-0000-0000-0000-000000011005','f1200002-0000-0000-0000-00000000b002','{"en":"archived"}','audit','archived','f2000000-0000-0000-0000-00000000c001','f0000000-0000-0000-0000-00000000a001');

insert into hse.form_versions(id,tenant_id,template_id,version,snapshot,published_by)
select ('f7000000-0000-0000-0000-00000012'||lpad(n::text,4,'0'))::uuid, 'f1200002-0000-0000-0000-00000000b002',
       ('f6000000-0000-0000-0000-00000011'||lpad(n::text,4,'0'))::uuid, 1, '{}'::jsonb, 'f0000000-0000-0000-0000-00000000a001'
  from generate_series(1,5) n;

insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,status,submitted_at)
select ('f8000000-0000-0000-0000-00000013'||lpad(n::text,4,'0'))::uuid, 'f1200002-0000-0000-0000-00000000b002',
       'f3000000-0000-0000-0000-00000000d001',
       ('f6000000-0000-0000-0000-00000011'||lpad(n::text,4,'0'))::uuid,
       ('f7000000-0000-0000-0000-00000012'||lpad(n::text,4,'0'))::uuid,
       'Legacy inspection '||st.status, 'f2000000-0000-0000-0000-00000000c003', st.status,
       case when st.status = 'draft' then null else now() end
  from (values (1,'draft'),(2,'submitted'),(3,'in_review'),(4,'returned'),(5,'approved')) st(n,status);

insert into hse.findings(id,tenant_id,site_id,inspection_id,title,priority,status,created_by,photo_refs)
select ('f9000000-0000-0000-0000-00000014'||lpad(n::text,4,'0'))::uuid, 'f1200002-0000-0000-0000-00000000b002',
       'f3000000-0000-0000-0000-00000000d001',
       ('f8000000-0000-0000-0000-00000013'||lpad(n::text,4,'0'))::uuid,
       'Legacy finding '||st.status, st.priority, st.status, 'f0000000-0000-0000-0000-00000000a001', '{}'::text[]
  from (values (1,'open','low'),(2,'action_created','high'),(3,'resolved','critical')) st(n,status,priority);

insert into hse.corrective_actions(id,tenant_id,site_id,finding_id,inspection_id,title,owner_membership_id,priority,status,created_by)
select ('fa000000-0000-0000-0000-00000015'||lpad(n::text,4,'0'))::uuid, 'f1200002-0000-0000-0000-00000000b002',
       'f3000000-0000-0000-0000-00000000d001',
       ('f9000000-0000-0000-0000-00000014'||lpad(n::text,4,'0'))::uuid,
       ('f8000000-0000-0000-0000-00000013'||lpad(n::text,4,'0'))::uuid,
       'Legacy action '||st.status, 'f2000000-0000-0000-0000-00000000c002', st.priority, st.status,
       'f0000000-0000-0000-0000-00000000a001'
  from (values (1,'open','low'),(2,'in_progress','medium'),(3,'closure_requested','high'),(4,'closed','critical')) st(n,status,priority);

insert into hse.form_templates(id,tenant_id,title,category,status,owner_membership_id,created_by) values
  ('f6000000-0000-0000-0000-000000021001','f1300003-0000-0000-0000-00000000b003','{"en":"bulk"}','audit','published','f2000000-0000-0000-0000-00000000c001','f0000000-0000-0000-0000-00000000a001');
insert into hse.form_versions(id,tenant_id,template_id,version,snapshot,published_by) values
  ('f7000000-0000-0000-0000-000000022001','f1300003-0000-0000-0000-00000000b003','f6000000-0000-0000-0000-000000021001',1,'{}'::jsonb,'f0000000-0000-0000-0000-00000000a001');
insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,status,submitted_at,created_at)
select ('fb000000-0000-0000-0000-'||lpad(n::text,12,'0'))::uuid, 'f1300003-0000-0000-0000-00000000b003',
       'f3000000-0000-0000-0000-00000000d001',
       'f6000000-0000-0000-0000-000000021001','f7000000-0000-0000-0000-000000022001',
       'Bulk inspection '||n, 'f2000000-0000-0000-0000-00000000c003','draft',null,
       timestamptz '2026-01-01 00:00:00+00' + (n || ' minutes')::interval
  from generate_series(1,1023) n;

set local session_replication_role = origin;
commit;

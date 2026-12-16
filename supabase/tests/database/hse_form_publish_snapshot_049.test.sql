-- 049: a form published through api.hse_form_publish can be answered and submitted through the sync
-- route, with no republish. The RPC used to store the bare definition while every read path expects
-- snapshot->'definition', so the evaluator saw a null definition and every answer came back
-- question_unknown. The second half of the test answers a version whose snapshot is bare, the shape
-- the rows already in the database have, to prove the tolerant reader covers them.
begin;
select extensions.plan(9);
grant usage on schema extensions to anon, authenticated, service_role;

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at) values
 ('d0490000-0000-0000-0000-000000000001','authenticated','authenticated','publisher@example.test',now(),now(),now()),
 ('d0490000-0000-0000-0000-000000000002','authenticated','authenticated','author@example.test',now(),now(),now());
insert into core.tenants(id,name,created_by) values
 ('d1490000-0000-0000-0000-000000000001','Publish Shape Co','d0490000-0000-0000-0000-000000000001');
insert into iam.memberships(id,tenant_id,user_id,member_role,email,status) values
 ('d2490000-0000-0000-0000-000000000001','d1490000-0000-0000-0000-000000000001','d0490000-0000-0000-0000-000000000001','company_superadmin','publisher@example.test','active');
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment)
 values ('d1490000-0000-0000-0000-000000000001','hse',now()-interval '1 day',now()+interval '30 days','d0490000-0000-0000-0000-000000000001','049 fixture','complimentary');
insert into core.sites(id,tenant_id,name,code) values
 ('d3490000-0000-0000-0000-000000000001','d1490000-0000-0000-0000-000000000001','Publish Site','PS-1');

-- a draft journey form, published through the RPC rather than inserted
insert into hse.form_templates(id,tenant_id,code,title,category,status,revision,definition,owner_membership_id,created_by) values
 ('d4490000-0000-0000-0000-000000000001','d1490000-0000-0000-0000-000000000001','PUB-049',
  '{"en":"Publish 049","ar":"نشر ٠٤٩"}','hse','in_approval',1,
  '{"sections":[{"id":"s1","title":{"en":"Section one","ar":"قسم"},"questionIds":["pq1","pq2"]}],"questions":[{"id":"pq1","sectionId":"s1","type":"boolean","title":{"en":"Any hazard?","ar":"خطر؟"},"required":false,"config":{},"conditions":[],"scoring":{"weight":1,"included":false}},{"id":"pq2","sectionId":"s1","type":"short_text","title":{"en":"Notes","ar":"ملاحظات"},"required":false,"config":{"maxLength":100},"conditions":[],"scoring":{"weight":1,"included":false}}]}'::jsonb,
  'd2490000-0000-0000-0000-000000000001','d0490000-0000-0000-0000-000000000002'),
 ('d4490000-0000-0000-0000-000000000002','d1490000-0000-0000-0000-000000000001','BARE-049',
  '{"en":"Bare 049","ar":"قديم ٠٤٩"}','hse','published',1,
  '{"sections":[{"id":"s1","title":{"en":"Section one","ar":"قسم"},"questionIds":["bq1"]}],"questions":[{"id":"bq1","sectionId":"s1","type":"boolean","title":{"en":"Any hazard?","ar":"خطر؟"},"required":false,"config":{},"conditions":[],"scoring":{"weight":1,"included":false}}]}'::jsonb,
  'd2490000-0000-0000-0000-000000000001','d0490000-0000-0000-0000-000000000002');
-- a version whose snapshot is bare, the shape already in the deployed database
insert into hse.form_versions(id,tenant_id,template_id,version,snapshot,published_by,published_at) values
 ('d5490000-0000-0000-0000-000000000002','d1490000-0000-0000-0000-000000000001','d4490000-0000-0000-0000-000000000002',1,
  '{"sections":[{"id":"s1","title":{"en":"Section one","ar":"قسم"},"questionIds":["bq1"]}],"questions":[{"id":"bq1","sectionId":"s1","type":"boolean","title":{"en":"Any hazard?","ar":"خطر؟"},"required":false,"config":{},"conditions":[],"scoring":{"weight":1,"included":false}}]}'::jsonb,
  'd0490000-0000-0000-0000-000000000001',now());

create temp table p049 (key text primary key, value jsonb);
grant all on p049 to authenticated;
grant usage on schema auth to authenticated;
set local role authenticated;
select set_config('request.jwt.claim.sub','d0490000-0000-0000-0000-000000000001',true);
select set_config('request.jwt.claim.role','authenticated',true);

insert into p049 select 'publish', api.hse_form_publish('d4490000-0000-0000-0000-000000000001',1);
insert into p049 select 'start', api.hse_inspection_start('d1490000-0000-0000-0000-000000000001','d4490000-0000-0000-0000-000000000001',
  'd3490000-0000-0000-0000-000000000001','Area A','d2490000-0000-0000-0000-000000000001','Publish 049 inspection');
insert into p049 select 'answers', api.inspection_sync(jsonb_build_array(jsonb_build_object(
  'tenantId','d1490000-0000-0000-0000-000000000001','clientOpId','d6490000-0000-0000-0000-000000000001',
  'inspectionId',(select value->>'id' from p049 where key='start')::uuid,'op','answers',
  'expectedRevision',(select revision from hse.inspections where id=(select value->>'id' from p049 where key='start')::uuid),
  'answers',jsonb_build_array(jsonb_build_object('questionId','pq1','value',true),jsonb_build_object('questionId','pq2','value','checked')))));
insert into p049 select 'submit', api.inspection_sync(jsonb_build_array(jsonb_build_object(
  'tenantId','d1490000-0000-0000-0000-000000000001','clientOpId','d6490000-0000-0000-0000-000000000002',
  'inspectionId',(select value->>'id' from p049 where key='start')::uuid,'op','submit',
  'expectedRevision',(select revision from hse.inspections where id=(select value->>'id' from p049 where key='start')::uuid))));

-- the bare snapshot, the shape the deployed rows have
insert into p049 select 'bare_start', api.hse_inspection_start('d1490000-0000-0000-0000-000000000001','d4490000-0000-0000-0000-000000000002',
  'd3490000-0000-0000-0000-000000000001','Area B','d2490000-0000-0000-0000-000000000001','Bare 049 inspection');
insert into p049 select 'bare_answers', api.inspection_sync(jsonb_build_array(jsonb_build_object(
  'tenantId','d1490000-0000-0000-0000-000000000001','clientOpId','d6490000-0000-0000-0000-000000000003',
  'inspectionId',(select value->>'id' from p049 where key='bare_start')::uuid,'op','answers',
  'expectedRevision',(select revision from hse.inspections where id=(select value->>'id' from p049 where key='bare_start')::uuid),
  'answers',jsonb_build_array(jsonb_build_object('questionId','bq1','value',true)))));
insert into p049 select 'bare_submit', api.inspection_sync(jsonb_build_array(jsonb_build_object(
  'tenantId','d1490000-0000-0000-0000-000000000001','clientOpId','d6490000-0000-0000-0000-000000000004',
  'inspectionId',(select value->>'id' from p049 where key='bare_start')::uuid,'op','submit',
  'expectedRevision',(select revision from hse.inspections where id=(select value->>'id' from p049 where key='bare_start')::uuid))));
reset role;

select extensions.is(
  (select value->>'version' from p049 where key='publish'), '1',
  'the publish RPC reports the version it created');
select extensions.is(
  (select jsonb_typeof(snapshot->'definition') from hse.form_versions where template_id='d4490000-0000-0000-0000-000000000001'), 'object',
  'the published snapshot is wrapped in definition, the shape every read path expects');
select extensions.is(
  (select jsonb_array_length(value->'responses') from p049 where key='start'), 2,
  'an inspection of the published form starts with a response per question');
select extensions.is(
  (select value->'results'->0->>'status' from p049 where key='answers'), 'applied',
  'the sync answers op applies to a form published through the RPC');
select extensions.is(
  coalesce(jsonb_array_length((select value->'results'->0->'errors' from p049 where key='answers')),0), 0,
  'no answer is rejected as question_unknown');
select extensions.is(
  (select value->'results'->0->>'status' from p049 where key='submit'), 'applied',
  'the sync submit op applies to a form published through the RPC');
select extensions.is(
  (select status from hse.inspections where id=(select value->>'id' from p049 where key='start')::uuid), 'submitted',
  'the published-form inspection is submitted');
select extensions.is(
  (select value->'results'->0->>'status' from p049 where key='bare_answers'), 'applied',
  'a version stored with a bare snapshot still answers through the sync route');
select extensions.is(
  (select value->'results'->0->>'status' from p049 where key='bare_submit'), 'applied',
  'a version stored with a bare snapshot still submits through the sync route');

select * from extensions.finish();
rollback;

-- 048: a journey form answered and submitted through api.inspection_sync, end to end.
--
-- A journey definition keeps its questions inside sections[].questions[]. Before 048 the sync
-- evaluator looked only at a top-level definition->'questions', rejected every journey answer as
-- question_unknown, then as answer_type_invalid once the shape was read, and the sync guards
-- refused an 'in_progress' inspection as already submitted. Nothing tested the sync path against
-- a journey form, so all three went unnoticed. The flat-form case is here too, to prove it did
-- not change.
begin;
select extensions.plan(15);
grant usage on schema extensions to anon, authenticated, service_role;

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
values ('d0480000-0000-0000-0000-000000000001','authenticated','authenticated','journey-inspector@example.test',now(),now(),now());

insert into core.tenants(id,name,created_by) values
 ('d1480000-0000-0000-0000-000000000001','Journey Sync Co','d0480000-0000-0000-0000-000000000001');
insert into iam.memberships(id,tenant_id,user_id,member_role,email,status) values
 ('d2480000-0000-0000-0000-000000000001','d1480000-0000-0000-0000-000000000001','d0480000-0000-0000-0000-000000000001','company_superadmin','journey-inspector@example.test','active');
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment)
 values ('d1480000-0000-0000-0000-000000000001','hse',now()-interval '1 day',now()+interval '30 days','d0480000-0000-0000-0000-000000000001','048 fixture','complimentary');
insert into core.sites(id,tenant_id,name,code) values
 ('d3480000-0000-0000-0000-000000000001','d1480000-0000-0000-0000-000000000001','Journey Site','JS-1');

-- A sectioned definition with no top-level questions at all, which is what a journey form is.
insert into hse.form_templates(id,tenant_id,code,title,category,status,revision,definition,owner_membership_id,created_by) values
 ('d4480000-0000-0000-0000-000000000001','d1480000-0000-0000-0000-000000000001','JRN-048',
  '{"en":"Journey 048","ar":"رحلة ٠٤٨"}','hse','published',1,
  '{"sections":[{"id":"s1","titleEn":"Section one","titleAr":"قسم","questions":[{"id":"jq1","code":"J1","promptEn":"Any hazard?","promptAr":"خطر؟","defaultFindingSeverity":"high"},{"id":"jq2","code":"J2","promptEn":"Notes","promptAr":"ملاحظات"}]}]}'::jsonb,
  'd2480000-0000-0000-0000-000000000001','d0480000-0000-0000-0000-000000000001'),
 ('d4480000-0000-0000-0000-000000000002','d1480000-0000-0000-0000-000000000001','FLT-048',
  '{"en":"Flat 048","ar":"مسطح ٠٤٨"}','hse','published',1,
  '{"questions":[{"id":"fq1","type":"boolean","title":{"en":"Safe?","ar":"آمن؟"},"required":false,"config":{},"conditions":[],"scoring":{"weight":1,"included":false}}]}'::jsonb,
  'd2480000-0000-0000-0000-000000000001','d0480000-0000-0000-0000-000000000001'),
 ('d4480000-0000-0000-0000-000000000003','d1480000-0000-0000-0000-000000000001','JRN-048B',
  '{"en":"Journey 048B","ar":"رحلة ٠٤٨ب"}','hse','published',1,
  '{"sections":[{"id":"s1","titleEn":"Section one","titleAr":"قسم","questionIds":["kq1","kq2"]}],"questions":[{"id":"kq1","sectionId":"s1","code":"K1","promptEn":"Any hazard?","promptAr":"خطر؟","defaultFindingSeverity":"high"},{"id":"kq2","sectionId":"s1","code":"K2","promptEn":"Notes","promptAr":"ملاحظات"}]}'::jsonb,
  'd2480000-0000-0000-0000-000000000001','d0480000-0000-0000-0000-000000000001');
insert into hse.form_versions(id,tenant_id,template_id,version,snapshot,published_by,published_at) values
 ('d5480000-0000-0000-0000-000000000001','d1480000-0000-0000-0000-000000000001','d4480000-0000-0000-0000-000000000001',1,
  '{"definition":{"sections":[{"id":"s1","titleEn":"Section one","titleAr":"قسم","questions":[{"id":"jq1","code":"J1","promptEn":"Any hazard?","promptAr":"خطر؟","defaultFindingSeverity":"high"},{"id":"jq2","code":"J2","promptEn":"Notes","promptAr":"ملاحظات"}]}]}}'::jsonb,
  'd0480000-0000-0000-0000-000000000001',now()),
 ('d5480000-0000-0000-0000-000000000003','d1480000-0000-0000-0000-000000000001','d4480000-0000-0000-0000-000000000003',1,
  '{"definition":{"sections":[{"id":"s1","titleEn":"Section one","titleAr":"قسم","questionIds":["kq1","kq2"]}],"questions":[{"id":"kq1","sectionId":"s1","code":"K1","promptEn":"Any hazard?","promptAr":"خطر؟","defaultFindingSeverity":"high"},{"id":"kq2","sectionId":"s1","code":"K2","promptEn":"Notes","promptAr":"ملاحظات"}]}}'::jsonb,
  'd0480000-0000-0000-0000-000000000001',now());

create temp table j048 (key text primary key, value jsonb);
grant all on j048 to authenticated;

-- The start and the sync ops run as the signed-in inspector, the way the API calls them.
grant usage on schema auth to authenticated;
set local role authenticated;
select set_config('request.jwt.claim.sub','d0480000-0000-0000-0000-000000000001',true);
select set_config('request.jwt.claim.role','authenticated',true);

insert into j048 select 'start', api.hse_inspection_start('d1480000-0000-0000-0000-000000000001','d4480000-0000-0000-0000-000000000001',
  'd3480000-0000-0000-0000-000000000001','Area A','d2480000-0000-0000-0000-000000000001','Journey 048 inspection');

insert into j048 select 'answers', api.inspection_sync(jsonb_build_array(jsonb_build_object(
  'tenantId','d1480000-0000-0000-0000-000000000001','clientOpId','d6480000-0000-0000-0000-000000000001',
  'inspectionId',(select value->>'id' from j048 where key='start')::uuid,'op','answers',
  'expectedRevision',(select revision from hse.inspections where id=(select value->>'id' from j048 where key='start')::uuid),
  'answers',jsonb_build_array(jsonb_build_object('questionId','jq1','value','yes'),jsonb_build_object('questionId','jq2','value','checked')))));
insert into j048 select 'submit', api.inspection_sync(jsonb_build_array(jsonb_build_object(
  'tenantId','d1480000-0000-0000-0000-000000000001','clientOpId','d6480000-0000-0000-0000-000000000002',
  'inspectionId',(select value->>'id' from j048 where key='start')::uuid,'op','submit',
  'expectedRevision',(select revision from hse.inspections where id=(select value->>'id' from j048 where key='start')::uuid))));

-- the form-library shape (top-level questions, sections naming them by questionIds) through the
-- runner route: start, save, submit
insert into j048 select 'lib_start', api.hse_inspection_start('d1480000-0000-0000-0000-000000000001','d4480000-0000-0000-0000-000000000003',
  'd3480000-0000-0000-0000-000000000001','Area C','d2480000-0000-0000-0000-000000000001','Library 048 inspection');
insert into j048 select 'lib_save', api.hse_inspection_save_responses(
  (select value->>'id' from j048 where key='lib_start')::uuid,
  (select jsonb_agg(jsonb_build_object('questionId', r->>'questionId', 'value', case when r->>'questionId'='kq1' then 'yes' else 'checked' end,
     'flagged', false, 'flagNote', null, 'evidence', '[]'::jsonb))
     from jsonb_array_elements((select value->'responses' from j048 where key='lib_start')) r),
  (select revision from hse.inspections where id=(select value->>'id' from j048 where key='lib_start')::uuid));
insert into j048 select 'lib_submit', api.hse_inspection_submit(
  (select value->>'id' from j048 where key='lib_start')::uuid,
  (select answers from hse.inspections where id=(select value->>'id' from j048 where key='lib_start')::uuid),
  (select revision from hse.inspections where id=(select value->>'id' from j048 where key='lib_start')::uuid));

reset role;

select extensions.is(
  jsonb_array_length((select value->'responses' from j048 where key='start')), 2,
  'a sectioned journey definition starts with its two questions flattened into responses');
select extensions.is(
  (select value->'results'->0->>'status' from j048 where key='answers'), 'applied',
  'the sync answers op applies to a journey inspection instead of rejecting the questions');
select extensions.is(
  coalesce(jsonb_array_length((select value->'results'->0->'errors' from j048 where key='answers')),0), 0,
  'a journey answer raises no question_unknown and no answer_type_invalid');
select extensions.is(
  (select jsonb_array_length(answers) from hse.inspections where id=(select value->>'id' from j048 where key='start')::uuid), 2,
  'both journey answers are stored on the inspection');
select extensions.is(
  (select value->'results'->0->>'status' from j048 where key='submit'), 'applied',
  'the sync submit op applies from the journey in_progress state');
select extensions.is(
  (select value->'results'->0->>'stage' from j048 where key='submit'), 'reviewer_1',
  'the submitted journey inspection enters the review chain at reviewer_1');
select extensions.is(
  (select status from hse.inspections where id=(select value->>'id' from j048 where key='start')::uuid), 'submitted',
  'the journey inspection is submitted');
select extensions.is(
  jsonb_array_length((select value->'results'->0->'dropped' from j048 where key='submit')), 0,
  'no visible journey answer is dropped at submit');
select extensions.is(
  (select count(*)::int from hse.sync_operations where inspection_id=(select value->>'id' from j048 where key='start')::uuid), 2,
  'both journey ops are logged in the sync log');
select extensions.is(
  jsonb_array_length((select value->'responses' from j048 where key='lib_start')), 2,
  'a library-shape journey form starts with one response per question instead of an empty array');
select extensions.is(
  (select value->>'savedAt' from j048 where key='lib_save') is not null, true,
  'the runner save route accepts answers against the seeded responses');
select extensions.is(
  (select status from hse.inspections where id=(select value->>'id' from j048 where key='lib_start')::uuid), 'completed',
  'the runner submit route completes a library-shape journey inspection');
select extensions.is(
  jsonb_array_length((select answers from hse.inspections where id=(select value->>'id' from j048 where key='lib_start')::uuid)), 2,
  'both runner answers are stored');

select extensions.is(
  private.form_questions('{"sections":[{"questions":[{"id":"a"}]},{"questions":[{"id":"b"}]}]}'::jsonb)->1->>'id', 'b',
  'form_questions flattens sections in order');
select extensions.is(
  private.form_questions('{"questions":[{"id":"x"}]}'::jsonb)->0->>'id', 'x',
  'form_questions leaves a flat definition alone');

select * from extensions.finish();
rollback;

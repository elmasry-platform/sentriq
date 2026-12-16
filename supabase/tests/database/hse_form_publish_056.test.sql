-- A draft form publishes through api.hse_form_publish.
--
-- Before 056 that call raised form_not_in_approval for every real session, because the RPC inserted the
-- version while the template was still a draft and private.guard_form_version_insert refuses that. The
-- fix runs submit, approve and publish in one transaction as definer, so this test drives the RPC the way
-- the journey screen does: as a signed-in member, not as postgres.
--
-- DECISION-7: the author may publish in one call, but only while holding approve rights. So the test
-- covers both sides of that line, an admin author who holds the key publishing their own draft, and an
-- employee author without it being refused.
begin;
select extensions.plan(11);

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at) values
 ('c0000000-0000-0000-0000-0000000000f1','authenticated','authenticated','fp-author@example.test',now(),now(),now()),
 ('c0000000-0000-0000-0000-0000000000f2','authenticated','authenticated','fp-approver@example.test',now(),now(),now()),
 ('c0000000-0000-0000-0000-0000000000f3','authenticated','authenticated','fp-employee@example.test',now(),now(),now()),
 ('c0000000-0000-0000-0000-0000000000f4','authenticated','authenticated','fp-employee-author@example.test',now(),now(),now());

insert into core.tenants(id,name,created_by) values
 ('c1000000-0000-0000-0000-0000000000f1','Form Publish','c0000000-0000-0000-0000-0000000000f1');

insert into iam.memberships(id,tenant_id,user_id,member_role,email,status) values
 ('c2000000-0000-0000-0000-0000000000f1','c1000000-0000-0000-0000-0000000000f1','c0000000-0000-0000-0000-0000000000f1','company_admin','fp-author@example.test','active'),
 ('c2000000-0000-0000-0000-0000000000f4','c1000000-0000-0000-0000-0000000000f1','c0000000-0000-0000-0000-0000000000f4','employee','fp-employee-author@example.test','active'),
 ('c2000000-0000-0000-0000-0000000000f2','c1000000-0000-0000-0000-0000000000f1','c0000000-0000-0000-0000-0000000000f2','company_superadmin','fp-approver@example.test','active'),
 ('c2000000-0000-0000-0000-0000000000f3','c1000000-0000-0000-0000-0000000000f1','c0000000-0000-0000-0000-0000000000f3','employee','fp-employee@example.test','active');

insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment)
values ('c1000000-0000-0000-0000-0000000000f1','hse',now()-interval '1 day',now()+interval '30 days',
        'c0000000-0000-0000-0000-0000000000f1','Form publish fixture','complimentary');

-- The admin author holds approve rights through a published admin-family role version, which is the
-- DECISION-7 condition for publishing their own form in one call.
insert into iam.roles(id,tenant_id,role_key,label,role_family,protected,active,created_by)
values ('c3000000-0000-0000-0000-0000000000f1','c1000000-0000-0000-0000-0000000000f1','form_approver','Form approver','admin',false,true,'c0000000-0000-0000-0000-0000000000f1');
-- The version is written as a draft, given its permission, then published: a published version's
-- permissions are immutable, so the order matters.
insert into iam.role_versions(id,tenant_id,role_id,version_no,role_family,status,created_by)
values ('c4000000-0000-0000-0000-0000000000f1','c1000000-0000-0000-0000-0000000000f1','c3000000-0000-0000-0000-0000000000f1',1,'admin','draft','c0000000-0000-0000-0000-0000000000f1');
insert into iam.role_version_permissions(tenant_id,role_version_id,permission_key,scope_kind,can_read,can_write)
values ('c1000000-0000-0000-0000-0000000000f1','c4000000-0000-0000-0000-0000000000f1','hse.forms.approve','tenant',true,true);
update iam.role_versions set status='published', published_at=now()
 where id='c4000000-0000-0000-0000-0000000000f1';
insert into iam.membership_roles(tenant_id,membership_id,role_id,role_version_id,granted_by)
values ('c1000000-0000-0000-0000-0000000000f1','c2000000-0000-0000-0000-0000000000f1','c3000000-0000-0000-0000-0000000000f1','c4000000-0000-0000-0000-0000000000f1','c0000000-0000-0000-0000-0000000000f1');

-- The draft the author wrote. Inserted as postgres so the fixture needs no session.
insert into hse.form_templates(id,tenant_id,title,category,status,revision,definition,owner_membership_id,created_by,languages,last_edited_by)
values ('c5000000-0000-0000-0000-0000000000f1','c1000000-0000-0000-0000-0000000000f1',
        '{"en":"Publish probe","ar":"فحص النشر"}','general','draft',1,
        '{"sections":[{"id":"s1","title":{"en":"S","ar":"ق"},"description":{"en":"","ar":""},"questionIds":["q1"]}],"questions":[{"id":"q1","sectionId":"s1","type":"short_text","title":{"en":"Name","ar":"الاسم"},"required":true,"config":{"maxLength":100,"minLength":0},"conditions":[],"scoring":{"weight":1}}]}'::jsonb,
        'c2000000-0000-0000-0000-0000000000f1','c0000000-0000-0000-0000-0000000000f1',array['en','ar'],'c0000000-0000-0000-0000-0000000000f1');

-- A second draft, this one authored by the admin who holds approve rights (DECISION-7 allows it).
insert into hse.form_templates(id,tenant_id,title,category,status,revision,definition,owner_membership_id,created_by,languages,last_edited_by)
select 'c5000000-0000-0000-0000-0000000000f2', tenant_id, '{"en":"Own draft","ar":"مسودة"}', category, 'draft', 1,
       definition, 'c2000000-0000-0000-0000-0000000000f1', 'c0000000-0000-0000-0000-0000000000f1', languages, 'c0000000-0000-0000-0000-0000000000f1'
  from hse.form_templates where id='c5000000-0000-0000-0000-0000000000f1';

-- A third draft, authored by an employee who does not hold approve rights.
insert into hse.form_templates(id,tenant_id,title,category,status,revision,definition,owner_membership_id,created_by,languages,last_edited_by)
select 'c5000000-0000-0000-0000-0000000000f3', tenant_id, '{"en":"Employee draft","ar":"مسودة موظف"}', category, 'draft', 1,
       definition, 'c2000000-0000-0000-0000-0000000000f4', 'c0000000-0000-0000-0000-0000000000f4', languages, 'c0000000-0000-0000-0000-0000000000f4'
  from hse.form_templates where id='c5000000-0000-0000-0000-0000000000f1';

set local role authenticated;

-- A member without the approve key cannot publish, and gets the same capability_denied the other journey RPCs give.
select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-0000000000f3',true);
select extensions.throws_ok(
  $q$select api.hse_form_publish('c5000000-0000-0000-0000-0000000000f1', 1)$q$,
  '42501', null, 'a member without the approve key is refused');

-- A stale revision is refused before anything is written.
select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-0000000000f2',true);
select extensions.throws_ok(
  $q$select api.hse_form_publish('c5000000-0000-0000-0000-0000000000f1', 99)$q$,
  '40001', null, 'a stale revision is refused');

-- The approver publishes the draft in one call.
select extensions.is(
  (api.hse_form_publish('c5000000-0000-0000-0000-0000000000f1', 1))->>'version', '1',
  'a draft publishes and returns version 1');

reset role;

select extensions.is(
  (select status from hse.form_templates where id='c5000000-0000-0000-0000-0000000000f1'), 'published',
  'the template ends up published');
select extensions.is(
  (select count(*)::int from hse.form_versions where template_id='c5000000-0000-0000-0000-0000000000f1'), 1,
  'exactly one version is written');
select extensions.is(
  (select (approved_by is not null)::text||'/'||(published_by is not null)::text
     from hse.form_versions where template_id='c5000000-0000-0000-0000-0000000000f1' and version=1), 'true/true',
  'the version records the approver and the publisher');
select extensions.is(
  (select (snapshot ? 'definition')::text from hse.form_versions where template_id='c5000000-0000-0000-0000-0000000000f1' and version=1), 'true',
  'the snapshot is stored in the wrapped shape every read path expects');
select extensions.is(
  coalesce(current_setting('sentriq.form_journey_publish', true), ''), '',
  'the journey-publish flag is cleared again inside the transaction');

-- DECISION-7, the positive side: the author holds approve rights, so one call publishes their own draft.
select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-0000000000f1',true);
select extensions.is(
  (api.hse_form_publish('c5000000-0000-0000-0000-0000000000f2', 1))->>'version', '1',
  'DECISION-7: an author holding approve rights publishes their own draft in one call');

-- DECISION-7, the refusal: an author without approve rights is refused, and the form stays a draft.
select set_config('request.jwt.claim.sub','c0000000-0000-0000-0000-0000000000f4',true);
select extensions.throws_ok(
  $q$select api.hse_form_publish('c5000000-0000-0000-0000-0000000000f3', 1)$q$,
  '42501', null, 'DECISION-7: an author without approve rights is refused');
reset role;
select extensions.is(
  (select status from hse.form_templates where id='c5000000-0000-0000-0000-0000000000f3'), 'draft',
  'the refused author''s form is still a draft');

select * from extensions.finish();
rollback;

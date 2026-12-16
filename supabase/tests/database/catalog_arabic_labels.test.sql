-- Capability display names: every capability, module and feature key must carry a
-- usable Arabic label. A blank or English-copied label is what puts a Latin string
-- on an Arabic screen, so each of those is a failure, not a warning.
begin;
select extensions.plan(13);

select extensions.is((select count(*)::int from iam.permission_catalog
            where label_ar is null or btrim(label_ar) = ''), 0,
  'T1 every capability key has a non-blank Arabic label');

select extensions.is((select count(*)::int from core.modules
            where label_ar is null or btrim(label_ar) = ''), 0,
  'T2 every module key has a non-blank Arabic label');

select extensions.is((select count(*)::int from core.features
            where label_ar is null or btrim(label_ar) = ''), 0,
  'T3 every feature key has a non-blank Arabic label');

select extensions.is((select count(*)::int from iam.permission_catalog where label_ar ~ '[A-Za-z]'), 0,
  'T4 no capability Arabic label carries Latin letters');

select extensions.is((select count(*)::int from core.modules where label_ar ~ '[A-Za-z]'), 0,
  'T5 no module Arabic label carries Latin letters');

select extensions.is((select count(*)::int from iam.permission_catalog where label_ar = label), 0,
  'T6 no capability Arabic label is a copy of its English label');

select extensions.is((select count(*)::int from (select label_ar from iam.permission_catalog
                                       group by label_ar having count(*) > 1) d), 0,
  'T7 no two capabilities share the same Arabic label');

select * from extensions.finish();

-- The screen cannot read the catalogue directly, so the RPC has to carry the labels.
-- A company superadmin is the caller the guard admits.
insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
values ('c7000000-0000-0000-0000-0000000000c7','authenticated','authenticated','labels@example.test',now(),now(),now());
insert into core.tenants(id,name,created_by)
values ('c7100000-0000-0000-0000-0000000000c7','Labels','c7000000-0000-0000-0000-0000000000c7');
insert into iam.memberships(id,tenant_id,user_id,member_role,status,email)
values ('c7200000-0000-0000-0000-0000000000c7','c7100000-0000-0000-0000-0000000000c7','c7000000-0000-0000-0000-0000000000c7','company_superadmin','active','labels@example.test');
select set_config('request.jwt.claim.sub','c7000000-0000-0000-0000-0000000000c7',true);
select set_config('request.jwt.claims','',true);

select extensions.is((select count(*)::int from api.list_permission_catalog()
            where label_ar is null or btrim(label_ar) = ''), 0,
  'T8 the catalogue RPC returns a non-blank Arabic label for every enabled capability');

select extensions.is((select count(*)::int from api.list_permission_catalog() where label_ar !~ '[ء-ي]'), 0,
  'T9 every Arabic label the RPC returns contains Arabic letters');

select extensions.is((select count(*)::int from api.list_permission_catalog() where label is null or btrim(label) = ''), 0,
  'T10 the RPC returns the English label too, so no client needs its own map');

select extensions.is((select string_agg(permission_key || '=' || label_ar, ',' order by permission_key)
                       from api.list_permission_catalog()
                      where permission_key in ('contractors','engagements','hse.actions.close_review.critical')),
  'contractors=إدارة شركات المقاولين,engagements=إدارة ارتباطات الأفراد,hse.actions.close_review.critical=اعتماد إغلاق الإجراءات الحرجة',
  'T11 the three capabilities that came back in English carry their Arabic label through the RPC');

select extensions.is((select count(*)::int from api.list_permission_catalog()
            where module_label_ar is null or btrim(module_label_ar) = ''), 0,
  'T12 every row the RPC returns carries its module''s non-blank Arabic label');

select extensions.is((select count(*)::int from api.list_permission_catalog()
            where module_label_ar !~ '[ء-ي]'), 0,
  'T13 every module Arabic label the RPC returns contains Arabic letters');

rollback;

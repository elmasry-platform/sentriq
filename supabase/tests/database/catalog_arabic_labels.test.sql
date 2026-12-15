-- Capability display names: every capability, module and feature key must carry a
-- usable Arabic label. A blank or English-copied label is what puts a Latin string
-- on an Arabic screen, so each of those is a failure, not a warning.
begin;
select extensions.plan(7);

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
rollback;

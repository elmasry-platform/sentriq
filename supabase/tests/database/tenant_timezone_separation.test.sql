-- S51 in 078 said no site or company table may store a timezone. The decision is
-- narrower than that, and these tests hold the four parts of it apart so a later
-- change cannot quietly collapse one into another:
--   1. the company record owns the zone,
--   2. a site may not carry one,
--   3. no due date or SLA deadline is computed from it,
--   4. the zone is readable, and it is the reference date the dashboards carry.
-- Runs on a database with 001..041 applied, inside one transaction, rolled back.
begin;
select extensions.plan(15);
grant usage on schema extensions to anon, authenticated, service_role;

insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
values ('f0000000-0000-0000-0000-000000000001','authenticated','authenticated','tz-owner@example.test',now(),now(),now());
select private.bootstrap_platform_owner('f0000000-0000-0000-0000-000000000001');
insert into core.tenants(id,name,created_by,timezone) values
  ('f1000000-0000-0000-0000-00000000000a','TZ east','f0000000-0000-0000-0000-000000000001','Pacific/Kiritimati'),
  ('f1000000-0000-0000-0000-00000000000b','TZ west','f0000000-0000-0000-0000-000000000001','Pacific/Niue');
select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000001',true);
select set_config('request.jwt.claims','',true);
-- Dashboard reads by a platform operator require an entered, HSE-entitled company.
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment)
values ('f1000000-0000-0000-0000-00000000000b','hse',now()-interval '1 day',now()+interval '30 days',
        'f0000000-0000-0000-0000-000000000001','Timezone fixture','complimentary');
select api.platform_enter_company('f1000000-0000-0000-0000-00000000000b');
-- The session sits in a zone 25 hours away from the tenant under test, so the two
-- calendar dates can never coincide. A test that passes here cannot be passing
-- because the session zone and the company zone happen to agree today.
set local timezone = 'Pacific/Kiritimati';

-- Rule 1: the zone lives on the company record, and only there among the tables a
-- site or a company is made of.
select extensions.is((select data_type||'/'||is_nullable||'/'||column_default
  from information_schema.columns
 where table_schema='core' and table_name='tenants' and column_name='timezone'),
  'text/NO/''Asia/Riyadh''::text',
  'T1 the company record owns the zone: core.tenants.timezone is text, not null, defaulting to Asia/Riyadh');

select extensions.is((select string_agg(table_schema||'.'||table_name||'.'||column_name, ',' order by table_schema, table_name, column_name)
  from information_schema.columns
 where table_schema in ('hse','core','iam') and column_name in ('timezone','tz','time_zone')),
  'core.tenants.timezone,hse.inspection_schedules.timezone',
  'T2 the only timezone columns in hse, core and iam are the company record and a schedule; a new one anywhere else fails here first');

-- Rule 2: a site inherits the company's zone and never stores one of its own.
select extensions.is((select count(*)::int
  from information_schema.columns
 where table_schema in ('hse','core','iam') and column_name in ('timezone','tz','time_zone')
   and table_name like '%site%'),
  0,
  'T3 no site table stores a timezone: a site has no zone to give a due time');

select extensions.is((select count(*)::int from core.tenants t
  where not exists (select 1 from private.schedule_timezones z where z.name = t.timezone)),
  0,
  'T4 every stored company timezone is a real zone name in private.schedule_timezones, the same lookup the schedule RPC checks against');

select extensions.is((select timezone from api.v_platform_companies where id = 'f1000000-0000-0000-0000-00000000000b'),
  'Pacific/Niue',
  'T5 api.v_platform_companies returns the company record''s own timezone, so the field the companies API carries is that value');

-- Rule 4, first half: the date the dashboards carry is the company's own date.
select extensions.is((api.hse_dashboard_overview('f1000000-0000-0000-0000-00000000000b')->>'asOfDate')::date,
  (now() at time zone 'Pacific/Niue')::date,
  'T6 the overview asOfDate is the company''s current date in core.tenants.timezone');

select extensions.ok((api.hse_dashboard_overview('f1000000-0000-0000-0000-00000000000b')->>'asOfDate')::date <> current_date,
  'T7 and not the session''s date: the session runs 25 hours ahead of this tenant, which is what now()::date would have returned');

select extensions.is((api.hse_dashboard_company_home('f1000000-0000-0000-0000-00000000000b')->>'asOfDate')::date,
  (now() at time zone 'Pacific/Niue')::date,
  'T8 the company home asOfDate is the same company date');

select extensions.ok((api.hse_dashboard_company_home('f1000000-0000-0000-0000-00000000000b')->>'asOfDate')::date <> current_date,
  'T9 and it is not the session''s date either');

select extensions.is((select count(*)::int from pg_proc p
  where p.oid in ('api.hse_dashboard_overview(uuid,uuid)'::regprocedure, 'api.hse_dashboard_company_home(uuid)'::regprocedure)
    and pg_get_functiondef(p.oid) like '%''UTC''%'),
  0,
  'T10 neither dashboard falls back to UTC: with the company zone not null there is no second answer to which day it is');

-- Rule 3: due dates and SLA deadlines are date-and-interval arithmetic. Nothing
-- that computes one reads a company zone, and no due date column can hold an
-- instant that would need one.
select extensions.is((select count(*)::int from (
    select p.oid from pg_proc p
     where p.pronamespace in ('private'::regnamespace, 'api'::regnamespace, 'hse'::regnamespace)
       and p.proname ~ '(due|sla)'
       and pg_get_functiondef(p.oid) like '%core.tenants%'
    union all
    select p.oid from pg_trigger tg join pg_proc p on p.oid = tg.tgfoid
     where tg.tgrelid in ('hse.corrective_actions'::regclass, 'hse.findings'::regclass,
                          'hse.inspection_review_stages'::regclass, 'hse.inspections'::regclass)
       and not tg.tgisinternal
       and pg_get_functiondef(p.oid) like '%core.tenants%') x),
  0,
  'T11 no function that computes a due date or an SLA deadline, and no trigger on a record that carries one, reads a company timezone');

select extensions.is((select count(*)::int from information_schema.columns
  where table_schema = 'hse'
    and column_name in ('due_date','raised_date','response_due_date','closed_date','created_date')
    and data_type <> 'date'),
  0,
  'T12 every due date is a calendar date, so there is no instant in it for a zone to move');

select extensions.is(private.review_due_at('2026-12-16 21:30:00+03'::timestamptz, 24),
  '2026-12-17 21:30:00+03'::timestamptz,
  'T13 an SLA deadline is the activation instant plus its hours, with no calendar date and no zone in it');

select extensions.is((select string_agg(p.pronamespace::regnamespace||'.'||p.proname, ',' order by p.proname)
  from pg_proc p
 where p.pronamespace in ('api'::regnamespace, 'private'::regnamespace)
   and pg_get_functiondef(p.oid) like '%asOfDate%'),
  'api.hse_dashboard_company_home,api.hse_dashboard_overview',
  'T15 exactly two payloads carry a reference date, both named here: a new report that starts carrying one has to be added deliberately, with its basis proved');

-- Rule 4, second half: the date follows the tenant, so T6 to T9 are reading the
-- company zone and not a constant that happens to match.
update core.tenants set timezone = 'Pacific/Kiritimati' where id = 'f1000000-0000-0000-0000-00000000000b';
select extensions.is((api.hse_dashboard_overview('f1000000-0000-0000-0000-00000000000b')->>'asOfDate')::date,
  current_date,
  'T14 moving the company zone to the session''s own zone moves asOfDate onto the session date, so the difference above is the tenant''s zone at work');

reset role;
select * from extensions.finish();
rollback;

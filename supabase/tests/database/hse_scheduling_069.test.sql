-- 069 (HSE M07): schedules and occurrences. Embeds the rollback and the migration. Needs 068 applied. Rolled back at the end.
begin;
select extensions.plan(150);
grant usage on schema extensions to anon, authenticated, service_role;
-- Local stub storage has only owner; real Supabase has metadata. Harmless no-op on real Supabase.
-- Local stub only: real Supabase storage already has metadata and owner_id (and its tables are not owned by postgres).
do $$ begin
  if not exists (select 1 from information_schema.columns where table_schema='storage' and table_name='objects' and column_name='metadata') then
    execute 'alter table storage.objects add column metadata jsonb'; end if;
  if not exists (select 1 from information_schema.columns where table_schema='storage' and table_name='objects' and column_name='owner_id') then
    execute 'alter table storage.objects add column owner_id text'; end if;
end $$;
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
insert into auth.users(id,aud,role,email,encrypted_password,email_confirmed_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at) values
 ('00000000-0000-0000-0000-0000000009c1','authenticated','authenticated','ev-owner@example.test','',now(),'{}','{}',now(),now()),
 ('00000000-0000-0000-0000-0000000009c2','authenticated','authenticated','ev-up-a@example.test','',now(),'{}','{}',now(),now()),
 ('00000000-0000-0000-0000-0000000009c3','authenticated','authenticated','ev-read-a@example.test','',now(),'{}','{}',now(),now()),
 ('00000000-0000-0000-0000-0000000009c5','authenticated','authenticated','ev-up2-a@example.test','',now(),'{}','{}',now(),now()),
 ('00000000-0000-0000-0000-0000000009c4','authenticated','authenticated','ev-up-b@example.test','',now(),'{}','{}',now(),now());
select private.bootstrap_platform_owner('00000000-0000-0000-0000-0000000009c1');
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c1',true);
select set_config('request.jwt.claim.role','authenticated',true);
insert into core.tenants(id,name,created_by) values ('9a000000-0000-0000-0000-00000000000a','Evidence A','00000000-0000-0000-0000-0000000009c1'),('9b000000-0000-0000-0000-00000000000b','Evidence B','00000000-0000-0000-0000-0000000009c1');
insert into iam.memberships(id,tenant_id,user_id,member_role,status,email) values
 ('92000000-0000-0000-0000-000000000001','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009c2','employee','active','ev-up-a@example.test'),
 ('92000000-0000-0000-0000-000000000002','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009c3','employee','active','ev-read-a@example.test'),
 ('92000000-0000-0000-0000-000000000004','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009c5','employee','active','ev-up2-a@example.test'),
 ('92000000-0000-0000-0000-000000000003','9b000000-0000-0000-0000-00000000000b','00000000-0000-0000-0000-0000000009c4','employee','active','ev-up-b@example.test');
insert into core.tenant_entitlements(tenant_id,module_key,status,changed_by) select x,'hse','active','00000000-0000-0000-0000-0000000009c1' from (values ('9a000000-0000-0000-0000-00000000000a'::uuid),('9b000000-0000-0000-0000-00000000000b'::uuid)) v(x);
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment,source_kind,legacy_entitlement_id)
 select e.tenant_id,e.module_key,e.created_at,'infinity'::timestamptz,e.changed_by,'Synthetic evidence fixture','complimentary','legacy_backfill',e.id
 from core.tenant_entitlements e where e.tenant_id in ('9a000000-0000-0000-0000-00000000000a','9b000000-0000-0000-0000-00000000000b') and e.module_key='hse';
insert into core.sites(id,tenant_id,name,code) values ('93000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','Ev Site A','EA'),('93000000-0000-0000-0000-0000000000b1','9b000000-0000-0000-0000-00000000000b','Ev Site B','EB');
insert into iam.site_access(tenant_id,membership_id,site_id,granted_by) values
 ('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-000000000004','93000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000009c1'),
 ('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-000000000001','93000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000009c1'),('9a000000-0000-0000-0000-00000000000a','92000000-0000-0000-0000-000000000002','93000000-0000-0000-0000-0000000000a1','00000000-0000-0000-0000-0000000009c1'),('9b000000-0000-0000-0000-00000000000b','92000000-0000-0000-0000-000000000003','93000000-0000-0000-0000-0000000000b1','00000000-0000-0000-0000-0000000009c1');
insert into iam.roles(tenant_id,role_key,label,role_family,created_by) values
 ('9a000000-0000-0000-0000-00000000000a','ev_uploader','Evidence Uploader','employee','00000000-0000-0000-0000-0000000009c1'),('9a000000-0000-0000-0000-00000000000a','ev_reader','Evidence Reader','employee','00000000-0000-0000-0000-0000000009c1'),('9b000000-0000-0000-0000-00000000000b','ev_uploader','Evidence Uploader','employee','00000000-0000-0000-0000-0000000009c1');
insert into iam.role_permissions(role_id,permission_key,scope_kind,can_read,can_write)
 select r.id,p.k,'tenant',true,p.w from iam.roles r join (values ('ev_uploader','hse.evidence.upload',true),('ev_reader','hse.evidence.read',false)) p(rk,k,w) on p.rk=r.role_key
 where r.tenant_id in ('9a000000-0000-0000-0000-00000000000a','9b000000-0000-0000-0000-00000000000b');
insert into iam.role_versions(tenant_id,role_id,version_no,role_family,status,created_by,published_at)
 select tenant_id,id,1,role_family,'published','00000000-0000-0000-0000-0000000009c1',now() from iam.roles where role_key in ('ev_uploader','ev_reader') and tenant_id in ('9a000000-0000-0000-0000-00000000000a','9b000000-0000-0000-0000-00000000000b');
alter table iam.role_version_permissions disable trigger role_version_permission_immutable;
insert into iam.role_version_permissions(role_version_id,permission_key,scope_kind,can_read,can_write)
 select rv.id,rp.permission_key,rp.scope_kind,rp.can_read,rp.can_write from iam.role_versions rv join iam.role_permissions rp on rp.role_id=rv.role_id join iam.roles r on r.id=rv.role_id
 where r.role_key in ('ev_uploader','ev_reader') and r.tenant_id in ('9a000000-0000-0000-0000-00000000000a','9b000000-0000-0000-0000-00000000000b');
alter table iam.role_version_permissions enable trigger role_version_permission_immutable;
insert into iam.membership_roles(tenant_id,membership_id,role_id,role_version_id,granted_by)
 select r.tenant_id,m.id,r.id,rv.id,'00000000-0000-0000-0000-0000000009c1' from iam.roles r join iam.role_versions rv on rv.role_id=r.id and rv.version_no=1
 join iam.memberships m on m.tenant_id=r.tenant_id
 where (r.role_key='ev_uploader' and m.user_id in ('00000000-0000-0000-0000-0000000009c5','00000000-0000-0000-0000-0000000009c2','00000000-0000-0000-0000-0000000009c4')) or (r.role_key='ev_reader' and m.user_id='00000000-0000-0000-0000-0000000009c3');
-- A finding in tenant A so evidence has a record to link to (fixture bypasses workflow triggers).
set local session_replication_role = replica;
insert into hse.form_templates(id,tenant_id,title,category,status,revision,definition,owner_membership_id,created_by) values('94000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','{"en":"T"}','t','published',1,'{}','92000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-0000000009c1');
insert into hse.form_versions(id,tenant_id,template_id,version,snapshot,published_by) values('95000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','94000000-0000-0000-0000-0000000000a1',1,'{}','00000000-0000-0000-0000-0000000009c1');
insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,status,current_stage,submitted_at) values('96000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','95000000-0000-0000-0000-0000000000a1','Ev insp','92000000-0000-0000-0000-000000000001','submitted','reviewer_1',now());
insert into hse.findings(id,tenant_id,site_id,inspection_id,title,created_by) values('97000000-0000-0000-0000-0000000000a1','9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','96000000-0000-0000-0000-0000000000a1','Ev finding','00000000-0000-0000-0000-0000000009c1');
grant execute on all functions in schema extensions to anon, authenticated, service_role;
-- BEGIN 074 UNDO (only when 074 is applied: its columns, guard and views depend on the 069 objects this test drops and re-creates; the whole test is rolled back at the end)
-- 074 rollback. Restores the 069 api.schedule_create and api.schedule_cancel, the old views and drops the guard and the two columns.
-- DATA LOST: cancel_reason and cancelled_at of occurrences cancelled since 074. Copy them out first (see the plan). Drafts that 074 cancelled stay as drafts
-- (069 cancel had deleted them); after this rollback they are normal drafts again, and their occurrence stays cancelled = true.
drop trigger if exists a0_cancelled_guard on hse.inspections;
drop trigger if exists a0_cancelled_guard on hse.findings;
drop trigger if exists a0_cancelled_guard on hse.evidence_files;
drop function if exists private.guard_cancelled_occurrence();
drop view if exists api.v_occurrences;
create view api.v_occurrences with (security_invoker = true) as
  select o.id, o.tenant_id as "workspaceId", o.schedule_id as "scheduleId", o.local_date as "localDate", o.due_date as "dueDate", o.due_at as "dueAt",
         o.inspection_id as "inspectionId", i.status as "inspectionStatus", o.cancelled,
         (not o.cancelled and o.due_at < now() and i.status in ('draft', 'returned')) as overdue
  from hse.inspection_occurrences o left join hse.inspections i on i.id = o.inspection_id;
grant select on api.v_occurrences to authenticated;
drop view if exists api.v_inspections;
create view api.v_inspections with (security_invoker = true) as
  select i.id, i.tenant_id as "workspaceId", i.site_id as "siteId", i.template_id as "templateId",
         v.version as "templateVersion", i.title, m.user_id as "inspectorId", i.inspector_membership_id as "inspectorMembershipId",
         i.status, i.current_stage as "currentStage", i.answers, i.revision,
         i.created_at as "createdAt", i.submitted_at as "submittedAt", i.updated_at as "updatedAt"
  from hse.inspections i join hse.form_versions v on v.tenant_id = i.tenant_id and v.id = i.form_version_id
  left join iam.memberships m on m.tenant_id = i.tenant_id and m.id = i.inspector_membership_id;
create or replace function api.schedule_create(p_tenant_id uuid, p_site_id uuid, p_template_id uuid, p_title text, p_frequency text, p_interval integer,
  p_start_date date, p_end_date date, p_timezone text, p_due_after_days integer, p_inspector_membership_id uuid, p_reviewer_membership_id uuid default null) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare t hse.form_templates; v hse.form_versions; s hse.inspection_schedules; v_n integer;
begin
  if auth.uid() is null or not private.can_manage_tenant(p_tenant_id) then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  if p_timezone is null or (p_timezone not like '%/%' and p_timezone <> 'UTC') or not exists (select 1 from pg_catalog.pg_timezone_names n where n.name = p_timezone) then
    raise exception 'schedule_timezone_invalid' using errcode = '22023'; end if;
  if p_frequency is null or p_frequency not in ('daily', 'weekly', 'monthly', 'yearly') then raise exception 'schedule_frequency_invalid' using errcode = '22023'; end if;
  if p_interval is null or p_interval not between 1 and 52 then raise exception 'schedule_interval_invalid' using errcode = '22023'; end if;
  if p_due_after_days is null or p_due_after_days not between 0 and 365 then raise exception 'schedule_due_days_invalid' using errcode = '22023'; end if;
  if p_title is null or char_length(btrim(p_title)) not between 1 and 200 then raise exception 'schedule_title_invalid' using errcode = '22023'; end if;
  if p_start_date is null or p_start_date < (now() at time zone p_timezone)::date then raise exception 'schedule_start_in_past' using errcode = '22023'; end if;
  if p_end_date is not null and p_end_date < p_start_date then raise exception 'schedule_end_before_start' using errcode = '22023'; end if;
  if not exists (select 1 from core.sites x where x.tenant_id = p_tenant_id and x.id = p_site_id) then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  select * into t from hse.form_templates where tenant_id = p_tenant_id and id = p_template_id;
  if t.id is null then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  if t.status in ('retired', 'archived') then raise exception 'template_retired' using errcode = '23514'; end if;
  if t.status <> 'published' then raise exception 'template_not_published' using errcode = '23514'; end if;
  select * into v from hse.form_versions where tenant_id = p_tenant_id and template_id = t.id order by version desc limit 1;
  if v.id is null then raise exception 'template_not_published' using errcode = '23514'; end if;
  if not exists (select 1 from iam.memberships m where m.id = p_inspector_membership_id and m.tenant_id = p_tenant_id and m.status = 'active'
       and (m.member_role = 'company_superadmin' or private.has_hse_permission(p_tenant_id, m.id, 'hse.inspections.create', p_site_id, true, null, null))) then
    raise exception 'inspector_no_site_access' using errcode = '22023'; end if;
  if p_reviewer_membership_id = p_inspector_membership_id then raise exception 'reviewer_same_as_inspector' using errcode = '22023'; end if;
  if p_reviewer_membership_id is not null and not exists (select 1 from iam.memberships m where m.id = p_reviewer_membership_id and m.tenant_id = p_tenant_id and m.status = 'active') then
    raise exception 'reviewer_not_in_tenant' using errcode = '22023'; end if;
  insert into hse.inspection_schedules(tenant_id, site_id, template_id, form_version_id, title, frequency, interval_count, start_date, end_date, timezone, due_after_days,
    inspector_membership_id, reviewer_membership_id, created_by)
  values (p_tenant_id, p_site_id, t.id, v.id, btrim(p_title), p_frequency, p_interval, p_start_date, p_end_date, p_timezone, p_due_after_days,
    p_inspector_membership_id, p_reviewer_membership_id, auth.uid()) returning * into s;
  v_n := private.schedule_generate(null, s.id);
  insert into audit.events(tenant_id, actor_user_id, action_key, record_type, record_id, summary)
  values (p_tenant_id, auth.uid(), 'hse.schedule.create', 'hse.inspection_schedules', s.id,
    jsonb_build_object('frequency', p_frequency, 'interval', p_interval, 'start', p_start_date, 'timezone', p_timezone, 'version', v.version));
  return jsonb_build_object('scheduleId', s.id, 'revision', s.revision, 'version', v.version, 'generated', (select count(*) from hse.inspection_occurrences o where o.schedule_id = s.id));
end $f$;

create or replace function api.schedule_cancel(p_id uuid, p_expected_revision integer, p_reason text) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare s hse.inspection_schedules; r record; v_today date; v_n integer := 0;
begin
  select * into s from hse.inspection_schedules where id = p_id for update;
  if s.id is null or auth.uid() is null or not private.can_manage_tenant(s.tenant_id) then raise exception 'schedule_not_found' using errcode = '22023'; end if;
  if s.revision <> p_expected_revision then raise exception 'schedule_revision_conflict' using errcode = 'P0409'; end if;
  if s.status = 'cancelled' then raise exception 'schedule_already_cancelled' using errcode = '23514'; end if;
  if not private.schedule_reason_ok(p_reason) then raise exception 'reason_too_short' using errcode = '22023'; end if;
  v_today := (now() at time zone s.timezone)::date;
  -- Lock order: schedule, occurrence, inspection. The draft is locked first and checked again after the lock (a new statement sees what an inspector just saved),
  -- so a draft that was touched while this call waited is kept, never deleted.
  for r in select o.id, o.inspection_id from hse.inspection_occurrences o
            where o.schedule_id = s.id and not o.cancelled and o.inspection_id is not null and o.local_date >= v_today order by o.local_date for update of o loop
    perform 1 from hse.inspections i where i.id = r.inspection_id for update;
    if found and private.schedule_draft_untouched(s.tenant_id, r.inspection_id) then
      update hse.inspection_occurrences set cancelled = true where id = r.id;
      delete from hse.inspections where id = r.inspection_id;
      v_n := v_n + 1;
    end if;
  end loop;
  update hse.inspection_schedules set status = 'cancelled', cancel_reason = btrim(p_reason), cancelled_at = now(), cancelled_by = auth.uid(), revision = revision + 1, updated_at = now() where id = s.id;
  insert into audit.events(tenant_id, actor_user_id, action_key, record_type, record_id, summary)
  values (s.tenant_id, auth.uid(), 'hse.schedule.cancel', 'hse.inspection_schedules', s.id, jsonb_build_object('reason', btrim(p_reason), 'removedDrafts', v_n));
  return jsonb_build_object('scheduleId', s.id, 'revision', s.revision + 1, 'removedDrafts', v_n);
end $f$;
alter table hse.inspection_occurrences drop constraint if exists inspection_occurrences_cancel_dated;
alter table hse.inspection_occurrences drop column if exists cancel_reason, drop column if exists cancelled_at;
-- END 074 UNDO
-- BEGIN EMBEDDED 069 ROLLBACK
-- Rollback of 069. Drops the schedule views, functions and tables. Data loss: all schedules and occurrences (generated draft inspections stay).
drop view if exists api.v_occurrences;
drop view if exists api.v_schedules;
drop function if exists api.schedule_upgrade(uuid, integer);
drop function if exists api.schedule_reassign(uuid, integer, uuid);
drop function if exists api.schedule_cancel(uuid, integer, text);
drop function if exists api.schedule_create(uuid, uuid, uuid, text, text, integer, date, date, text, integer, uuid, uuid);
drop function if exists api.schedule_generate_run(uuid);
drop function if exists private.schedule_generate(date, uuid);
drop function if exists private.schedule_draft_untouched(uuid, uuid);
drop function if exists private.schedule_dates(text, integer, date, date, date, date);
drop function if exists private.schedule_reason_ok(text);
drop table if exists hse.inspection_occurrences;
drop table if exists hse.inspection_schedules;
-- END EMBEDDED 069 ROLLBACK
-- BEGIN EMBEDDED 069
-- 069 (HSE M07): inspection schedules and occurrences. DRAFT, first piece: tables, RPCs, generator, views.
-- A schedule pins one published template version. Frequencies daily, weekly, monthly, yearly; interval 1 to 52. The start date counts as the
-- first local date; weekly keeps the weekday, monthly keeps the day of month (clamped to the month end), yearly keeps month and day (29 Feb becomes 28 Feb).
-- Dates are local dates in the schedule's IANA timezone. due_date = local_date + due_after_days; due_at = the end of the due date in that timezone.
-- One occurrence per (schedule, local_date) and per (schedule, due_date). Past dates are never generated. Generating an occurrence creates a draft
-- inspection for the assigned inspector. Cancelling stops generation and removes untouched future drafts.
-- Permission: tenant managers only (private.can_manage_tenant); no new permission keys here (a schedule key needs the catalog: open point).
-- Not in this piece: wiring the schedule reviewer into the critical-finding fallback of 062, and the job runner itself (api.schedule_generate_run below is its entry point; which role calls it and what runs it is Mohamed's decision).

create table if not exists hse.inspection_schedules (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references core.tenants(id) on delete restrict,
  site_id uuid not null, template_id uuid not null, form_version_id uuid not null,
  title text not null check (char_length(btrim(title)) between 1 and 200),
  frequency text not null check (frequency in ('daily', 'weekly', 'monthly', 'yearly')),
  interval_count integer not null check (interval_count between 1 and 52),
  start_date date not null, end_date date, check (end_date is null or end_date >= start_date),
  timezone text not null, due_after_days integer not null default 0 check (due_after_days between 0 and 365),
  inspector_membership_id uuid not null, reviewer_membership_id uuid,
  status text not null default 'active' check (status in ('active', 'cancelled')),
  cancel_reason text, cancelled_at timestamptz, cancelled_by uuid,
  revision integer not null default 1 check (revision > 0),
  created_by uuid not null references auth.users(id) on delete restrict,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now(),
  unique (tenant_id, id),
  foreign key (tenant_id, site_id) references core.sites(tenant_id, id) on delete restrict,
  foreign key (tenant_id, template_id) references hse.form_templates(tenant_id, id) on delete restrict,
  foreign key (tenant_id, template_id, form_version_id) references hse.form_versions(tenant_id, template_id, id) on delete restrict,
  foreign key (tenant_id, inspector_membership_id) references iam.memberships(tenant_id, id) on delete restrict,
  foreign key (tenant_id, reviewer_membership_id) references iam.memberships(tenant_id, id) on delete restrict,
  check ((status = 'cancelled') = (cancelled_at is not null)),
  -- the reviewer of a schedule is never its inspector (the review path refuses a submitter who reviews their own inspection)
  constraint inspection_schedules_reviewer_not_inspector check (reviewer_membership_id is distinct from inspector_membership_id)
);
create table if not exists hse.inspection_occurrences (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references core.tenants(id) on delete restrict,
  schedule_id uuid not null, local_date date not null, due_date date not null, due_at timestamptz not null,
  inspection_id uuid references hse.inspections(id) on delete set null,
  cancelled boolean not null default false,
  created_at timestamptz not null default now(),
  unique (schedule_id, local_date), unique (schedule_id, due_date),
  foreign key (tenant_id, schedule_id) references hse.inspection_schedules(tenant_id, id) on delete restrict
);
create index if not exists inspection_occurrences_due_idx on hse.inspection_occurrences (tenant_id, due_at) where not cancelled;
alter table hse.inspection_schedules enable row level security; alter table hse.inspection_schedules force row level security;
alter table hse.inspection_occurrences enable row level security; alter table hse.inspection_occurrences force row level security;
drop policy if exists schedules_read on hse.inspection_schedules;
create policy schedules_read on hse.inspection_schedules for select to authenticated using (
  private.can_manage_tenant(tenant_id) or inspector_membership_id = private.current_membership_id(tenant_id));
drop policy if exists occurrences_read on hse.inspection_occurrences;
create policy occurrences_read on hse.inspection_occurrences for select to authenticated using (
  exists (select 1 from hse.inspection_schedules s where s.tenant_id = inspection_occurrences.tenant_id and s.id = inspection_occurrences.schedule_id
    and (private.can_manage_tenant(s.tenant_id) or s.inspector_membership_id = private.current_membership_id(s.tenant_id))));
revoke all on hse.inspection_schedules, hse.inspection_occurrences from public, anon, authenticated;
grant select on hse.inspection_schedules, hse.inspection_occurrences to authenticated;

create or replace function private.schedule_reason_ok(p_reason text) returns boolean language sql immutable set search_path = '' as $f$
  select char_length(regexp_replace(coalesce(p_reason, ''), '[[:space:]]', '', 'g')) >= 5 $f$;

-- Local dates of a schedule from p_from to p_until (inclusive), never before start_date or after end_date.
create or replace function private.schedule_dates(p_frequency text, p_interval integer, p_start date, p_end date, p_from date, p_until date) returns setof date
language sql immutable set search_path = '' as $f$
  select d from (
    select case p_frequency
      when 'daily' then p_start + k * p_interval
      when 'weekly' then p_start + 7 * k * p_interval
      when 'monthly' then (date_trunc('month', p_start)::date + (k * p_interval) * interval '1 month')::date
        + (least(extract(day from p_start)::int, extract(day from (date_trunc('month', p_start)::date + (k * p_interval + 1) * interval '1 month' - interval '1 day'))::int) - 1)
      when 'yearly' then (p_start + (k * p_interval) * interval '1 year')::date
    end as d
    from generate_series(0, 4000) k) x
  where d >= greatest(p_from, p_start) and d <= p_until and (p_end is null or d <= p_end) order by d $f$;

-- A generated draft is "untouched" when nothing was done on it: still a draft, no answers, no findings, no history row (for example from api.inspection_reassign),
-- no evaluation, review or corrective action row, no evidence rows. Cancel removes and reassign moves only untouched drafts. Other drafts stay in place (history, evaluations, reviews and corrective actions have restrict FKs, evidence links are not FKs).
create or replace function private.schedule_draft_untouched(p_tenant_id uuid, p_inspection_id uuid) returns boolean
language sql stable security definer set search_path = '' as $f$
  select exists (select 1 from hse.inspections i where i.tenant_id = p_tenant_id and i.id = p_inspection_id and i.status = 'draft' and i.answers = '[]'::jsonb)
     and not exists (select 1 from hse.findings f where f.tenant_id = p_tenant_id and f.inspection_id = p_inspection_id)
     and not exists (select 1 from hse.inspection_history h where h.tenant_id = p_tenant_id and h.inspection_id = p_inspection_id)
     and not exists (select 1 from hse.inspection_evaluations v where v.tenant_id = p_tenant_id and v.inspection_id = p_inspection_id)
     and not exists (select 1 from hse.inspection_reviews rv where rv.tenant_id = p_tenant_id and rv.inspection_id = p_inspection_id)
     and not exists (select 1 from hse.corrective_actions ca where ca.tenant_id = p_tenant_id and ca.inspection_id = p_inspection_id)
     and not exists (select 1 from hse.evidence_files e where e.tenant_id = p_tenant_id and (e.inspection_id = p_inspection_id or (e.linked_record_type = 'inspection' and e.linked_record_id = p_inspection_id))) $f$;
revoke all on function private.schedule_draft_untouched(uuid, uuid) from public, anon, authenticated;

-- Creates the occurrences (and their draft inspections) of active schedules. Run by a job (service_role, p_schedule_id null: all schedules) and by schedule_create (only the new schedule).
-- Horizon: up to p_until, or when p_until is null 30 days from today in each schedule's own timezone.
-- A schedule is skipped (and an audit event hse.schedule.generate_skipped is written, at most one per schedule and day) when its template is not published
-- or its inspector is no longer active or no longer holds the create key at the site.
-- The loop locks each active schedule row (FOR UPDATE), the same lock cancel and reassign take, so a cancel that is running is waited for and its row is then skipped.
create or replace function private.schedule_generate(p_until date default null, p_schedule_id uuid default null) returns integer
language plpgsql security definer set search_path = '' as $f$
declare s hse.inspection_schedules; t hse.form_templates; d date; v_today date; v_occ uuid; v_ins uuid; v_n integer := 0; v_k integer; v_due date; v_why text; v_sub text := current_setting('request.jwt.claim.sub', true); v_uid uuid := auth.uid();
begin
  for s in select * from hse.inspection_schedules where status = 'active' and (p_schedule_id is null or id = p_schedule_id) order by created_at for update loop
    select * into t from hse.form_templates where tenant_id = s.tenant_id and id = s.template_id;
    v_why := case
      when t.status <> 'published' then 'template_not_published'
      when not exists (select 1 from iam.memberships m where m.id = s.inspector_membership_id and m.tenant_id = s.tenant_id and m.status = 'active'
             and (m.member_role = 'company_superadmin' or private.has_hse_permission(s.tenant_id, m.id, 'hse.inspections.create', s.site_id, true, null, null))) then 'inspector_not_allowed'
      end;
    if v_why is not null then
      if not exists (select 1 from audit.events a where a.tenant_id = s.tenant_id and a.action_key = 'hse.schedule.generate_skipped' and a.record_id = s.id and a.created_at > now() - interval '1 day') then
        insert into audit.events(tenant_id, actor_user_id, action_key, record_type, record_id, summary)
        values (s.tenant_id, null, 'hse.schedule.generate_skipped', 'hse.inspection_schedules', s.id, jsonb_build_object('reason', v_why));
      end if;
      continue;
    end if;
    v_today := (now() at time zone s.timezone)::date;
    v_k := 0;
    for d in select x from private.schedule_dates(s.frequency, s.interval_count, s.start_date, s.end_date, v_today, coalesce(p_until, v_today + 30)) x loop
      v_due := d + s.due_after_days;
      insert into hse.inspection_occurrences(tenant_id, schedule_id, local_date, due_date, due_at)
      values (s.tenant_id, s.id, d, v_due, (((v_due + 1)::timestamp at time zone s.timezone) - interval '1 microsecond'))
      on conflict do nothing returning id into v_occ;
      if v_occ is null then continue; end if;
      v_ins := gen_random_uuid();
      -- The insert guard of 062 needs a user. A job has none, so the schedule's inspector (already checked above: active, holds the create key at the site) is set as the
      -- transaction-local user for this insert only; the caller's value is put back right after. Generated drafts therefore show the inspector as the actor in the row audit.
      perform set_config('request.jwt.claim.sub', (select m.user_id::text from iam.memberships m where m.id = s.inspector_membership_id), true);
      insert into hse.inspections(id, tenant_id, site_id, template_id, form_version_id, title, inspector_membership_id)
      values (v_ins, s.tenant_id, s.site_id, s.template_id, s.form_version_id, s.title || ' ' || to_char(d, 'YYYY-MM-DD'), s.inspector_membership_id);
      perform set_config('request.jwt.claim.sub', coalesce(v_sub, ''), true);
      update hse.inspection_occurrences set inspection_id = v_ins where id = v_occ;
      v_n := v_n + 1; v_k := v_k + 1; v_occ := null;
    end loop;
    -- one audit event per schedule and run when a job made drafts. A job is a call where auth.uid() is null (read once at the start; it also sees a user given only in the claims JSON).
    if v_k > 0 and v_uid is null then
      insert into audit.events(tenant_id, actor_user_id, action_key, record_type, record_id, summary)
      values (s.tenant_id, null, 'hse.schedule.generated', 'hse.inspection_schedules', s.id, jsonb_build_object('created', v_k, 'source', 'job'));
    end if;
  end loop;
  return v_n;
end $f$;
revoke all on function private.schedule_generate(date, uuid) from public, anon, authenticated;
grant execute on function private.schedule_generate(date, uuid) to service_role;

-- Job entry point. service_role has no usage on schema private, so the job calls this api function (no user needed). p_schedule_id null: all active schedules.
-- One call is one transaction. A runner that wants one transaction per schedule calls it once per schedule id.
create or replace function api.schedule_generate_run(p_schedule_id uuid default null) returns jsonb
language plpgsql security definer set search_path = '' as $f$
begin
  return jsonb_build_object('created', private.schedule_generate(null, p_schedule_id));
end $f$;
revoke all on function api.schedule_generate_run(uuid) from public, anon, authenticated;
grant execute on function api.schedule_generate_run(uuid) to service_role;

create or replace function api.schedule_create(p_tenant_id uuid, p_site_id uuid, p_template_id uuid, p_title text, p_frequency text, p_interval integer,
  p_start_date date, p_end_date date, p_timezone text, p_due_after_days integer, p_inspector_membership_id uuid, p_reviewer_membership_id uuid default null) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare t hse.form_templates; v hse.form_versions; s hse.inspection_schedules; v_n integer;
begin
  if auth.uid() is null or not private.can_manage_tenant(p_tenant_id) then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  if p_timezone is null or (p_timezone not like '%/%' and p_timezone <> 'UTC') or not exists (select 1 from pg_catalog.pg_timezone_names n where n.name = p_timezone) then
    raise exception 'schedule_timezone_invalid' using errcode = '22023'; end if;
  if p_frequency is null or p_frequency not in ('daily', 'weekly', 'monthly', 'yearly') then raise exception 'schedule_frequency_invalid' using errcode = '22023'; end if;
  if p_interval is null or p_interval not between 1 and 52 then raise exception 'schedule_interval_invalid' using errcode = '22023'; end if;
  if p_due_after_days is null or p_due_after_days not between 0 and 365 then raise exception 'schedule_due_days_invalid' using errcode = '22023'; end if;
  if p_title is null or char_length(btrim(p_title)) not between 1 and 200 then raise exception 'schedule_title_invalid' using errcode = '22023'; end if;
  if p_start_date is null or p_start_date < (now() at time zone p_timezone)::date then raise exception 'schedule_start_in_past' using errcode = '22023'; end if;
  if p_end_date is not null and p_end_date < p_start_date then raise exception 'schedule_end_before_start' using errcode = '22023'; end if;
  if not exists (select 1 from core.sites x where x.tenant_id = p_tenant_id and x.id = p_site_id) then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  select * into t from hse.form_templates where tenant_id = p_tenant_id and id = p_template_id;
  if t.id is null then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  if t.status in ('retired', 'archived') then raise exception 'template_retired' using errcode = '23514'; end if;
  if t.status <> 'published' then raise exception 'template_not_published' using errcode = '23514'; end if;
  select * into v from hse.form_versions where tenant_id = p_tenant_id and template_id = t.id order by version desc limit 1;
  if v.id is null then raise exception 'template_not_published' using errcode = '23514'; end if;
  if not exists (select 1 from iam.memberships m where m.id = p_inspector_membership_id and m.tenant_id = p_tenant_id and m.status = 'active'
       and (m.member_role = 'company_superadmin' or private.has_hse_permission(p_tenant_id, m.id, 'hse.inspections.create', p_site_id, true, null, null))) then
    raise exception 'inspector_no_site_access' using errcode = '22023'; end if;
  if p_reviewer_membership_id = p_inspector_membership_id then raise exception 'reviewer_same_as_inspector' using errcode = '22023'; end if;
  if p_reviewer_membership_id is not null and not exists (select 1 from iam.memberships m where m.id = p_reviewer_membership_id and m.tenant_id = p_tenant_id and m.status = 'active') then
    raise exception 'reviewer_not_in_tenant' using errcode = '22023'; end if;
  insert into hse.inspection_schedules(tenant_id, site_id, template_id, form_version_id, title, frequency, interval_count, start_date, end_date, timezone, due_after_days,
    inspector_membership_id, reviewer_membership_id, created_by)
  values (p_tenant_id, p_site_id, t.id, v.id, btrim(p_title), p_frequency, p_interval, p_start_date, p_end_date, p_timezone, p_due_after_days,
    p_inspector_membership_id, p_reviewer_membership_id, auth.uid()) returning * into s;
  v_n := private.schedule_generate(null, s.id);
  insert into audit.events(tenant_id, actor_user_id, action_key, record_type, record_id, summary)
  values (p_tenant_id, auth.uid(), 'hse.schedule.create', 'hse.inspection_schedules', s.id,
    jsonb_build_object('frequency', p_frequency, 'interval', p_interval, 'start', p_start_date, 'timezone', p_timezone, 'version', v.version));
  return jsonb_build_object('scheduleId', s.id, 'revision', s.revision, 'version', v.version, 'generated', (select count(*) from hse.inspection_occurrences o where o.schedule_id = s.id));
end $f$;
revoke all on function api.schedule_create(uuid, uuid, uuid, text, text, integer, date, date, text, integer, uuid, uuid) from public, anon, service_role;
grant execute on function api.schedule_create(uuid, uuid, uuid, text, text, integer, date, date, text, integer, uuid, uuid) to authenticated;

create or replace function api.schedule_cancel(p_id uuid, p_expected_revision integer, p_reason text) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare s hse.inspection_schedules; r record; v_today date; v_n integer := 0;
begin
  select * into s from hse.inspection_schedules where id = p_id for update;
  if s.id is null or auth.uid() is null or not private.can_manage_tenant(s.tenant_id) then raise exception 'schedule_not_found' using errcode = '22023'; end if;
  if s.revision <> p_expected_revision then raise exception 'schedule_revision_conflict' using errcode = 'P0409'; end if;
  if s.status = 'cancelled' then raise exception 'schedule_already_cancelled' using errcode = '23514'; end if;
  if not private.schedule_reason_ok(p_reason) then raise exception 'reason_too_short' using errcode = '22023'; end if;
  v_today := (now() at time zone s.timezone)::date;
  -- Lock order: schedule, occurrence, inspection. The draft is locked first and checked again after the lock (a new statement sees what an inspector just saved),
  -- so a draft that was touched while this call waited is kept, never deleted.
  for r in select o.id, o.inspection_id from hse.inspection_occurrences o
            where o.schedule_id = s.id and not o.cancelled and o.inspection_id is not null and o.local_date >= v_today order by o.local_date for update of o loop
    perform 1 from hse.inspections i where i.id = r.inspection_id for update;
    if found and private.schedule_draft_untouched(s.tenant_id, r.inspection_id) then
      update hse.inspection_occurrences set cancelled = true where id = r.id;
      delete from hse.inspections where id = r.inspection_id;
      v_n := v_n + 1;
    end if;
  end loop;
  update hse.inspection_schedules set status = 'cancelled', cancel_reason = btrim(p_reason), cancelled_at = now(), cancelled_by = auth.uid(), revision = revision + 1, updated_at = now() where id = s.id;
  insert into audit.events(tenant_id, actor_user_id, action_key, record_type, record_id, summary)
  values (s.tenant_id, auth.uid(), 'hse.schedule.cancel', 'hse.inspection_schedules', s.id, jsonb_build_object('reason', btrim(p_reason), 'removedDrafts', v_n));
  return jsonb_build_object('scheduleId', s.id, 'revision', s.revision + 1, 'removedDrafts', v_n);
end $f$;
revoke all on function api.schedule_cancel(uuid, integer, text) from public, anon, service_role;
grant execute on function api.schedule_cancel(uuid, integer, text) to authenticated;

create or replace function api.schedule_reassign(p_id uuid, p_expected_revision integer, p_membership_id uuid) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare s hse.inspection_schedules; r record; v_today date; v_n integer := 0;
begin
  select * into s from hse.inspection_schedules where id = p_id for update;
  if s.id is null or auth.uid() is null or not private.can_manage_tenant(s.tenant_id) then raise exception 'schedule_not_found' using errcode = '22023'; end if;
  if s.revision <> p_expected_revision then raise exception 'schedule_revision_conflict' using errcode = 'P0409'; end if;
  if s.status = 'cancelled' then raise exception 'schedule_already_cancelled' using errcode = '23514'; end if;
  -- as in api.inspection_reassign: a manager who is the current inspector does not reassign their own schedule (another manager does)
  if s.inspector_membership_id = private.current_membership_id(s.tenant_id) then raise exception 'cannot_reassign_own_schedule' using errcode = '42501'; end if;
  if p_membership_id = s.inspector_membership_id then raise exception 'inspector_unchanged' using errcode = '23514'; end if;
  if p_membership_id = s.reviewer_membership_id then raise exception 'reviewer_same_as_inspector' using errcode = '22023'; end if;
  if not exists (select 1 from iam.memberships m where m.id = p_membership_id and m.tenant_id = s.tenant_id and m.status = 'active'
       and (m.member_role = 'company_superadmin' or private.has_hse_permission(s.tenant_id, m.id, 'hse.inspections.create', s.site_id, true, null, null))) then
    raise exception 'inspector_no_site_access' using errcode = '22023'; end if;
  v_today := (now() at time zone s.timezone)::date;
  -- Same lock order and re-check as cancel: schedule, occurrence, inspection; a draft touched while this call waited keeps its inspector.
  for r in select o.id, o.inspection_id from hse.inspection_occurrences o
            where o.schedule_id = s.id and not o.cancelled and o.inspection_id is not null and o.local_date >= v_today order by o.local_date for update of o loop
    perform 1 from hse.inspections i where i.id = r.inspection_id for update;
    if found and private.schedule_draft_untouched(s.tenant_id, r.inspection_id) then
      insert into private.inspection_reassign_ok values (r.inspection_id, txid_current(), p_membership_id);
      update hse.inspections set inspector_membership_id = p_membership_id, revision = revision + 1 where id = r.inspection_id;
      delete from private.inspection_reassign_ok where inspection_id = r.inspection_id;
      -- no per-draft history row: it would block removing an untouched draft on cancel; the schedule audit event records the change
      v_n := v_n + 1;
    end if;
  end loop;
  update hse.inspection_schedules set inspector_membership_id = p_membership_id, revision = revision + 1, updated_at = now() where id = s.id;
  insert into audit.events(tenant_id, actor_user_id, action_key, record_type, record_id, summary)
  values (s.tenant_id, auth.uid(), 'hse.schedule.reassign', 'hse.inspection_schedules', s.id, jsonb_build_object('from', s.inspector_membership_id, 'to', p_membership_id, 'reassignedDrafts', v_n));
  return jsonb_build_object('scheduleId', s.id, 'revision', s.revision + 1, 'reassignedDrafts', v_n);
end $f$;
revoke all on function api.schedule_reassign(uuid, integer, uuid) from public, anon, service_role;
grant execute on function api.schedule_reassign(uuid, integer, uuid) to authenticated;

-- Pins the schedule to the latest published version. Occurrences already generated keep their version; new ones use the new one.
create or replace function api.schedule_upgrade(p_id uuid, p_expected_revision integer) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare s hse.inspection_schedules; t hse.form_templates; v hse.form_versions;
begin
  select * into s from hse.inspection_schedules where id = p_id for update;
  if s.id is null or auth.uid() is null or not private.can_manage_tenant(s.tenant_id) then raise exception 'schedule_not_found' using errcode = '22023'; end if;
  if s.revision <> p_expected_revision then raise exception 'schedule_revision_conflict' using errcode = 'P0409'; end if;
  if s.status = 'cancelled' then raise exception 'schedule_already_cancelled' using errcode = '23514'; end if;
  select * into t from hse.form_templates where tenant_id = s.tenant_id and id = s.template_id;
  if t.status in ('retired', 'archived') then raise exception 'template_retired' using errcode = '23514'; end if;
  if t.status <> 'published' then raise exception 'template_not_published' using errcode = '23514'; end if;
  select * into v from hse.form_versions where tenant_id = s.tenant_id and template_id = t.id order by version desc limit 1;
  if v.id = s.form_version_id then raise exception 'schedule_version_unchanged' using errcode = '23514'; end if;
  update hse.inspection_schedules set form_version_id = v.id, revision = revision + 1, updated_at = now() where id = s.id;
  insert into audit.events(tenant_id, actor_user_id, action_key, record_type, record_id, summary)
  values (s.tenant_id, auth.uid(), 'hse.schedule.upgrade', 'hse.inspection_schedules', s.id, jsonb_build_object('version', v.version));
  return jsonb_build_object('scheduleId', s.id, 'revision', s.revision + 1, 'version', v.version);
end $f$;
revoke all on function api.schedule_upgrade(uuid, integer) from public, anon, service_role;
grant execute on function api.schedule_upgrade(uuid, integer) to authenticated;

-- Indexes for the foreign keys (checked by fk_index_and_constraint_contract).
create index if not exists inspection_schedules_site_idx on hse.inspection_schedules (tenant_id, site_id);
create index if not exists inspection_schedules_template_idx on hse.inspection_schedules (tenant_id, template_id);
create index if not exists inspection_schedules_version_idx on hse.inspection_schedules (tenant_id, template_id, form_version_id);
create index if not exists inspection_schedules_inspector_idx on hse.inspection_schedules (tenant_id, inspector_membership_id);
create index if not exists inspection_schedules_reviewer_idx on hse.inspection_schedules (tenant_id, reviewer_membership_id) where reviewer_membership_id is not null;
create index if not exists inspection_occurrences_inspection_idx on hse.inspection_occurrences (inspection_id) where inspection_id is not null;
create index if not exists inspection_occurrences_schedule_idx on hse.inspection_occurrences (tenant_id, schedule_id);

-- overdueCount and overdue are provisional: they count generated drafts and returned inspections whose due_at has passed; the final overdue rule (for example the review stage) is not decided.
-- reviewer_membership_id is stored and returned but not used yet: wiring it into the critical-finding fallback of 062 is not built.
create or replace view api.v_schedules with (security_invoker = true) as
  select s.id, s.tenant_id as "workspaceId", s.site_id as "siteId", s.template_id as "templateId", v.version as "templateVersion", s.title, s.frequency,
         s.interval_count as "interval", s.start_date as "startDate", s.end_date as "endDate", s.timezone, s.due_after_days as "dueAfterDays",
         s.inspector_membership_id as "inspectorMembershipId", s.reviewer_membership_id as "reviewerMembershipId", s.status, s.revision,
         (select count(*) from hse.inspection_occurrences o join hse.inspections i on i.id = o.inspection_id
           where o.schedule_id = s.id and not o.cancelled and o.due_at < now() and i.status in ('draft', 'returned'))::int as "overdueCount",
         s.created_at as "createdAt"
  from hse.inspection_schedules s join hse.form_versions v on v.tenant_id = s.tenant_id and v.id = s.form_version_id;
create or replace view api.v_occurrences with (security_invoker = true) as
  select o.id, o.tenant_id as "workspaceId", o.schedule_id as "scheduleId", o.local_date as "localDate", o.due_date as "dueDate", o.due_at as "dueAt",
         o.inspection_id as "inspectionId", i.status as "inspectionStatus", o.cancelled,
         (not o.cancelled and o.due_at < now() and i.status in ('draft', 'returned')) as overdue
  from hse.inspection_occurrences o left join hse.inspections i on i.id = o.inspection_id;
grant select on api.v_schedules, api.v_occurrences to authenticated;
-- END EMBEDDED 069
reset role;
insert into auth.users(id) values ('00000000-0000-0000-0000-0000000009d1'),('00000000-0000-0000-0000-0000000009d2') on conflict do nothing;
insert into iam.memberships(id,tenant_id,user_id,member_role,status) values ('92000000-0000-0000-0000-0000000000a9','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009d1','company_superadmin','active'),('92000000-0000-0000-0000-0000000000aa','9a000000-0000-0000-0000-00000000000a','00000000-0000-0000-0000-0000000009d2','company_superadmin','active');
set local session_replication_role = replica;
create temp table _t as select * from hse.form_templates where id='94000000-0000-0000-0000-0000000000a1'; update _t set id='94000000-0000-0000-0000-0000000000a2', status='draft'; insert into hse.form_templates select * from _t;
update _t set id='94000000-0000-0000-0000-0000000000a3', status='retired'; insert into hse.form_templates select * from _t;
update _t set id='94000000-0000-0000-0000-0000000000a4', status='draft'; insert into hse.form_templates select * from _t; create temp table _v as select * from hse.form_versions where template_id='94000000-0000-0000-0000-0000000000a1'; update _v set id=gen_random_uuid(), template_id='94000000-0000-0000-0000-0000000000a4'; insert into hse.form_versions select * from _v;
set local session_replication_role = origin;
select extensions.is(((select string_agg(d::text,',' order by d) from private.schedule_dates('monthly',1,'2026-01-31',null,'2026-01-01','2026-04-30') d)),'2026-01-31,2026-02-28,2026-03-31,2026-04-30','D1 monthly from the 31st clamps to the month end and returns to the 31st');
select extensions.is(((select string_agg(d::text,',' order by d) from private.schedule_dates('monthly',1,'2026-01-30',null,'2026-01-01','2026-03-31') d)),'2026-01-30,2026-02-28,2026-03-30','D2 monthly from the 30th');
select extensions.is(((select string_agg(d::text,',' order by d) from private.schedule_dates('yearly',1,'2024-02-29',null,'2024-01-01','2028-12-31') d)),'2024-02-29,2025-02-28,2026-02-28,2027-02-28,2028-02-29','D3 yearly from 29 Feb: 28 Feb in common years, 29 Feb in leap years');
select extensions.is(((select string_agg(d::text,',' order by d) from private.schedule_dates('weekly',2,'2026-11-30',null,'2026-11-01','2027-01-31') d)),'2026-11-30,2026-12-14,2026-12-28,2027-01-11,2027-01-25','D4 every 2 weeks keeps the weekday');
select extensions.is(((select string_agg(d::text,',' order by d) from private.schedule_dates('daily',3,'2026-11-30',null,'2026-12-05','2026-12-20') d)),'2026-12-06,2026-12-09,2026-12-12,2026-12-15,2026-12-18','D5 every 3 days, from a later date, stays on the 3 day grid');
select extensions.is(((select string_agg(d::text,',' order by d) from private.schedule_dates('daily',1,'2026-12-01','2026-12-03','2026-11-01','2026-12-31') d)),'2026-12-01,2026-12-02,2026-12-03','D6 the end date stops the series');
select extensions.is(((select string_agg(d::text,',' order by d) from private.schedule_dates('monthly',12,'2026-03-15',null,'2026-01-01','2028-12-31') d)),'2026-03-15,2027-03-15,2028-03-15','D7 monthly with interval 12');
select extensions.is(((select string_agg(d::text,',' order by d) from private.schedule_dates('daily',1,'2026-12-10',null,'2026-12-01','2026-12-12') d)),'2026-12-10,2026-12-11,2026-12-12','D8 nothing before the start date');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.s1',(select (api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','Weekly walk','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null))::text),true)$$,'setup s1: accepted');
reset role;
select set_config('t.sid',(current_setting('t.s1', true)::jsonb->>'scheduleId'),true);
select extensions.ok(((select count(*) between 4 and 5 from hse.inspection_occurrences where schedule_id=current_setting('t.sid', true)::uuid)),'C1 a weekly schedule generates 4 or 5 occurrences in the 30 day horizon');
select extensions.is(((select count(*)::int from hse.inspection_occurrences o join hse.inspections i on i.id=o.inspection_id where o.schedule_id=current_setting('t.sid', true)::uuid and i.status='draft' and i.inspector_membership_id='92000000-0000-0000-0000-0000000000a9')),(select count(*)::int from hse.inspection_occurrences where schedule_id=current_setting('t.sid', true)::uuid),'C2 every occurrence has a draft inspection for the assigned inspector');
select extensions.is(((select min(due_date-local_date)||'/'||max(due_date-local_date) from hse.inspection_occurrences where schedule_id=current_setting('t.sid', true)::uuid)),'2/2','C3 due date is the local date plus 2 days');
select extensions.is(((select ((current_setting('t.s1', true))::jsonb->>'version')::int)),1,'C4 the schedule pins version 1');
select extensions.lives_ok($$select set_config('t.c5',(select (private.schedule_generate(((now() at time zone 'Africa/Cairo')::date)+30))::text),true)$$,'setup c5: accepted');
select extensions.is((current_setting('t.c5', true)),'0','C5 generating again creates nothing (unique per schedule and date)');
update hse.inspection_schedules set start_date=start_date - 7 where id=current_setting('t.sid', true)::uuid;
select extensions.lives_ok($$select set_config('t.c6',(select (private.schedule_generate(((now() at time zone 'Africa/Cairo')::date)+30))::text),true)$$,'setup c6: accepted');
select extensions.is((current_setting('t.c6', true)),'0','C6 a start date moved into the past does not generate past dates');
select extensions.ok(((select count(*)=0 from hse.inspection_occurrences where schedule_id=current_setting('t.sid', true)::uuid and local_date < (now() at time zone 'Africa/Cairo')::date)),'C7 no occurrence has a past local date');
select extensions.throws_ok($$ insert into hse.inspection_occurrences(tenant_id,schedule_id,local_date,due_date,due_at) select tenant_id,schedule_id,local_date,due_date+1,due_at from hse.inspection_occurrences where schedule_id=current_setting('t.sid', true)::uuid limit 1 $$,'23505',null,'C8 a second occurrence for the same schedule and local date is refused');
select extensions.throws_ok($$ insert into hse.inspection_occurrences(tenant_id,schedule_id,local_date,due_date,due_at) select tenant_id,schedule_id,local_date+1000,due_date,due_at from hse.inspection_occurrences where schedule_id=current_setting('t.sid', true)::uuid limit 1 $$,'23505',null,'C9 a second occurrence for the same schedule and due date is refused');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','W','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'EET',2,'92000000-0000-0000-0000-0000000000a9',null) $$,'22023','schedule_timezone_invalid','E1 timezone abbreviation');
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','W','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Mars/Phobos',2,'92000000-0000-0000-0000-0000000000a9',null) $$,'22023','schedule_timezone_invalid','E2 unknown timezone');
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','W','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,null,2,'92000000-0000-0000-0000-0000000000a9',null) $$,'22023','schedule_timezone_invalid','E3 null timezone');
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','W','weekly',1,(now() at time zone 'Africa/Cairo')::date - 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null) $$,'22023','schedule_start_in_past','E4 start date in the past');
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','W','hourly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null) $$,'22023','schedule_frequency_invalid','E5 unknown frequency');
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','W','weekly',0,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null) $$,'22023','schedule_interval_invalid','E6 interval 0');
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','W','weekly',53,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null) $$,'22023','schedule_interval_invalid','E7 interval 53');
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','W','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',366,'92000000-0000-0000-0000-0000000000a9',null) $$,'22023','schedule_due_days_invalid','E8 due days 366');
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a2','W','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null) $$,'23514','template_not_published','E9 a draft template');
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a4','W','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null) $$,'23514','template_not_published','E9b a template edited back to draft after it was published (its versions are kept)');
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a3','W','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null) $$,'23514','template_retired','E10 a retired template');
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','W','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-000000000001',null) $$,'22023','inspector_no_site_access','E11 an inspector without the create key');
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','W','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,(now() at time zone 'Africa/Cairo')::date,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null) $$,'22023','schedule_end_before_start','E12 an end date before the start');
select extensions.lives_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','Today','daily',1,(now() at time zone 'Africa/Cairo')::date,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null) $$,'E13 positive control: a start date of today in the schedule timezone is accepted');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c3',true); set local role authenticated;
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','W','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null) $$,'42501','insufficient_privilege','P1 an employee without manager rights cannot create a schedule');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c4',true); set local role authenticated;
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','W','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null) $$,'42501','insufficient_privilege','P2 a user of another tenant cannot create a schedule');
reset role; set local role anon;
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','W','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null) $$,'42501','permission denied for function schedule_create','P3 anon has no EXECUTE');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c3',true); set local role authenticated;
select extensions.throws_ok($$ select api.schedule_cancel(current_setting('t.sid', true)::uuid,1,'site closed for works') $$,'22023','schedule_not_found','P4 an employee cannot cancel');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c4',true); set local role authenticated;
select extensions.throws_ok($$ select api.schedule_cancel(current_setting('t.sid', true)::uuid,1,'site closed for works') $$,'22023','schedule_not_found','P5 another tenant cannot cancel');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009c3',true); set local role authenticated;
select extensions.is(((select count(*)::int from api.v_schedules)),0,'P6 an employee who is not the inspector sees no schedules');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.ok(((select count(*) >= 1 from api.v_schedules)),'P7 the manager sees the schedules');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.throws_ok($$ select api.schedule_upgrade(current_setting('t.sid', true)::uuid,1) $$,'23514','schedule_version_unchanged','U1 upgrade with no newer version is refused');
reset role;
insert into hse.form_versions(tenant_id,template_id,version,snapshot,published_by) select tenant_id,template_id,2,snapshot,published_by from hse.form_versions where template_id='94000000-0000-0000-0000-0000000000a1' and version=1;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.up',(select (api.schedule_upgrade(current_setting('t.sid', true)::uuid,1))::text),true)$$,'setup up: accepted');
select extensions.is((((current_setting('t.up', true))::jsonb->>'version')::int),2,'U2 upgrade pins version 2');
select extensions.is(((select v.version from hse.inspection_schedules s join hse.form_versions v on v.id=s.form_version_id where s.id=current_setting('t.sid', true)::uuid)),2,'U2b the schedule row now points at version 2');
reset role;
select extensions.is(((select max(v.version) from hse.inspection_occurrences o join hse.inspections i on i.id=o.inspection_id join hse.form_versions v on v.id=i.form_version_id where o.schedule_id=current_setting('t.sid', true)::uuid)),1,'U3 drafts generated before the upgrade keep version 1');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.throws_ok($$ select api.schedule_upgrade(current_setting('t.sid', true)::uuid,1) $$,'P0409','schedule_revision_conflict','U4 a stale revision gives a conflict (P0409)');
reset role;
set local session_replication_role = replica; update hse.form_templates set status='retired' where id='94000000-0000-0000-0000-0000000000a1'; set local session_replication_role = origin;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.throws_ok($$ select api.schedule_upgrade(current_setting('t.sid', true)::uuid,2) $$,'23514','template_retired','U5 upgrade on a retired template is refused');
reset role;
set local session_replication_role = replica; update hse.form_templates set status='published' where id='94000000-0000-0000-0000-0000000000a1'; set local session_replication_role = origin;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.throws_ok($$ select api.schedule_reassign(current_setting('t.sid', true)::uuid,2,'92000000-0000-0000-0000-0000000000aa') $$,'42501','cannot_reassign_own_schedule','R0 the manager who is the current inspector cannot reassign their own schedule');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d2',true); set local role authenticated;
select extensions.throws_ok($$ select api.schedule_reassign(current_setting('t.sid', true)::uuid,2,'92000000-0000-0000-0000-0000000000a9') $$,'23514','inspector_unchanged','R1 the same inspector is refused');
select extensions.throws_ok($$ select api.schedule_reassign(current_setting('t.sid', true)::uuid,2,'92000000-0000-0000-0000-000000000001') $$,'22023','inspector_no_site_access','R2 a member without the create key is refused');
select extensions.throws_ok($$ select api.schedule_reassign(current_setting('t.sid', true)::uuid,1,'92000000-0000-0000-0000-0000000000aa') $$,'P0409','schedule_revision_conflict','R3 a stale revision gives a conflict');
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','W','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9','92000000-0000-0000-0000-0000000000a9') $$,'22023','reviewer_same_as_inspector','R4 a schedule whose reviewer is its inspector is refused');
select extensions.throws_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','W','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9','92000000-0000-0000-0000-0000000000ff') $$,'22023','reviewer_not_in_tenant','R4b a reviewer outside the tenant is refused');
select extensions.lives_ok($$ select api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','RV','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9','92000000-0000-0000-0000-0000000000aa') $$,'R4c positive control: a reviewer who is not the inspector is accepted');
select set_config('t.rvid',(select id::text from hse.inspection_schedules where title='RV' order by created_at desc limit 1),true);
select extensions.throws_ok($$ select api.schedule_reassign(current_setting('t.rvid', true)::uuid,1,'92000000-0000-0000-0000-0000000000aa') $$,'22023','reviewer_same_as_inspector','R4d reassigning a schedule to its own reviewer is refused');
reset role;
select extensions.throws_ok($$ update hse.inspection_schedules set reviewer_membership_id=inspector_membership_id where id=current_setting('t.rvid', true)::uuid $$,'23514','new row for relation "inspection_schedules" violates check constraint "inspection_schedules_reviewer_not_inspector"','R4e a direct table write cannot make the reviewer the inspector (check constraint)');
reset role;
set local session_replication_role = replica; update hse.inspections set answers='[{"questionId":"x","value":1}]'::jsonb where id=(select inspection_id from hse.inspection_occurrences where schedule_id=current_setting('t.sid', true)::uuid order by local_date limit 1); set local session_replication_role = origin;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.ra',(select (api.schedule_reassign(current_setting('t.sid', true)::uuid,2,'92000000-0000-0000-0000-0000000000aa'))::text),true)$$,'setup ra: accepted');
reset role;
select extensions.ok(((((current_setting('t.ra', true))::jsonb->>'reassignedDrafts')::int = (select count(*)-1 from hse.inspection_occurrences where schedule_id=current_setting('t.sid', true)::uuid))),'R4 reassign moves every untouched future draft and not the one with answers');
select extensions.is(((select count(*)::int from hse.inspection_occurrences o join hse.inspections i on i.id=o.inspection_id where o.schedule_id=current_setting('t.sid', true)::uuid and i.inspector_membership_id='92000000-0000-0000-0000-0000000000aa')),(((current_setting('t.ra', true))::jsonb->>'reassignedDrafts')::int),'R5 those drafts now belong to the new inspector');
select extensions.is(((select count(*)::int from audit.events where action_key='hse.schedule.reassign' and record_id=current_setting('t.sid', true)::uuid and (summary->>'reassignedDrafts')::int = (((current_setting('t.ra', true))::jsonb->>'reassignedDrafts')::int))),1,'R6 the schedule audit event records the reassign and the number of drafts moved');
select extensions.is(((select inspector_membership_id from hse.inspection_schedules where id=current_setting('t.sid', true)::uuid)),'92000000-0000-0000-0000-0000000000aa'::uuid,'R7 the schedule has the new inspector');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.throws_ok($$ select api.schedule_cancel(current_setting('t.sid', true)::uuid,3,'ab c') $$,'22023','reason_too_short','X1 a reason under 5 characters is refused');
select extensions.throws_ok($$ select api.schedule_cancel(current_setting('t.sid', true)::uuid,1,'site closed for works') $$,'P0409','schedule_revision_conflict','X2 a stale revision gives a conflict');
select extensions.lives_ok($$select set_config('t.cx',(select (api.schedule_cancel(current_setting('t.sid', true)::uuid,3,'site closed for works'))::text),true)$$,'setup cx: accepted');
reset role;
select extensions.ok(((((current_setting('t.cx', true))::jsonb->>'removedDrafts')::int = (select count(*)-1 from hse.inspection_occurrences where schedule_id=current_setting('t.sid', true)::uuid))),'X3 cancel removes untouched future drafts and keeps the one with answers');
select extensions.is(((select count(*)::int from hse.inspection_occurrences o join hse.inspections i on i.id=o.inspection_id where o.schedule_id=current_setting('t.sid', true)::uuid and not o.cancelled)),1,'X4 the touched draft and its occurrence stay');
select extensions.is(((select count(*)::int from hse.inspection_occurrences o join hse.inspections i on i.id=o.inspection_id where o.schedule_id=current_setting('t.sid', true)::uuid and o.cancelled)),0,'X4b cancelled occurrences have no draft left');
select extensions.is(((select status||'/'||revision from hse.inspection_schedules where id=current_setting('t.sid', true)::uuid)),'cancelled/4','X5 the schedule is cancelled, revision 4');
reset role;
select set_config('t.cnt',(select count(*)::text from hse.inspection_occurrences where schedule_id=current_setting('t.sid', true)::uuid),true);
select extensions.lives_ok($$ select private.schedule_generate(((now() at time zone 'Africa/Cairo')::date)+60) $$,'setup generate: accepted');
select extensions.is(((select count(*)::int from hse.inspection_occurrences where schedule_id=current_setting('t.sid', true)::uuid)),current_setting('t.cnt', true)::int,'X6 a cancelled schedule generates nothing');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.throws_ok($$ select api.schedule_cancel(current_setting('t.sid', true)::uuid,4,'site closed again') $$,'23514','schedule_already_cancelled','X7 a second cancel is refused');
select extensions.throws_ok($$ select api.schedule_reassign(current_setting('t.sid', true)::uuid,4,'92000000-0000-0000-0000-0000000000a9') $$,'23514','schedule_already_cancelled','X8 reassign on a cancelled schedule is refused');
select extensions.throws_ok($$ select api.schedule_upgrade(current_setting('t.sid', true)::uuid,4) $$,'23514','schedule_already_cancelled','X9 upgrade on a cancelled schedule is refused');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.g1',(select (api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','Gone','daily',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',1,'92000000-0000-0000-0000-0000000000a9',null))::text),true)$$,'setup g1: accepted');
reset role;
select set_config('t.g1id',(current_setting('t.g1', true)::jsonb->>'scheduleId'),true);
select set_config('t.gA',(select i.id::text from hse.inspection_occurrences o join hse.inspections i on i.id=o.inspection_id where o.schedule_id=current_setting('t.g1id', true)::uuid order by o.local_date limit 1),true);
select set_config('t.gB',(select i.id::text from hse.inspection_occurrences o join hse.inspections i on i.id=o.inspection_id where o.schedule_id=current_setting('t.g1id', true)::uuid order by o.local_date offset 1 limit 1),true);
select set_config('t.gD',(select i.id::text from hse.inspection_occurrences o join hse.inspections i on i.id=o.inspection_id where o.schedule_id=current_setting('t.g1id', true)::uuid order by o.local_date offset 2 limit 1),true);
select set_config('t.gE',(select i.id::text from hse.inspection_occurrences o join hse.inspections i on i.id=o.inspection_id where o.schedule_id=current_setting('t.g1id', true)::uuid order by o.local_date offset 3 limit 1),true);
select set_config('t.gF',(select i.id::text from hse.inspection_occurrences o join hse.inspections i on i.id=o.inspection_id where o.schedule_id=current_setting('t.g1id', true)::uuid order by o.local_date offset 4 limit 1),true);
select set_config('t.gG',(select i.id::text from hse.inspection_occurrences o join hse.inspections i on i.id=o.inspection_id where o.schedule_id=current_setting('t.g1id', true)::uuid order by o.local_date offset 5 limit 1),true);
select set_config('t.gH',(select i.id::text from hse.inspection_occurrences o join hse.inspections i on i.id=o.inspection_id where o.schedule_id=current_setting('t.g1id', true)::uuid order by o.local_date offset 6 limit 1),true);
select set_config('t.gI',(select i.id::text from hse.inspection_occurrences o join hse.inspections i on i.id=o.inspection_id where o.schedule_id=current_setting('t.g1id', true)::uuid order by o.local_date offset 7 limit 1),true);
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.gr',(select (api.inspection_reassign(current_setting('t.gA', true)::uuid,1,'92000000-0000-0000-0000-0000000000aa'))::text),true)$$,'setup gr: accepted');
reset role;
set local session_replication_role = replica;
insert into hse.evidence_files(tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,status,uploaded_by,inspection_id) values ('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','inspection',current_setting('t.gB', true)::uuid,'9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/g1-ev.png','g1.png','image/png',10,'pending','00000000-0000-0000-0000-0000000009d1',null);
insert into hse.evidence_files(tenant_id,site_id,linked_record_type,linked_record_id,storage_key,file_name,mime_type,size_bytes,status,uploaded_by,inspection_id) values ('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','finding',gen_random_uuid(),'9a000000-0000-0000-0000-00000000000a/93000000-0000-0000-0000-0000000000a1/g1-ev2.png','g2.png','image/png',10,'pending','00000000-0000-0000-0000-0000000009d1',current_setting('t.gD', true)::uuid);
insert into hse.findings(id,tenant_id,site_id,inspection_id,question_id,title,description,priority,status,created_by) values (gen_random_uuid(),'9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1',current_setting('t.gE', true)::uuid,'q1','F on draft','d','low','open','00000000-0000-0000-0000-0000000009d1');
update hse.inspections set status='submitted', submitted_at=now() where id=current_setting('t.gF', true)::uuid;
insert into hse.inspection_evaluations(tenant_id,inspection_id,revision) values ('9a000000-0000-0000-0000-00000000000a',current_setting('t.gG', true)::uuid,1);
insert into hse.inspection_reviews(tenant_id,inspection_id,stage,decision,actor_user_id,revision) values ('9a000000-0000-0000-0000-00000000000a',current_setting('t.gH', true)::uuid,'reviewer_1','approved','00000000-0000-0000-0000-0000000009d1',1);
insert into hse.corrective_actions(tenant_id,site_id,finding_id,inspection_id,title,owner_membership_id,created_by) select '9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1',f.id,current_setting('t.gI', true)::uuid,'CA on draft',i.inspector_membership_id,'00000000-0000-0000-0000-0000000009d1' from hse.findings f, hse.inspections i where f.inspection_id=current_setting('t.gE', true)::uuid and i.id=current_setting('t.gI', true)::uuid;
set local session_replication_role = origin;
select extensions.is(((select count(*)::int from hse.inspection_history where inspection_id=current_setting('t.gA', true)::uuid)),1,'G0 positive control: the reassigned draft has a history row (restrict FK)');
select extensions.is(((select private.schedule_draft_untouched('9a000000-0000-0000-0000-00000000000a',current_setting('t.gA', true)::uuid))::text),'false','G1 a draft touched by api.inspection_reassign is not untouched');
select extensions.is(((select private.schedule_draft_untouched('9a000000-0000-0000-0000-00000000000a',current_setting('t.gB', true)::uuid))::text),'false','G2 a draft with an evidence row linked by record id is not untouched');
select extensions.is(((select private.schedule_draft_untouched('9a000000-0000-0000-0000-00000000000a',current_setting('t.gD', true)::uuid))::text),'false','G2b a draft with an evidence row linked by inspection_id is not untouched');
select extensions.is(((select private.schedule_draft_untouched('9a000000-0000-0000-0000-00000000000a',current_setting('t.gE', true)::uuid))::text),'false','G2c a draft with a finding is not untouched');
select extensions.is(((select private.schedule_draft_untouched('9a000000-0000-0000-0000-00000000000a',current_setting('t.gF', true)::uuid))::text),'false','G2d a submitted inspection with no answers is not untouched');
select extensions.is(((select private.schedule_draft_untouched('9a000000-0000-0000-0000-00000000000a',current_setting('t.gG', true)::uuid))::text),'false','G2e a draft with an evaluation row is not untouched');
select extensions.is(((select private.schedule_draft_untouched('9a000000-0000-0000-0000-00000000000a',current_setting('t.gH', true)::uuid))::text),'false','G2f a draft with a review row is not untouched');
select extensions.is(((select private.schedule_draft_untouched('9a000000-0000-0000-0000-00000000000a',current_setting('t.gI', true)::uuid))::text),'false','G2g a draft with a corrective action row is not untouched');
select extensions.is(((select count(*)::int from hse.inspection_occurrences o where o.schedule_id=current_setting('t.g1id', true)::uuid and o.id not in (select o2.id from hse.inspection_occurrences o2 where o2.inspection_id in (current_setting('t.gA', true)::uuid,current_setting('t.gB', true)::uuid,current_setting('t.gD', true)::uuid,current_setting('t.gE', true)::uuid,current_setting('t.gF', true)::uuid,current_setting('t.gG', true)::uuid,current_setting('t.gH', true)::uuid,current_setting('t.gI', true)::uuid)) and private.schedule_draft_untouched(o.tenant_id,o.inspection_id))),(select count(*)::int-8 from hse.inspection_occurrences where schedule_id=current_setting('t.g1id', true)::uuid),'G3 all other generated drafts are untouched');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.gc',(select (api.schedule_cancel(current_setting('t.g1id', true)::uuid,1,'cancel with touched drafts'))::text),true)$$,'setup gc: accepted');
reset role;
select extensions.is(((select count(*)::int from hse.inspections where id in (current_setting('t.gA', true)::uuid,current_setting('t.gB', true)::uuid,current_setting('t.gD', true)::uuid,current_setting('t.gE', true)::uuid,current_setting('t.gF', true)::uuid,current_setting('t.gG', true)::uuid,current_setting('t.gH', true)::uuid,current_setting('t.gI', true)::uuid))),8,'G4 cancel keeps every touched draft (history, evidence by either link, finding, submitted, evaluation row, review row, corrective action) and does not fail');
select extensions.is(((select count(*)::int from hse.inspection_occurrences where schedule_id=current_setting('t.g1id', true)::uuid and not cancelled)),8,'G5 only those eight occurrences stay active');
select extensions.is((((current_setting('t.gc', true))::jsonb->>'removedDrafts')::int),(select count(*)::int-8 from hse.inspection_occurrences where schedule_id=current_setting('t.g1id', true)::uuid),'G6 cancel reports the removed drafts');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.g2',(select (api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','Moved','daily',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',1,'92000000-0000-0000-0000-0000000000a9',null))::text),true)$$,'setup g2: accepted');
reset role;
select set_config('t.g2id',(current_setting('t.g2', true)::jsonb->>'scheduleId'),true);
select set_config('t.gC',(select i.id::text from hse.inspection_occurrences o join hse.inspections i on i.id=o.inspection_id where o.schedule_id=current_setting('t.g2id', true)::uuid order by o.local_date limit 1),true);
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.gr2',(select (api.inspection_reassign(current_setting('t.gC', true)::uuid,1,'92000000-0000-0000-0000-0000000000aa'))::text),true)$$,'setup gr2: accepted');
select set_config('t.gCrev',(select revision::text from hse.inspections where id=current_setting('t.gC', true)::uuid),true);
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d2',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.gm',(select (api.schedule_reassign(current_setting('t.g2id', true)::uuid,1,'92000000-0000-0000-0000-0000000000aa'))::text),true)$$,'setup gm: accepted');
reset role;
select extensions.is(((select revision::text from hse.inspections where id=current_setting('t.gC', true)::uuid)),current_setting('t.gCrev', true),'G7 reassign leaves the touched draft alone (same revision) and does not fail');
select extensions.is((((current_setting('t.gm', true))::jsonb->>'reassignedDrafts')::int),(select count(*)::int-1 from hse.inspection_occurrences where schedule_id=current_setting('t.g2id', true)::uuid),'G8 reassign moves every other untouched draft');
reset role;
select set_config('t.g1ocs',(select count(*)::text from hse.inspection_occurrences where schedule_id=current_setting('t.g2id', true)::uuid),true);
delete from hse.inspections where id in (select inspection_id from hse.inspection_occurrences where schedule_id=current_setting('t.g2id', true)::uuid and inspection_id<>current_setting('t.gC', true)::uuid);
delete from hse.inspection_occurrences where schedule_id=current_setting('t.g2id', true)::uuid and inspection_id is null;
select set_config('t.g2left',(select count(*)::text from hse.inspection_occurrences where schedule_id=current_setting('t.g2id', true)::uuid),true);
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.g3',(select (api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','Other','weekly',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null))::text),true)$$,'setup g3: accepted');
reset role;
select extensions.is(((select count(*)::int from hse.inspection_occurrences where schedule_id=current_setting('t.g2id', true)::uuid)),current_setting('t.g2left', true)::int,'G9 creating a schedule does not generate occurrences for another schedule');
select extensions.lives_ok($$ select private.schedule_generate(null, current_setting('t.g2id', true)::uuid) $$,'setup generate: accepted');
select extensions.ok(((select count(*) > current_setting('t.g2left', true)::int from hse.inspection_occurrences where schedule_id=current_setting('t.g2id', true)::uuid)),'G10 positive control: asking for that schedule generates its missing occurrences');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.gk',(select (api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','Kiri','daily',1,(now() at time zone 'Pacific/Kiritimati')::date + 1,null,'Pacific/Kiritimati',2,'92000000-0000-0000-0000-0000000000a9',null))::text),true)$$,'setup gk: accepted');
select extensions.lives_ok($$select set_config('t.gw',(select (api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','West','daily',1,(now() at time zone 'Etc/GMT+12')::date + 1,null,'Etc/GMT+12',2,'92000000-0000-0000-0000-0000000000a9',null))::text),true)$$,'setup gw: accepted');
reset role;
select extensions.is(((select max(local_date)::text from hse.inspection_occurrences where schedule_id=(current_setting('t.gk', true)::jsonb->>'scheduleId')::uuid)),((now() at time zone 'Pacific/Kiritimati')::date + 30)::text,'G11 the horizon is 30 days in the schedule timezone (Kiritimati)');
select extensions.is(((select max(local_date)::text from hse.inspection_occurrences where schedule_id=(current_setting('t.gw', true)::jsonb->>'scheduleId')::uuid)),((now() at time zone 'Etc/GMT+12')::date + 30)::text,'G12 the horizon is 30 days in the schedule timezone (GMT-12)');
select set_config('t.gk',(current_setting('t.gw', true)::jsonb->>'scheduleId'),true);
update hse.inspection_schedules set timezone='Pacific/Kiritimati' where id=current_setting('t.gk', true)::uuid;
select extensions.lives_ok($$ select private.schedule_generate(null, null) $$,'setup generate: accepted');
select extensions.is(((select max(local_date)::text from hse.inspection_occurrences where schedule_id=current_setting('t.gk', true)::uuid)),((now() at time zone 'Pacific/Kiritimati')::date + 30)::text,'G13 a job run with no date uses each schedule timezone for its own horizon');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.gs',(select (api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','Skipped','daily',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000aa',null))::text),true)$$,'setup gs: accepted');
reset role;
select set_config('t.gsid',(current_setting('t.gs', true)::jsonb->>'scheduleId'),true);
delete from hse.inspections where id in (select inspection_id from hse.inspection_occurrences where schedule_id=current_setting('t.gsid', true)::uuid);
delete from hse.inspection_occurrences where schedule_id=current_setting('t.gsid', true)::uuid;
set local session_replication_role = replica;
update iam.memberships set status='suspended' where id='92000000-0000-0000-0000-0000000000aa';
set local session_replication_role = origin;
select extensions.lives_ok($$ select private.schedule_generate(null, current_setting('t.gsid', true)::uuid) $$,'setup generate: accepted');
select extensions.lives_ok($$ select private.schedule_generate(null, current_setting('t.gsid', true)::uuid) $$,'setup generate: accepted');
select extensions.is(((select count(*)::int from hse.inspection_occurrences where schedule_id=current_setting('t.gsid', true)::uuid)),0,'G14 a schedule whose inspector is suspended generates nothing');
select extensions.is(((select count(*)::int from audit.events where action_key='hse.schedule.generate_skipped' and record_id=current_setting('t.gsid', true)::uuid and summary->>'reason'='inspector_not_allowed')),1,'G15 the skip is reported once per day in the audit log');
set local session_replication_role = replica;
update iam.memberships set status='active' where id='92000000-0000-0000-0000-0000000000aa';
set local session_replication_role = origin;
select extensions.lives_ok($$ select private.schedule_generate(null, current_setting('t.gsid', true)::uuid) $$,'setup generate: accepted');
select extensions.ok(((select count(*) > 0 from hse.inspection_occurrences where schedule_id=current_setting('t.gsid', true)::uuid)),'G16 positive control: the same schedule generates once the inspector is active again');
reset role;
select set_config('t.s2',(select id::text from hse.inspection_schedules where title='Today'),true);
update hse.inspection_occurrences set due_at=now()-interval '1 hour' where schedule_id=current_setting('t.s2', true)::uuid and local_date=(now() at time zone 'Africa/Cairo')::date;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.is(((select "overdueCount" from api.v_schedules where id=current_setting('t.s2', true)::uuid)),1,'V1 a draft past its due time counts as overdue');
select extensions.is(((select count(*)::int from api.v_occurrences where "scheduleId"=current_setting('t.s2', true)::uuid and overdue)),1,'V2 the occurrence view flags it');
select extensions.lives_ok($$select set_config('t.sd',(select (api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','DST','daily',1,'2027-04-28',null,'Africa/Cairo',0,'92000000-0000-0000-0000-0000000000a9',null))::text),true)$$,'setup sd: accepted');
reset role;
select set_config('t.sdid',(current_setting('t.sd', true)::jsonb->>'scheduleId'),true);
select extensions.lives_ok($$ select private.schedule_generate('2027-05-03') $$,'setup generate: accepted');
select extensions.is(((select to_char(due_at at time zone 'UTC','YYYY-MM-DD HH24:MI:SS.US') from hse.inspection_occurrences where schedule_id=current_setting('t.sdid', true)::uuid and local_date='2027-04-29')),'2027-04-29 21:59:59.999999','T1 due 29 April: the end of the day is 23:59:59.999999 at +02 (the next midnight is in the DST gap)');
select extensions.is(((select to_char(due_at at time zone 'UTC','YYYY-MM-DD HH24:MI:SS.US') from hse.inspection_occurrences where schedule_id=current_setting('t.sdid', true)::uuid and local_date='2027-04-30')),'2027-04-30 20:59:59.999999','T2 due 30 April: the end of the day is 23:59:59.999999 at +03');
select extensions.is(((select count(*)::int from hse.inspection_occurrences where schedule_id=current_setting('t.sdid', true)::uuid and local_date between '2027-04-28' and '2027-05-03')),6,'T3 no local date is lost or doubled around the DST change');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.tdy',(select (api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','TodayPin','daily',1,(now() at time zone 'Africa/Cairo')::date,null,'Africa/Cairo',0,'92000000-0000-0000-0000-0000000000a9',null))::text),true)$$,'setup tdy: accepted');
select extensions.lives_ok($$select set_config('t.tdyc',(select (api.schedule_cancel((current_setting('t.tdy', true)::jsonb->>'scheduleId')::uuid,1,'pin the today rule'))::text),true)$$,'setup tdyc: accepted');
reset role;
select extensions.is(((select count(*)::int from hse.inspection_occurrences o where o.schedule_id=(current_setting('t.tdy', true)::jsonb->>'scheduleId')::uuid and o.local_date=(now() at time zone 'Africa/Cairo')::date and o.cancelled and o.inspection_id is null)),1,'T4 as built: cancel also removes the untouched draft of today (local_date >= today); the Reviewer option is > today, a one-word change');
select extensions.is(((select count(*)::int from hse.inspection_occurrences o where o.schedule_id=(current_setting('t.tdy', true)::jsonb->>'scheduleId')::uuid and not o.cancelled)),0,'T5 no occurrence of the cancelled schedule stays open');
select extensions.ok(((select pg_get_functiondef('api.schedule_cancel(uuid,integer,text)'::regprocedure) ~* 'perform 1 from hse.inspections i where i.id = r.inspection_id for update;\s+if found and private.schedule_draft_untouched')),'L2 cancel locks each draft row and checks it again after the lock (2-session proof is a manual run, see the report)');
select extensions.ok(((select pg_get_functiondef('api.schedule_reassign(uuid,integer,uuid)'::regprocedure) ~* 'perform 1 from hse.inspections i where i.id = r.inspection_id for update;\s+if found and private.schedule_draft_untouched')),'L3 reassign locks each draft row and checks it again after the lock');
select extensions.ok(((select pg_get_functiondef('private.schedule_generate(date,uuid)'::regprocedure) ~* 'order by created_at for update loop')),'L1 the generator locks each schedule row it reads (FOR UPDATE), like cancel and reassign (the 2-session proof is a manual run, see the report)');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.lives_ok($$select set_config('t.jg1',(select (api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','JobGen1','daily',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null))::text),true)$$,'setup jg1: accepted');
select extensions.lives_ok($$select set_config('t.jg2',(select (api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','JobGen2','daily',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null))::text),true)$$,'setup jg2: accepted');
reset role;
select set_config('t.jg1id',(current_setting('t.jg1', true)::jsonb->>'scheduleId'),true); select set_config('t.jg2id',(current_setting('t.jg2', true)::jsonb->>'scheduleId'),true);
set local session_replication_role = replica;
with o as (delete from hse.inspection_occurrences where schedule_id=current_setting('t.jg1id', true)::uuid and local_date > (now() at time zone 'Africa/Cairo')::date + 10 returning inspection_id) delete from hse.inspections where id in (select inspection_id from o);
with o as (delete from hse.inspection_occurrences where schedule_id=current_setting('t.jg2id', true)::uuid and local_date > (now() at time zone 'Africa/Cairo')::date + 10 returning inspection_id) delete from hse.inspections where id in (select inspection_id from o);
set local session_replication_role = origin;
select extensions.is(((select count(*)::int from hse.inspection_occurrences where schedule_id=current_setting('t.jg1id', true)::uuid)),10,'W0 positive control: the trimmed schedule has 10 occurrences before the job runs');
reset role; select set_config('request.jwt.claim.sub','',true); set local role service_role;
select extensions.lives_ok($$select set_config('t.wj1',(select (api.schedule_generate_run(current_setting('t.jg1id', true)::uuid))::text),true)$$,'setup wj1: accepted');
select extensions.is((((current_setting('t.wj1', true))::jsonb->>'created')::int),20,'W1 the job, as service_role with NO JWT user, makes the 20 missing drafts');
reset role;
select extensions.is(((select count(*)::int from hse.inspection_occurrences where schedule_id=current_setting('t.jg1id', true)::uuid and inspection_id is not null)),30,'W1b the schedule has 30 occurrences, each with its draft');
select extensions.is(((select count(*)::int from hse.inspections i join hse.inspection_occurrences o on o.inspection_id=i.id where o.schedule_id=current_setting('t.jg1id', true)::uuid and i.inspector_membership_id='92000000-0000-0000-0000-0000000000a9' and i.status='draft')),30,'W1c every generated draft belongs to the schedule inspector');
select extensions.is(((coalesce(current_setting('request.jwt.claim.sub', true), ''))),'','W1d no JWT user is left set after the job (the caller value was empty)');
select extensions.is(((select count(*)::int from audit.events where action_key='hse.schedule.generated' and record_id=current_setting('t.jg1id', true)::uuid and (summary->>'created')::int=20 and summary->>'source'='job' and actor_user_id='5e57e000-0000-4000-8000-000000000001'::uuid)),1,'W2 the job run writes one audit event for the schedule with the number created, attributed to the system identity rather than anonymous');
select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d2',true); set local role service_role;
select extensions.lives_ok($$select set_config('t.wj2',(select (api.schedule_generate_run(current_setting('t.jg2id', true)::uuid))::text),true)$$,'setup wj2: accepted');
reset role;
select extensions.is(((select count(*)::int from hse.inspection_occurrences where schedule_id=current_setting('t.jg2id', true)::uuid and inspection_id is not null)),30,'W3 the job also works when a JWT user is set (30 occurrences)');
select extensions.is(((current_setting('request.jwt.claim.sub', true))),'00000000-0000-0000-0000-0000000009d2','W3b the caller JWT user is put back after the generator set the inspector');
select extensions.is(((select count(*)::int from audit.events where action_key='hse.schedule.generated' and record_id=current_setting('t.jg2id', true)::uuid)),0,'W3c a call made with a user writes no job event');
select extensions.is(((select count(*)::int from hse.inspection_occurrences where schedule_id=current_setting('t.jg1id', true)::uuid and inspection_id is not null)),30,'W4 a second run makes nothing new (still 30)');
reset role; select set_config('request.jwt.claim.sub','',true); set local role service_role;
select extensions.lives_ok($$select set_config('t.wj3',(select (api.schedule_generate_run(current_setting('t.jg1id', true)::uuid))::text),true)$$,'setup wj3: accepted');
select extensions.is((((current_setting('t.wj3', true))::jsonb->>'created')::int),0,'W4b the second run reports 0 created');
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select extensions.throws_ok($$ select api.schedule_generate_run(current_setting('t.jg1id', true)::uuid) $$,'42501','permission denied for function schedule_generate_run','W5 an authenticated user cannot call the job entry point');
reset role;
set local role anon;
select extensions.throws_ok($$ select api.schedule_generate_run(current_setting('t.jg1id', true)::uuid) $$,'42501','permission denied for function schedule_generate_run','W5b anon cannot call it either');
reset role;
reset role; select set_config('request.jwt.claim.sub','00000000-0000-0000-0000-0000000009d1',true); set local role authenticated;
select set_config('request.jwt.claim.sub','',true), set_config('request.jwt.claims','{"sub":"00000000-0000-0000-0000-0000000009d1"}',true);
select extensions.lives_ok($$select set_config('t.xj',(select (api.schedule_create('9a000000-0000-0000-0000-00000000000a','93000000-0000-0000-0000-0000000000a1','94000000-0000-0000-0000-0000000000a1','JsonOnly','daily',1,(now() at time zone 'Africa/Cairo')::date + 1,null,'Africa/Cairo',2,'92000000-0000-0000-0000-0000000000a9',null))::text),true)$$,'setup xj: accepted');
reset role;
select set_config('request.jwt.claims','',true);
select set_config('t.xjid',(current_setting('t.xj', true)::jsonb->>'scheduleId'),true);
select extensions.ok(((select count(*) from hse.inspection_occurrences where schedule_id=current_setting('t.xjid', true)::uuid and inspection_id is not null) > 0),'X1 positive control: the call with a user given only in the claims JSON made drafts');
select extensions.is(((select count(*)::int from audit.events where action_key='hse.schedule.generated' and record_id=current_setting('t.xjid', true)::uuid)),0,'X2 that call writes no job event (a user in the claims JSON is not a job)');
select extensions.is(((select count(*)::int from pg_proc p, aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a where p.oid in ('private.schedule_generate(date,uuid)'::regprocedure,'api.schedule_generate_run(uuid)'::regprocedure) and a.privilege_type='EXECUTE' and (a.grantee=0 or a.grantee in (select oid from pg_roles where rolname in ('anon','authenticated'))))),0,'X3 neither the generator nor the wrapper is executable by public, anon or authenticated (ACL)');
select extensions.ok(((select count(*) from pg_proc p, aclexplode(p.proacl) a where p.oid='api.schedule_generate_run(uuid)'::regprocedure and a.privilege_type='EXECUTE' and a.grantee=(select oid from pg_roles where rolname='service_role')) = 1),'X4 positive control: service_role has EXECUTE on the wrapper in the ACL');
reset role;
-- BEGIN EMBEDDED 069 ROLLBACK
-- Rollback of 069. Drops the schedule views, functions and tables. Data loss: all schedules and occurrences (generated draft inspections stay).
drop view if exists api.v_occurrences;
drop view if exists api.v_schedules;
drop function if exists api.schedule_upgrade(uuid, integer);
drop function if exists api.schedule_reassign(uuid, integer, uuid);
drop function if exists api.schedule_cancel(uuid, integer, text);
drop function if exists api.schedule_create(uuid, uuid, uuid, text, text, integer, date, date, text, integer, uuid, uuid);
drop function if exists api.schedule_generate_run(uuid);
drop function if exists private.schedule_generate(date, uuid);
drop function if exists private.schedule_draft_untouched(uuid, uuid);
drop function if exists private.schedule_dates(text, integer, date, date, date, date);
drop function if exists private.schedule_reason_ok(text);
drop table if exists hse.inspection_occurrences;
drop table if exists hse.inspection_schedules;
-- END EMBEDDED 069 ROLLBACK
select extensions.is(((to_regclass('hse.inspection_schedules') is null and to_regclass('hse.inspection_occurrences') is null and to_regprocedure('api.schedule_create(uuid,uuid,uuid,text,text,integer,date,date,text,integer,uuid,uuid)') is null and to_regprocedure('private.schedule_generate(date)') is null)),true,'Z1 rollback drops the tables and functions');
select * from extensions.finish();
rollback;

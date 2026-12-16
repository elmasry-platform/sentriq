-- 074 backfill (DRAFT): rows cancelled by the old 069 cancel get the SCHEDULE's cancelled_at; created_at only when the schedule row is missing.
-- Embeds the rollback and the migration (copies of the files, no embed-check script exists for 074). Runs on a DB with 058..074 applied. Rolled back at the end.
begin;
select extensions.plan(6);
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

set local session_replication_role = replica;
insert into hse.inspection_schedules(id,tenant_id,site_id,template_id,form_version_id,title,frequency,interval_count,start_date,timezone,inspector_membership_id,created_by,status,cancelled_at,created_at)
select 'a1000000-0000-0000-0000-000000000001',g,g,g,g,'t','daily',1,current_date,'UTC',g,g,'cancelled','2026-11-01 10:00+00','2026-10-01 10:00+00' from (select gen_random_uuid() g) x;
insert into hse.inspection_occurrences(id,tenant_id,schedule_id,local_date,due_date,due_at,cancelled,created_at) select 'b1000000-0000-0000-0000-000000000001',tenant_id,id,current_date,current_date,now(),true,'2026-10-02 10:00+00' from hse.inspection_schedules;
insert into hse.inspection_occurrences(id,tenant_id,schedule_id,local_date,due_date,due_at,cancelled,created_at) values ('b1000000-0000-0000-0000-000000000002','a1000000-0000-0000-0000-0000000000ff',gen_random_uuid(),current_date,current_date,now(),true,'2026-10-03 10:00+00');
insert into hse.inspection_occurrences(id,tenant_id,schedule_id,local_date,due_date,due_at,cancelled,created_at) select 'b1000000-0000-0000-0000-000000000003',tenant_id,id,current_date+1,current_date+1,now(),false,'2026-10-04 10:00+00' from hse.inspection_schedules;
select extensions.is((select count(*)::int from information_schema.columns where table_schema='hse' and table_name='inspection_occurrences' and column_name in ('cancel_reason','cancelled_at')), 0, 'B0 before 074 the two columns are absent (rolled back)');
-- 074 (DRAFT, DE, design A). Rework of 069 cancel per Mohamed 6c: cancelling a schedule no longer deletes drafts. Strictly untouched future drafts are marked
-- Cancelled on their occurrence with reason and date; started inspections are not touched. New yearly schedules are refused (the table check still allows yearly).
-- Adds two columns to hse.inspection_occurrences (cancel_reason, cancelled_at), replaces api.schedule_create and api.schedule_cancel, hides cancelled drafts from api.v_inspections,
-- adds cancelReason and cancelledAt at the end of api.v_occurrences, adds a guard on saving, finding and evidence insert for a cancelled inspection.
-- Needs 069 (and 062, 068). No iam change. Rollback: 202611250074_hse_cancel_not_delete.rollback.sql (drops the two columns: reasons and dates of cancelled occurrences are lost; copy them out first).
alter table hse.inspection_occurrences add column if not exists cancel_reason text, add column if not exists cancelled_at timestamptz;
alter table hse.inspection_occurrences drop constraint if exists inspection_occurrences_cancel_dated;
-- rows cancelled by the old 069 cancel have no date: use the date the schedule was cancelled; the creation date only as a last resort (the constraint needs a value and the repo contract refuses NOT VALID)
update hse.inspection_occurrences o set cancelled_at = coalesce((select s.cancelled_at from hse.inspection_schedules s where s.id = o.schedule_id), o.created_at) where o.cancelled and o.cancelled_at is null;
alter table hse.inspection_occurrences add constraint inspection_occurrences_cancel_dated check (cancelled = (cancelled_at is not null));

create or replace function api.schedule_create(p_tenant_id uuid, p_site_id uuid, p_template_id uuid, p_title text, p_frequency text, p_interval integer,
  p_start_date date, p_end_date date, p_timezone text, p_due_after_days integer, p_inspector_membership_id uuid, p_reviewer_membership_id uuid default null) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare t hse.form_templates; v hse.form_versions; s hse.inspection_schedules; v_n integer;
begin
  if auth.uid() is null or not private.can_manage_tenant(p_tenant_id) then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  if p_timezone is null or (p_timezone not like '%/%' and p_timezone <> 'UTC') or not exists (select 1 from pg_catalog.pg_timezone_names n where n.name = p_timezone) then
    raise exception 'schedule_timezone_invalid' using errcode = '22023'; end if;
  if p_frequency is null or p_frequency not in ('daily', 'weekly', 'monthly', 'yearly') then raise exception 'schedule_frequency_invalid' using errcode = '22023'; end if;
  if p_frequency = 'yearly' then raise exception 'schedule_frequency_not_allowed' using errcode = '22023'; end if;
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
  -- 074: nothing is deleted. A future occurrence whose draft is strictly untouched is marked cancelled with the reason and the date. The draft row stays but is blocked
  -- (guard below) and hidden from the inspector list. A draft that was touched is left as it is. Lock order as in 069: schedule, occurrence, inspection.
  for r in select o.id, o.inspection_id from hse.inspection_occurrences o
            where o.schedule_id = s.id and not o.cancelled and o.inspection_id is not null and o.local_date >= v_today order by o.local_date for update of o loop
    perform 1 from hse.inspections i where i.id = r.inspection_id for update;
    if found and private.schedule_draft_untouched(s.tenant_id, r.inspection_id) then
      update hse.inspection_occurrences set cancelled = true, cancel_reason = btrim(p_reason), cancelled_at = now() where id = r.id;
      v_n := v_n + 1;
    end if;
  end loop;
  update hse.inspection_schedules set status = 'cancelled', cancel_reason = btrim(p_reason), cancelled_at = now(), cancelled_by = auth.uid(), revision = revision + 1, updated_at = now() where id = s.id;
  insert into audit.events(tenant_id, actor_user_id, action_key, record_type, record_id, summary)
  values (s.tenant_id, auth.uid(), 'hse.schedule.cancel', 'hse.inspection_schedules', s.id, jsonb_build_object('reason', btrim(p_reason), 'cancelledDrafts', v_n));
  return jsonb_build_object('scheduleId', s.id, 'revision', s.revision + 1, 'cancelledDrafts', v_n);
end $f$;

-- Guard: an inspection whose occurrence is cancelled cannot be saved, no finding and no evidence can be added.
create or replace function private.guard_cancelled_occurrence() returns trigger language plpgsql security definer set search_path = '' as $f$
declare v_id uuid;
begin
  -- to_jsonb(new) so one function reads the three tables without naming a column the table lacks (evidence links an inspection by inspection_id or by linked_record_id).
  v_id := (case tg_table_name
    when 'inspections' then to_jsonb(new)->>'id'
    when 'findings' then to_jsonb(new)->>'inspection_id'
    else coalesce(to_jsonb(new)->>'inspection_id', case when to_jsonb(new)->>'linked_record_type' = 'inspection' then to_jsonb(new)->>'linked_record_id' end) end)::uuid;
  if v_id is not null and exists (select 1 from hse.inspection_occurrences o where o.inspection_id = v_id and o.cancelled) then
    raise exception 'inspection_cancelled' using errcode = '23514';
  end if;
  return new;
end $f$;
revoke all on function private.guard_cancelled_occurrence() from public, anon, authenticated, service_role;
drop trigger if exists a0_cancelled_guard on hse.inspections;
create trigger a0_cancelled_guard before update on hse.inspections for each row execute function private.guard_cancelled_occurrence();
drop trigger if exists a0_cancelled_guard on hse.findings;
create trigger a0_cancelled_guard before insert on hse.findings for each row execute function private.guard_cancelled_occurrence();
drop trigger if exists a0_cancelled_guard on hse.evidence_files;
create trigger a0_cancelled_guard before insert on hse.evidence_files for each row execute function private.guard_cancelled_occurrence();

drop view if exists api.v_inspections;
create view api.v_inspections with (security_invoker = true) as
  select i.id, i.tenant_id as "workspaceId", i.site_id as "siteId", i.template_id as "templateId",
         v.version as "templateVersion", i.title, m.user_id as "inspectorId", i.inspector_membership_id as "inspectorMembershipId",
         i.status, i.current_stage as "currentStage", i.answers, i.revision,
         i.created_at as "createdAt", i.submitted_at as "submittedAt", i.updated_at as "updatedAt"
  from hse.inspections i join hse.form_versions v on v.tenant_id = i.tenant_id and v.id = i.form_version_id
  left join iam.memberships m on m.tenant_id = i.tenant_id and m.id = i.inspector_membership_id
  where not exists (select 1 from hse.inspection_occurrences o where o.inspection_id = i.id and o.cancelled);
create or replace view api.v_occurrences with (security_invoker = true) as
  select o.id, o.tenant_id as "workspaceId", o.schedule_id as "scheduleId", o.local_date as "localDate", o.due_date as "dueDate", o.due_at as "dueAt",
         o.inspection_id as "inspectionId", i.status as "inspectionStatus", o.cancelled,
         (not o.cancelled and o.due_at < now() and i.status in ('draft', 'returned')) as overdue,
         o.cancel_reason as "cancelReason", o.cancelled_at as "cancelledAt"
  from hse.inspection_occurrences o left join hse.inspections i on i.id = o.inspection_id;

set local session_replication_role = origin;
select extensions.is((select cancelled_at from hse.inspection_occurrences where id='b1000000-0000-0000-0000-000000000001'), '2026-11-01 10:00+00'::timestamptz, 'B1 cancelled row takes the schedule cancelled_at (not created_at 10-02)');
select extensions.is((select cancelled_at from hse.inspection_occurrences where id='b1000000-0000-0000-0000-000000000002'), '2026-10-03 10:00+00'::timestamptz, 'B2 last resort: no schedule row, falls back to created_at');
select extensions.is((select cancelled_at from hse.inspection_occurrences where id='b1000000-0000-0000-0000-000000000003'), null::timestamptz, 'B3 a not-cancelled row gets no date');
select extensions.is((select count(*)::int from hse.inspection_occurrences where cancelled and cancelled_at is null), 0, 'B4 no cancelled row without a date');
select extensions.throws_ok($t$update hse.inspection_occurrences set cancelled_at = null where id='b1000000-0000-0000-0000-000000000001'$t$, '23514', null, 'B5 the dated constraint is validated and active');
select * from extensions.finish();
rollback;

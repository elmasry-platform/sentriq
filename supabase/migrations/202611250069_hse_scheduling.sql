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

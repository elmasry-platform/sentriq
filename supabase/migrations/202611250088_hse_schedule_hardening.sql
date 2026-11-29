-- 088 (DRAFT, not applied): scheduling hardening after Reviewer REVIEW 505. Needs 069 and 074 applied. No iam change, no new permission key.
-- 1) Date bounds. Table CHECKs: start_date between 2000-01-01 and 2100-12-31, end_date at most start_date + 7300 days. api.schedule_create: start at most 730 days ahead,
--    end at most 7300 days after the start (new errors schedule_start_too_far, schedule_end_too_far, SQLSTATE 22023). private.schedule_dates returns no rows for a start outside the table
--    range instead of raising "date out of range".
-- 2) private.schedule_generate runs each schedule in its own sub-transaction. A schedule that fails is skipped, its partial rows are rolled back, and one audit event
--    hse.schedule.generate_failed (sqlstate only) is written per schedule per day. The returned count only counts kept drafts.
-- 3) cancel, reassign, upgrade: the manage right is checked on a plain select, then the row is locked (same pattern as 062 reassign is NOT changed here).
-- 4) The time zone check reads a snapshot table private.schedule_timezones (filled from pg_timezone_names with a slash or UTC, at migration time) instead of calling pg_timezone_names on every create.
-- All other text is the live text (create and cancel = 074; dates, generate, reassign, upgrade = 069). Same signatures and grants.
-- ADD CONSTRAINT fails (and the migration stops) if an existing schedule row is outside the new bounds; nothing is changed in that case (one transaction).

create table if not exists private.schedule_timezones (name text primary key);
insert into private.schedule_timezones(name) select n.name from pg_catalog.pg_timezone_names n where n.name like '%/%' or n.name = 'UTC' on conflict do nothing;
do $z$ begin if (select count(*) from private.schedule_timezones) <= 100 then raise exception 'schedule_timezones not filled: % rows', (select count(*) from private.schedule_timezones) using errcode = '55000'; end if; end $z$;
revoke all on private.schedule_timezones from public, anon, authenticated, service_role;

alter table hse.inspection_schedules drop constraint if exists inspection_schedules_start_range, drop constraint if exists inspection_schedules_end_range;
alter table hse.inspection_schedules add constraint inspection_schedules_start_range check (start_date between date '2000-01-01' and date '2100-12-31'),
  add constraint inspection_schedules_end_range check (end_date is null or end_date <= start_date + 7300);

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
    from generate_series(0, case when p_start between date '2000-01-01' and date '2100-12-31' then 4000 else -1 end) k) x
  where d >= greatest(p_from, p_start) and d <= p_until and (p_end is null or d <= p_end) order by d $f$;

create or replace function private.schedule_generate(p_until date default null, p_schedule_id uuid default null) returns integer
language plpgsql security definer set search_path = '' as $f$
declare s hse.inspection_schedules; t hse.form_templates; d date; v_today date; v_occ uuid; v_ins uuid; v_n integer := 0; v_k integer; v_due date; v_why text; v_sub text := current_setting('request.jwt.claim.sub', true); v_uid uuid := auth.uid(); v_err text;
begin
  for s in select * from hse.inspection_schedules where status = 'active' and (p_schedule_id is null or id = p_schedule_id) order by created_at for update loop
    -- 088: one schedule per sub-transaction. A schedule that fails is skipped (its partial rows are rolled back) and recorded once a day; the others still run.
    begin
    v_k := 0;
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
      v_k := v_k + 1; v_occ := null;
    end loop;
    v_n := v_n + v_k;
    -- one audit event per schedule and run when a job made drafts. A job is a call where auth.uid() is null (read once at the start; it also sees a user given only in the claims JSON).
    if v_k > 0 and v_uid is null then
      insert into audit.events(tenant_id, actor_user_id, action_key, record_type, record_id, summary)
      values (s.tenant_id, null, 'hse.schedule.generated', 'hse.inspection_schedules', s.id, jsonb_build_object('created', v_k, 'source', 'job'));
    end if;
    exception when others then
      v_err := sqlstate;
      perform set_config('request.jwt.claim.sub', coalesce(v_sub, ''), true);
      if not exists (select 1 from audit.events a where a.tenant_id = s.tenant_id and a.action_key = 'hse.schedule.generate_failed' and a.record_id = s.id and a.created_at > now() - interval '1 day') then
        insert into audit.events(tenant_id, actor_user_id, action_key, record_type, record_id, summary)
        values (s.tenant_id, null, 'hse.schedule.generate_failed', 'hse.inspection_schedules', s.id, jsonb_build_object('sqlstate', v_err));
      end if;
    end;
  end loop;
  return v_n;
end $f$;

create or replace function api.schedule_create(p_tenant_id uuid, p_site_id uuid, p_template_id uuid, p_title text, p_frequency text, p_interval integer,
  p_start_date date, p_end_date date, p_timezone text, p_due_after_days integer, p_inspector_membership_id uuid, p_reviewer_membership_id uuid default null) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare t hse.form_templates; v hse.form_versions; s hse.inspection_schedules; v_n integer;
begin
  if auth.uid() is null or not private.can_manage_tenant(p_tenant_id) then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  if p_timezone is null or (p_timezone not like '%/%' and p_timezone <> 'UTC') or not exists (select 1 from private.schedule_timezones z where z.name = p_timezone) then
    raise exception 'schedule_timezone_invalid' using errcode = '22023'; end if;
  if p_frequency is null or p_frequency not in ('daily', 'weekly', 'monthly', 'yearly') then raise exception 'schedule_frequency_invalid' using errcode = '22023'; end if;
  if p_frequency = 'yearly' then raise exception 'schedule_frequency_not_allowed' using errcode = '22023'; end if;
  if p_interval is null or p_interval not between 1 and 52 then raise exception 'schedule_interval_invalid' using errcode = '22023'; end if;
  if p_due_after_days is null or p_due_after_days not between 0 and 365 then raise exception 'schedule_due_days_invalid' using errcode = '22023'; end if;
  if p_title is null or char_length(btrim(p_title)) not between 1 and 200 then raise exception 'schedule_title_invalid' using errcode = '22023'; end if;
  if p_start_date is null or p_start_date < (now() at time zone p_timezone)::date then raise exception 'schedule_start_in_past' using errcode = '22023'; end if;
  if p_end_date is not null and p_end_date < p_start_date then raise exception 'schedule_end_before_start' using errcode = '22023'; end if;
  -- 088: the start is at most 2 years ahead, the end at most 20 years after the start
  if p_start_date > (now() at time zone p_timezone)::date + 730 then raise exception 'schedule_start_too_far' using errcode = '22023'; end if;
  if p_end_date is not null and p_end_date > p_start_date + 7300 then raise exception 'schedule_end_too_far' using errcode = '22023'; end if;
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
  -- 088: check the manage right on a plain read first, then take the row lock (a caller without the right never waits on the lock)
  select * into s from hse.inspection_schedules where id = p_id;
  if s.id is null or auth.uid() is null or not private.can_manage_tenant(s.tenant_id) then raise exception 'schedule_not_found' using errcode = '22023'; end if;
  select * into s from hse.inspection_schedules where id = p_id for update;
  if s.id is null then raise exception 'schedule_not_found' using errcode = '22023'; end if;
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

create or replace function api.schedule_reassign(p_id uuid, p_expected_revision integer, p_membership_id uuid) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare s hse.inspection_schedules; r record; v_today date; v_n integer := 0;
begin
  -- 088: check the manage right on a plain read first, then take the row lock (a caller without the right never waits on the lock)
  select * into s from hse.inspection_schedules where id = p_id;
  if s.id is null or auth.uid() is null or not private.can_manage_tenant(s.tenant_id) then raise exception 'schedule_not_found' using errcode = '22023'; end if;
  select * into s from hse.inspection_schedules where id = p_id for update;
  if s.id is null then raise exception 'schedule_not_found' using errcode = '22023'; end if;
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

create or replace function api.schedule_upgrade(p_id uuid, p_expected_revision integer) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare s hse.inspection_schedules; t hse.form_templates; v hse.form_versions;
begin
  -- 088: check the manage right on a plain read first, then take the row lock (a caller without the right never waits on the lock)
  select * into s from hse.inspection_schedules where id = p_id;
  if s.id is null or auth.uid() is null or not private.can_manage_tenant(s.tenant_id) then raise exception 'schedule_not_found' using errcode = '22023'; end if;
  select * into s from hse.inspection_schedules where id = p_id for update;
  if s.id is null then raise exception 'schedule_not_found' using errcode = '22023'; end if;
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

revoke all on function private.schedule_generate(date, uuid) from public, anon, authenticated;
grant execute on function private.schedule_generate(date, uuid) to service_role;
revoke all on function api.schedule_create(uuid, uuid, uuid, text, text, integer, date, date, text, integer, uuid, uuid) from public, anon, service_role;
grant execute on function api.schedule_create(uuid, uuid, uuid, text, text, integer, date, date, text, integer, uuid, uuid) to authenticated;
revoke all on function api.schedule_cancel(uuid, integer, text) from public, anon, service_role;
grant execute on function api.schedule_cancel(uuid, integer, text) to authenticated;
revoke all on function api.schedule_reassign(uuid, integer, uuid) from public, anon, service_role;
grant execute on function api.schedule_reassign(uuid, integer, uuid) to authenticated;
revoke all on function api.schedule_upgrade(uuid, integer) from public, anon, service_role;
grant execute on function api.schedule_upgrade(uuid, integer) to authenticated;

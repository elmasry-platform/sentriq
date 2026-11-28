-- 078 (HSE M04, DRAFT, DE): review stage clock, overdue flag and company SLA policy.
-- What it adds: (1) hse.inspection_review_stages, one row per review stage entry with entered_at, due_at, completed_at, decision.
-- (2) hse.review_sla_policies, one row per company and stage, hours 1..720; no row means 24 hours. (3) a separate trigger on hse.inspections that opens and closes
-- stage rows when status or current_stage moves. It does not change private.inspection_history_write. (4) api.review_sla_policy_set (company superadmin of that
-- company only) and api.review_sla_effective. (5) two columns appended to api.v_review_queue and a new view api.v_review_stages. (6) a one-time row for each inspection
-- that is in review when this runs: entered_at = now() (activation), due_at = activation + the stage hours, source = 'activation'.
-- Rules: the clock is calendar hours (timestamptz plus hours, not days), server time. A new row and a new clock on every stage entry. Earlier rows stay as history.
-- A return that flags questions comes back to its stage as a new row; a change outside flagged questions restarts at stage 1 (the stage move opens that row).
-- Runbook: the rollback DROPS both tables (stage rows and SLA policies are lost). Copy them out first (select from hse.inspection_review_stages and hse.review_sla_policies) if they must be kept.
-- No new permission key. No role or role_permissions change. Rollback: 202611250078_hse_review_overdue_sla.rollback.sql.
-- Needs 076 (the stage rules) and 081 (api.v_review_queue keeps its 081 columns and gets two more).

create table if not exists hse.review_sla_policies (
  tenant_id uuid not null references core.tenants(id) on delete cascade,
  stage text not null check (stage in ('reviewer_1', 'reviewer_2', 'final_reviewer')),
  hours integer not null check (hours between 1 and 720),
  updated_by uuid,
  updated_at timestamptz not null default now(),
  primary key (tenant_id, stage)
);
alter table hse.review_sla_policies enable row level security;
alter table hse.review_sla_policies force row level security;

create table if not exists hse.inspection_review_stages (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references core.tenants(id),
  inspection_id uuid not null references hse.inspections(id),
  attempt integer not null check (attempt >= 1),
  stage text not null check (stage in ('reviewer_1', 'reviewer_2', 'final_reviewer')),
  entered_at timestamptz not null default now(),
  sla_hours integer not null check (sla_hours between 1 and 720),
  due_at timestamptz not null,
  completed_at timestamptz,
  decision text check (decision in ('approved', 'returned', 'closed')),
  source text not null default 'entry' check (source in ('entry', 'activation')),
  due_reason text,
  unique (inspection_id, attempt, stage),
  check ((completed_at is null) = (decision is null))
);
create index if not exists review_stages_open_due_idx on hse.inspection_review_stages (tenant_id, due_at) where completed_at is null;
create unique index if not exists review_stages_one_open_idx on hse.inspection_review_stages (inspection_id) where completed_at is null;
alter table hse.inspection_review_stages enable row level security;
alter table hse.inspection_review_stages force row level security;

create or replace function private.review_sla_member(p_tenant_id uuid) returns boolean
language sql stable security definer set search_path = '' as $f$
  select exists (select 1 from iam.memberships m where m.tenant_id = p_tenant_id and m.user_id = auth.uid() and m.status = 'active')
$f$;
revoke all on function private.review_sla_member(uuid) from public, anon;
grant execute on function private.review_sla_member(uuid) to authenticated;

drop policy if exists review_sla_read on hse.review_sla_policies;
create policy review_sla_read on hse.review_sla_policies for select to authenticated using (private.review_sla_member(tenant_id));
drop policy if exists review_stages_read on hse.inspection_review_stages;
create policy review_stages_read on hse.inspection_review_stages for select to authenticated
  using (exists (select 1 from hse.inspections i where i.id = inspection_review_stages.inspection_id and i.tenant_id = inspection_review_stages.tenant_id));
-- The writer functions run as the table owner. FORCE RLS applies to the owner, so the owner gets its own policy (whoever owns the table when it is evaluated).
drop policy if exists review_sla_owner on hse.review_sla_policies;
create policy review_sla_owner on hse.review_sla_policies for all to public
  using (current_user = (select pg_get_userbyid(c.relowner) from pg_class c where c.oid = 'hse.review_sla_policies'::regclass))
  with check (current_user = (select pg_get_userbyid(c.relowner) from pg_class c where c.oid = 'hse.review_sla_policies'::regclass));
drop policy if exists review_stages_owner on hse.inspection_review_stages;
create policy review_stages_owner on hse.inspection_review_stages for all to public
  using (current_user = (select pg_get_userbyid(c.relowner) from pg_class c where c.oid = 'hse.inspection_review_stages'::regclass))
  with check (current_user = (select pg_get_userbyid(c.relowner) from pg_class c where c.oid = 'hse.inspection_review_stages'::regclass));
revoke all on hse.review_sla_policies, hse.inspection_review_stages from public, anon, authenticated, service_role;
grant select on hse.review_sla_policies, hse.inspection_review_stages to authenticated;

create or replace function private.review_sla_hours(p_tenant_id uuid, p_stage text) returns integer
language sql stable security definer set search_path = '' as $f$
  select coalesce((select p.hours from hse.review_sla_policies p where p.tenant_id = p_tenant_id and p.stage = p_stage), 24)
$f$;
revoke all on function private.review_sla_hours(uuid, text) from public, anon, authenticated;

create or replace function private.review_due_at(p_from timestamptz, p_hours integer) returns timestamptz
language sql immutable set search_path = '' as $f$
  select p_from + make_interval(hours => p_hours)
$f$;
revoke all on function private.review_due_at(timestamptz, integer) from public, anon, authenticated;

create or replace function private.guard_review_stage_write() returns trigger language plpgsql set search_path = '' as $f$
begin
  if tg_op = 'DELETE' or tg_op = 'TRUNCATE' then
    raise exception 'review_stage_rows_are_history' using errcode = '23514';
  end if;
  if old.completed_at is not null
     or new.completed_at is null
     or (new.id, new.tenant_id, new.inspection_id, new.attempt, new.stage, new.entered_at, new.sla_hours, new.due_at, new.source, new.due_reason)
        is distinct from (old.id, old.tenant_id, old.inspection_id, old.attempt, old.stage, old.entered_at, old.sla_hours, old.due_at, old.source, old.due_reason) then
    raise exception 'review_stage_rows_are_history' using errcode = '23514';
  end if;
  return new;
end $f$;
revoke all on function private.guard_review_stage_write() from public, anon, authenticated;
drop trigger if exists review_stage_guard_row on hse.inspection_review_stages;
create trigger review_stage_guard_row before update or delete on hse.inspection_review_stages for each row execute function private.guard_review_stage_write();
drop trigger if exists review_stage_guard_truncate on hse.inspection_review_stages;
create trigger review_stage_guard_truncate before truncate on hse.inspection_review_stages for each statement execute function private.guard_review_stage_write();

create or replace function private.review_stage_track() returns trigger
language plpgsql security definer set search_path = '' as $f$
declare v_attempt integer; v_hours integer; v_left boolean; v_moved boolean; v_rank_old integer; v_rank_new integer; v_decision text;
begin
  v_rank_old := array_position(array['reviewer_1', 'reviewer_2', 'final_reviewer'], old.current_stage);
  v_rank_new := array_position(array['reviewer_1', 'reviewer_2', 'final_reviewer'], new.current_stage);
  v_left := new.status not in ('submitted', 'in_review') or new.current_stage is null;
  v_moved := new.current_stage is distinct from old.current_stage or (old.status in ('draft', 'returned') and new.status = 'submitted');
  if not v_left and not v_moved then
    return null; -- status moved inside review at the same stage: the clock keeps running
  end if;
  if (old.status, old.current_stage) is not distinct from (new.status, new.current_stage) then
    return null;
  end if;
  v_decision := case
    when new.status = 'returned' then 'returned'
    when new.status = 'approved' then 'approved'
    when not v_left and v_rank_old is not null and v_rank_new > v_rank_old then 'approved'
    else 'closed' end;
  update hse.inspection_review_stages s set completed_at = now(), decision = v_decision where s.inspection_id = new.id and s.completed_at is null;
  if not v_left then
    select coalesce(max(s.attempt), 0) into v_attempt from hse.inspection_review_stages s where s.inspection_id = new.id;
    if v_attempt = 0 or old.status in ('draft', 'returned') or (v_rank_old is not null and v_rank_new <= v_rank_old) then
      v_attempt := v_attempt + 1;
    end if;
    v_hours := private.review_sla_hours(new.tenant_id, new.current_stage);
    insert into hse.inspection_review_stages(tenant_id, inspection_id, attempt, stage, entered_at, sla_hours, due_at)
    values (new.tenant_id, new.id, v_attempt, new.current_stage, now(), v_hours, private.review_due_at(now(), v_hours));
  end if;
  return null;
end $f$;
revoke all on function private.review_stage_track() from public, anon, authenticated;
drop trigger if exists inspection_review_stage_track_078 on hse.inspections;
create trigger inspection_review_stage_track_078 after update of status, current_stage on hse.inspections for each row execute function private.review_stage_track();

-- in-flight inspections: the clock starts at activation
-- backfill begin
insert into hse.inspection_review_stages(tenant_id, inspection_id, attempt, stage, entered_at, sla_hours, due_at, source, due_reason)
select i.tenant_id, i.id,
       greatest(1, (select count(*)::int from hse.inspection_history h where h.inspection_id = i.id and h.event in ('submitted', 'resubmitted'))),
       i.current_stage, now(), private.review_sla_hours(i.tenant_id, i.current_stage),
       private.review_due_at(now(), private.review_sla_hours(i.tenant_id, i.current_stage)),
       'activation', 'in review when the stage clock was activated: due = activation time + stage hours'
  from hse.inspections i
 where i.status in ('submitted', 'in_review') and i.current_stage is not null
   and not exists (select 1 from hse.inspection_review_stages s where s.inspection_id = i.id and s.completed_at is null);
-- backfill end

create or replace function api.review_sla_policy_set(p_tenant_id uuid, p_stage text, p_hours integer) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare v_old integer;
begin
  if auth.uid() is null or not private.is_company_superadmin_of(p_tenant_id) then
    raise exception 'sla_policy_not_permitted' using errcode = '42501';
  end if;
  if p_stage is null or p_stage not in ('reviewer_1', 'reviewer_2', 'final_reviewer') then
    raise exception 'sla_stage_invalid' using errcode = '22023';
  end if;
  if p_hours is null or p_hours < 1 or p_hours > 720 then
    raise exception 'sla_hours_invalid' using errcode = '22023';
  end if;
  v_old := private.review_sla_hours(p_tenant_id, p_stage);
  insert into hse.review_sla_policies(tenant_id, stage, hours, updated_by, updated_at) values (p_tenant_id, p_stage, p_hours, auth.uid(), now())
  on conflict (tenant_id, stage) do update set hours = excluded.hours, updated_by = excluded.updated_by, updated_at = excluded.updated_at;
  insert into audit.events(tenant_id, actor_user_id, scope_kind, action_key, record_type, summary)
  values (p_tenant_id, auth.uid(), 'tenant', 'hse.review_sla.changed', 'hse.review_sla_policies', jsonb_build_object('stage', p_stage, 'oldHours', v_old, 'newHours', p_hours));
  return jsonb_build_object('stage', p_stage, 'hours', p_hours, 'previousHours', v_old);
end $f$;
revoke all on function api.review_sla_policy_set(uuid, text, integer) from public, anon, service_role;
grant execute on function api.review_sla_policy_set(uuid, text, integer) to authenticated;

create or replace function api.review_sla_effective(p_tenant_id uuid) returns jsonb
language plpgsql stable security definer set search_path = '' as $f$
begin
  if auth.uid() is null or not private.review_sla_member(p_tenant_id) then
    raise exception 'sla_policy_not_permitted' using errcode = '42501';
  end if;
  return jsonb_build_object('reviewer_1', private.review_sla_hours(p_tenant_id, 'reviewer_1'), 'reviewer_2', private.review_sla_hours(p_tenant_id, 'reviewer_2'),
                            'final_reviewer', private.review_sla_hours(p_tenant_id, 'final_reviewer'));
end $f$;
revoke all on function api.review_sla_effective(uuid) from public, anon, service_role;
grant execute on function api.review_sla_effective(uuid) to authenticated;

create or replace view api.v_review_stages with (security_invoker = true) as
select s.id, s.tenant_id as "workspaceId", s.inspection_id as "inspectionId", s.attempt, s.stage, s.entered_at as "enteredAt", s.sla_hours as "slaHours", s.due_at as "dueAt",
       s.completed_at as "completedAt", s.decision, s.source, s.due_reason as "dueReason",
       (s.completed_at is null and now() > s.due_at) as "overdue"
  from hse.inspection_review_stages s;
grant select on api.v_review_stages to authenticated;

create or replace view api.v_review_queue with (security_invoker = true) as
 SELECT id,
    tenant_id AS "workspaceId",
    site_id AS "siteId",
    template_id AS "templateId",
    private.template_title(tenant_id, template_id) AS "templateTitle",
    title,
    status,
    current_stage AS "currentStage",
    inspector_membership_id AS "inspectorMembershipId",
    revision,
    submitted_at AS "submittedAt",
    (floor((EXTRACT(epoch FROM (now() - submitted_at)) / (3600)::numeric)))::integer AS "waitingHours",
    (private.can_access_hse(tenant_id, 'hse.inspections.review'::text, site_id, false, 'review'::text, id) OR private.can_access_hse(tenant_id, ('hse.inspections.review.'::text || current_stage), site_id, false, 'review'::text, id)) AS "assignedToMe",
    (select s.due_at from hse.inspection_review_stages s where s.inspection_id = i.id and s.completed_at is null) AS "reviewStageDueAt",
    coalesce((select now() > s.due_at from hse.inspection_review_stages s where s.inspection_id = i.id and s.completed_at is null), false) AS "reviewOverdue"
   FROM hse.inspections i
  WHERE (status = ANY (ARRAY['submitted'::text, 'in_review'::text]));
grant select on api.v_review_queue to authenticated;

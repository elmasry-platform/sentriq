-- 202612050004 hse_findings_derivation_and_action_api.
-- Two gaps closed, both inside the model that already exists. No new permission name, no new table,
-- no change to what a form definition means.
--
-- 1) Findings derivation. Until now hse.findings was only ever written by a client that sent a
--    'findings' sync op while the inspection was still a Draft (private.sync_apply_findings), and no
--    code anywhere read the choice-level finding flag, so a flagged answer produced nothing. From
--    here, submitting an inspection derives one hse.findings row per flagged answer, from the
--    authored definition of the form version the inspection is pinned to:
--      - single_select: the chosen choice, when its "finding" flag is true.
--      - multi_select:  every chosen choice whose "finding" flag is true (one row each).
--      - boolean:       the answer that carries the negative meaning, when config.findingOn is true.
--    Title is the question title, description is the chosen label, priority comes from the author's
--    own weight (see private.finding_priority), and site/inspection come from the inspection.
--    The derivation is idempotent per (inspection, question, description), so a resubmit that keeps
--    the same flagged answer does not duplicate a row, and a client-created finding on the same
--    question is left alone.
--    Existing inspections are not touched by the trigger (it only fires on a transition into
--    Submitted); private.derive_inspection_findings can be called for one explicitly.
--
-- 2) Corrective actions API. hse.corrective_actions, its RLS policies, private.guard_action_update,
--    private.record_action_status and api.v_actions all existed with no way to reach them: writes can
--    only go through the api schema, and no api function created or moved an action. This adds three,
--    plus task_assignments sync and assignee-ownership/history-read remediation:
--      api.action_create   - creates an action on a readable finding, syncs iam.task_assignments for
--                            assigned_task owners, and marks the finding action_created when permitted.
--      api.action_update   - checks draft confidentiality & write privilege BEFORE expected-revision
--                            (preventing revision/existence oracle), enforces assignee ownership in
--                            private.guard_action_update, and syncs iam.task_assignments on reassign.
--      api.action_comment  - appends a note to hse.action_updates respecting draft confidentiality and
--                            owner-matching update_assigned.
--    updates_read on hse.action_updates also grants read visibility to hse.actions.manage and
--    hse.actions.close_review (matching api.action_comment).
--
-- Rollback: supabase/rollbacks/202612050004_hse_findings_derivation_and_action_api.rollback.sql

-- ---------------------------------------------------------------------------------------------------
-- 1) Findings derivation
-- ---------------------------------------------------------------------------------------------------

-- The author's own weight decides severity; no new field is introduced.
-- A choice score wins when the choice carries one (the authored forms score a pass 10 and a failure 0,
-- so lower is worse). Otherwise the question's scoring weight is used, and medium is the floor.
create or replace function private.finding_priority(p_question jsonb, p_choice jsonb)
returns text language plpgsql immutable set search_path = '' as $f$
declare v_score text := coalesce(p_choice->>'score', ''); v_weight text := coalesce(p_question->'scoring'->>'weight', '');
begin
  if v_score ~ '^-?[0-9]+(\.[0-9]+)?$' then
    return case when v_score::numeric <= 0 then 'critical'
                when v_score::numeric <= 2 then 'high'
                when v_score::numeric <= 5 then 'medium'
                else 'low' end;
  end if;
  if v_weight ~ '^-?[0-9]+(\.[0-9]+)?$' then
    return case when v_weight::numeric >= 5 then 'high'
                when v_weight::numeric >= 3 then 'medium'
                else 'low' end;
  end if;
  return 'medium';
end $f$;
-- Internal only: called from the derivation below, never by a client.
revoke all on function private.finding_priority(jsonb, jsonb) from public, anon, service_role, authenticated;

-- Inserts one derived finding unless the inspection already carries that finding.
-- Returns 1 when a row was written, 0 when it was already there.
create or replace function private.insert_derived_finding(
  p_tenant_id uuid, p_site_id uuid, p_inspection_id uuid, p_question_id text,
  p_title text, p_description text, p_priority text, p_actor uuid)
returns integer language plpgsql security definer set search_path = '' as $f$
declare v_n integer;
begin
  if exists (select 1 from hse.findings x
              where x.tenant_id = p_tenant_id and x.inspection_id = p_inspection_id
                and x.question_id = p_question_id
                and coalesce(x.description, '') = coalesce(p_description, '')) then
    return 0;
  end if;
  insert into hse.findings(tenant_id, site_id, inspection_id, question_id, title, description, priority, created_by)
  values (p_tenant_id, p_site_id, p_inspection_id, p_question_id,
          left(coalesce(nullif(btrim(p_title), ''), p_question_id), 200),
          left(p_description, 4000),
          case when p_priority in ('low', 'medium', 'high', 'critical') then p_priority else 'medium' end,
          p_actor);
  get diagnostics v_n = row_count;
  return v_n;
end $f$;
-- Internal only: it writes findings without an RLS check of its own, so no client may call it.
revoke all on function private.insert_derived_finding(uuid, uuid, uuid, text, text, text, text, uuid) from public, anon, service_role, authenticated;

-- Derives every finding the inspection's answers carry. Idempotent; returns the number of rows written.
-- p_actor is the user the findings are attributed to (created_by is NOT NULL): the submitter when the
-- trigger calls it, the inspector's own user for an explicit backfill.
create or replace function private.derive_inspection_findings(p_tenant_id uuid, p_inspection_id uuid, p_actor uuid default null)
returns integer language plpgsql security definer set search_path = '' as $f$
declare
  i hse.inspections; v_def jsonb; v_actor uuid; v_made integer := 0;
  a jsonb; q jsonb; c jsonb; v_qid text; v_type text; v_title text; v_choice_id text; v_desc text; v_pri text;
begin
  select * into i from hse.inspections x where x.tenant_id = p_tenant_id and x.id = p_inspection_id;
  if i.id is null then return 0; end if;

  select v.snapshot->'definition' into v_def
    from hse.form_versions v where v.tenant_id = p_tenant_id and v.id = i.form_version_id;
  if v_def is null or jsonb_typeof(v_def->'questions') is distinct from 'array' then return 0; end if;

  v_actor := coalesce(p_actor,
    (select m.user_id from iam.memberships m where m.tenant_id = p_tenant_id and m.id = i.inspector_membership_id),
    auth.uid());
  if v_actor is null then return 0; end if;

  for a in select * from jsonb_array_elements(coalesce(i.answers, '[]'::jsonb)) loop
    v_qid := a->>'questionId';
    if v_qid is null then continue; end if;
    select qq into q from jsonb_array_elements(v_def->'questions') qq where qq->>'id' = v_qid limit 1;
    if q is null then continue; end if;
    v_type := q->>'type';
    v_title := coalesce(nullif(q->'title'->>'en', ''), nullif(q->'title'->>'ar', ''), v_qid);

    if v_type = 'single_select' then
      v_choice_id := a->'value' #>> '{}';
      select cc into c from jsonb_array_elements(coalesce(q->'config'->'choices', '[]'::jsonb)) cc
        where cc->>'id' = v_choice_id limit 1;
      if c is not null and c->>'finding' = 'true' then
        v_desc := coalesce(nullif(c->'label'->>'en', ''), nullif(c->'label'->>'ar', ''), v_choice_id);
        v_pri := private.finding_priority(q, c);
        v_made := v_made + private.insert_derived_finding(p_tenant_id, i.site_id, i.id, v_qid, v_title, v_desc, v_pri, v_actor);
      end if;

    elsif v_type = 'multi_select' then
      if jsonb_typeof(a->'value') = 'array' then
        for c in select cc from jsonb_array_elements(coalesce(q->'config'->'choices', '[]'::jsonb)) cc
                  where cc->>'finding' = 'true' and (a->'value') @> jsonb_build_array(cc->>'id') loop
          v_desc := coalesce(nullif(c->'label'->>'en', ''), nullif(c->'label'->>'ar', ''), c->>'id');
          v_pri := private.finding_priority(q, c);
          v_made := v_made + private.insert_derived_finding(p_tenant_id, i.site_id, i.id, v_qid, v_title, v_desc, v_pri, v_actor);
        end loop;
      end if;

    elsif v_type = 'boolean' then
      -- findingOn says "the negative answer is a finding". The negative answer is whichever side the
      -- author marked negative (yesMeaning / noMeaning), not a hard-coded false.
      if coalesce(q->'config'->>'findingOn', '') = 'true' and jsonb_typeof(a->'value') = 'boolean' then
        if ((a->'value')::boolean and q->'config'->>'yesMeaning' = 'negative')
           or (not (a->'value')::boolean and q->'config'->>'noMeaning' = 'negative') then
          v_desc := case when (a->'value')::boolean
                      then coalesce(nullif(q->'config'->'yesLabel'->>'en', ''), nullif(q->'config'->'yesLabel'->>'ar', ''), 'Yes')
                      else coalesce(nullif(q->'config'->'noLabel'->>'en', ''), nullif(q->'config'->'noLabel'->>'ar', ''), 'No') end;
          v_pri := private.finding_priority(q, null);
          v_made := v_made + private.insert_derived_finding(p_tenant_id, i.site_id, i.id, v_qid, v_title, v_desc, v_pri, v_actor);
        end if;
      end if;
    end if;
  end loop;

  return v_made;
end $f$;
-- Internal only: reachable through the submit trigger and through an operator backfill, not from a client.
revoke all on function private.derive_inspection_findings(uuid, uuid, uuid) from public, anon, service_role, authenticated;

-- The trigger: a transition out of Draft or Returned into Submitted (or Approved directly when
-- reviewStages = 0 bypasses intermediate review stages) derives the findings.
create or replace function private.derive_findings_on_submit()
returns trigger language plpgsql security definer set search_path = '' as $f$
begin
  perform private.derive_inspection_findings(new.tenant_id, new.id, auth.uid());
  return new;
end $f$;
revoke all on function private.derive_findings_on_submit() from public, anon, authenticated, service_role;

drop trigger if exists inspection_derive_findings on hse.inspections;
create trigger inspection_derive_findings
  after update of status on hse.inspections
  for each row
  when (old.status in ('draft', 'returned') and new.status in ('submitted', 'approved'))
  execute function private.derive_findings_on_submit();

-- ---------------------------------------------------------------------------------------------------
-- 2) Corrective actions API
-- ---------------------------------------------------------------------------------------------------

-- Reuses the before-update trigger guard so an employee with hse.actions.update_assigned can only
-- mutate an action currently owned by their membership (not another assignee's action).
create or replace function private.guard_action_update() returns trigger
language plpgsql security definer set search_path = '' as $$
declare v_manage boolean; v_assigned boolean; v_closure boolean;
begin
  v_manage := private.can_access_hse(old.tenant_id, 'hse.actions.manage', old.site_id, true);
  if v_manage then return new; end if;
  v_closure := private.can_access_hse(old.tenant_id, 'hse.actions.close_review', old.site_id, true);
  v_assigned := coalesce(old.owner_membership_id = private.current_membership_id(old.tenant_id), false)
                and private.can_access_hse(old.tenant_id, 'hse.actions.update_assigned', old.site_id, true, 'action', old.id);
  if v_closure and old.status = 'closure_requested' and new.status in ('closed', 'in_progress') then
    if (to_jsonb(new) - array['status', 'revision', 'updated_at']) is distinct from (to_jsonb(old) - array['status', 'revision', 'updated_at']) then
      raise exception 'closure reviewers can only approve or return closure' using errcode = '42501';
    end if;
  elsif v_assigned then
    if (to_jsonb(new) - array['status', 'revision', 'updated_at']) is distinct from (to_jsonb(old) - array['status', 'revision', 'updated_at'])
      or not ((old.status = 'open' and new.status = 'in_progress')
        or (old.status = 'in_progress' and new.status = 'closure_requested')
        or (old.status = 'closure_requested' and new.status = 'in_progress') or new.status = old.status) then
      raise exception 'assigned action fields or transition are restricted' using errcode = '42501';
    end if;
  else
    raise exception 'insufficient_privilege' using errcode = '42501';
  end if;
  return new;
end $$;
revoke all on function private.guard_action_update() from public, anon, authenticated, service_role;

-- Action history rows must be readable by action managers and closure reviewers as well as readers and
-- the current assignee (matching api.action_comment and actions_read; draft confidentiality still applies
-- via the restrictive action_updates_draft_confidentiality policy).
drop policy if exists updates_read on hse.action_updates;
create policy updates_read on hse.action_updates for select to authenticated using (
  exists (
    select 1
      from hse.corrective_actions a
     where a.tenant_id = action_updates.tenant_id
       and a.id = action_updates.action_id
       and (private.can_access_hse(action_updates.tenant_id, 'hse.actions.read', a.site_id, false, 'action', a.id)
         or private.can_access_hse(action_updates.tenant_id, 'hse.actions.manage', a.site_id, false, 'action', a.id)
         or private.can_access_hse(action_updates.tenant_id, 'hse.actions.close_review', a.site_id, false, 'action', a.id)
         or (coalesce(a.owner_membership_id = private.current_membership_id(action_updates.tenant_id), false)
             and private.can_access_hse(action_updates.tenant_id, 'hse.actions.update_assigned', a.site_id, false, 'action', a.id)))));

-- Creates an action on a finding. The finding supplies site, inspection and the default text, so an
-- action can never point at a finding of another tenant, site or inspection (the composite foreign
-- keys enforce that as well). Permission is the one the insert policy already requires.
create or replace function api.action_create(
  p_tenant_id uuid,
  p_finding_id uuid,
  p_owner_membership_id uuid,
  p_title text default null,
  p_description text default null,
  p_priority text default null,
  p_response_due_at timestamptz default null,
  p_plan_due_at timestamptz default null,
  p_closure_due_at timestamptz default null)
returns uuid language plpgsql security definer set search_path = '' as $f$
declare f hse.findings; v_id uuid; v_title text; v_priority text;
begin
  if auth.uid() is null then raise exception 'not_authenticated' using errcode = '42501'; end if;
  select * into f from hse.findings x where x.tenant_id = p_tenant_id and x.id = p_finding_id;
  if f.id is null or not private.draft_inspection_readable(p_tenant_id, f.inspection_id) then
    raise exception 'finding_not_found' using errcode = '22023'; end if;
  if not private.can_access_hse(p_tenant_id, 'hse.actions.manage', f.site_id, true) then
    raise exception 'action_manage_not_permitted' using errcode = '42501'; end if;
  if p_owner_membership_id is null or not exists (
       select 1 from iam.memberships m
        where m.tenant_id = p_tenant_id and m.id = p_owner_membership_id and m.status = 'active') then
    raise exception 'action_owner_invalid' using errcode = '22023'; end if;

  v_title := left(coalesce(nullif(btrim(p_title), ''), f.title), 200);
  v_priority := case when coalesce(p_priority, '') in ('low', 'medium', 'high', 'critical') then p_priority else f.priority end;

  insert into hse.corrective_actions(tenant_id, site_id, finding_id, inspection_id, title, description,
    owner_membership_id, priority, response_due_at, plan_due_at, closure_due_at, created_by)
  values (p_tenant_id, f.site_id, f.id, f.inspection_id, v_title,
    left(coalesce(p_description, f.description), 4000), p_owner_membership_id, v_priority,
    p_response_due_at, p_plan_due_at, p_closure_due_at, auth.uid())
  returning id into v_id;

  if f.site_id is not null then
    insert into iam.task_assignments(tenant_id, membership_id, task_kind, task_id, site_id, assigned_by, active)
    values (p_tenant_id, p_owner_membership_id, 'action', v_id, f.site_id, auth.uid(), true)
    on conflict (tenant_id, membership_id, task_kind, task_id) do update set active = true;
  end if;

  -- The finding records that an action exists on it, when the caller may manage findings at all.
  if private.can_access_hse(p_tenant_id, 'hse.findings.manage', f.site_id, true) then
    update hse.findings x set status = 'action_created'
     where x.tenant_id = p_tenant_id and x.id = f.id and x.status = 'open';
  end if;

  return v_id;
end $f$;
revoke all on function api.action_create(uuid, uuid, uuid, text, text, text, timestamptz, timestamptz, timestamptz) from public, anon, service_role;
grant execute on function api.action_create(uuid, uuid, uuid, text, text, text, timestamptz, timestamptz, timestamptz) to authenticated;

-- Moves an action. A null argument means "leave this field alone". Every change is checked by
-- private.guard_action_update, which is where the permission model for transitions already lives, and
-- private.record_action_status writes the history row. Returns the new revision.
create or replace function api.action_update(
  p_tenant_id uuid,
  p_action_id uuid,
  p_expected_revision integer,
  p_status text default null,
  p_owner_membership_id uuid default null,
  p_response_due_at timestamptz default null,
  p_plan_due_at timestamptz default null,
  p_closure_due_at timestamptz default null)
returns integer language plpgsql security definer set search_path = '' as $f$
declare a hse.corrective_actions; v_rev integer;
begin
  if auth.uid() is null then raise exception 'not_authenticated' using errcode = '42501'; end if;
  select * into a from hse.corrective_actions x
    where x.tenant_id = p_tenant_id and x.id = p_action_id for update;
  if a.id is null or not private.draft_inspection_readable(p_tenant_id, a.inspection_id) then
    raise exception 'action_not_found' using errcode = '22023'; end if;
  if not (private.can_access_hse(p_tenant_id, 'hse.actions.manage', a.site_id, true)
       or private.can_access_hse(p_tenant_id, 'hse.actions.close_review', a.site_id, true)
       or (coalesce(a.owner_membership_id = private.current_membership_id(p_tenant_id), false)
           and private.can_access_hse(p_tenant_id, 'hse.actions.update_assigned', a.site_id, true, 'action', a.id))) then
    raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  if p_expected_revision is null or p_expected_revision <> a.revision then
    raise exception 'action_revision_conflict' using errcode = 'SY001'; end if;
  if p_status is not null and p_status not in ('open', 'in_progress', 'closure_requested', 'closed') then
    raise exception 'action_status_invalid' using errcode = '22023'; end if;
  if p_owner_membership_id is not null and not exists (
       select 1 from iam.memberships m
        where m.tenant_id = p_tenant_id and m.id = p_owner_membership_id and m.status = 'active') then
    raise exception 'action_owner_invalid' using errcode = '22023'; end if;

  update hse.corrective_actions x set
    status = coalesce(p_status, x.status),
    owner_membership_id = coalesce(p_owner_membership_id, x.owner_membership_id),
    response_due_at = coalesce(p_response_due_at, x.response_due_at),
    plan_due_at = coalesce(p_plan_due_at, x.plan_due_at),
    closure_due_at = coalesce(p_closure_due_at, x.closure_due_at),
    revision = x.revision + 1
   where x.tenant_id = p_tenant_id and x.id = p_action_id
  returning x.revision into v_rev;

  if p_owner_membership_id is not null and p_owner_membership_id is distinct from a.owner_membership_id then
    update iam.task_assignments
       set active = false
     where tenant_id = p_tenant_id
       and task_kind = 'action'
       and task_id = p_action_id
       and active
       and membership_id is distinct from p_owner_membership_id;
    if a.site_id is not null then
      insert into iam.task_assignments(tenant_id, membership_id, task_kind, task_id, site_id, assigned_by, active)
      values (p_tenant_id, p_owner_membership_id, 'action', p_action_id, a.site_id, auth.uid(), true)
      on conflict (tenant_id, membership_id, task_kind, task_id) do update set active = true;
    end if;
  end if;

  return v_rev;
end $f$;
revoke all on function api.action_update(uuid, uuid, integer, text, uuid, timestamptz, timestamptz, timestamptz) from public, anon, service_role;
grant execute on function api.action_update(uuid, uuid, integer, text, uuid, timestamptz, timestamptz, timestamptz) to authenticated;

-- Appends a note to the action's history at its current status. Readable by anyone who can read the
-- action (hse.actions.read, .manage, .close_review, or the current assignee with .update_assigned).
create or replace function api.action_comment(p_tenant_id uuid, p_action_id uuid, p_comment text)
returns uuid language plpgsql security definer set search_path = '' as $f$
declare a hse.corrective_actions; v_id uuid;
begin
  if auth.uid() is null then raise exception 'not_authenticated' using errcode = '42501'; end if;
  select * into a from hse.corrective_actions x where x.tenant_id = p_tenant_id and x.id = p_action_id;
  if a.id is null or not private.draft_inspection_readable(p_tenant_id, a.inspection_id) then
    raise exception 'action_not_found' using errcode = '22023'; end if;
  if not (private.can_access_hse(p_tenant_id, 'hse.actions.read', a.site_id, false, 'action', a.id)
       or private.can_access_hse(p_tenant_id, 'hse.actions.manage', a.site_id, false, 'action', a.id)
       or private.can_access_hse(p_tenant_id, 'hse.actions.close_review', a.site_id, false, 'action', a.id)
       or (coalesce(a.owner_membership_id = private.current_membership_id(p_tenant_id), false)
           and private.can_access_hse(p_tenant_id, 'hse.actions.update_assigned', a.site_id, false, 'action', a.id))) then
    raise exception 'action_read_not_permitted' using errcode = '42501'; end if;
  if p_comment is null or length(btrim(p_comment)) not between 1 and 2000 then
    raise exception 'action_comment_invalid' using errcode = '22023'; end if;

  insert into hse.action_updates(tenant_id, action_id, actor_membership_id, actor_user_id, status, comment)
  values (p_tenant_id, a.id, private.current_membership_id(p_tenant_id), auth.uid(), a.status, btrim(p_comment))
  returning id into v_id;

  return v_id;
end $f$;
revoke all on function api.action_comment(uuid, uuid, text) from public, anon, service_role;
grant execute on function api.action_comment(uuid, uuid, text) to authenticated;

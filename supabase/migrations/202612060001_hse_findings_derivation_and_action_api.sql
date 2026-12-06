-- 202612060001 hse_findings_derivation_and_action_api.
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
--    so the loop exists end to end:
--      api.action_create   - creates an action on a finding (needs hse.actions.manage, the same key
--                            the insert policy requires) and marks the finding action_created when the
--                            caller may also manage findings.
--      api.action_update   - moves status / owner / due dates under an expected-revision guard. Who may
--                            make which transition is decided by private.guard_action_update, unchanged:
--                            hse.actions.manage moves anything, hse.actions.update_assigned moves only
--                            open -> in_progress -> closure_requested (and back), hse.actions.close_review
--                            closes or returns a closure_requested action.
--      api.action_comment  - appends a note to hse.action_updates at the action's current status.
--    Status history and audit keep coming from the existing triggers; nothing here writes either by hand.
--
-- Rollback: supabase/rollbacks/202612060001_hse_findings_derivation_and_action_api.rollback.sql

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
  i hse.inspections; v_def jsonb; v_actor uuid; v_made integer := 0; v_n integer;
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

-- The trigger: a transition into Submitted (from Draft or from Returned) derives the findings.
create or replace function private.derive_findings_on_submit()
returns trigger language plpgsql security definer set search_path = '' as $f$
begin
  perform private.derive_inspection_findings(new.tenant_id, new.id, auth.uid());
  return new;
end $f$;
revoke all on function private.derive_findings_on_submit() from public, anon, service_role;

drop trigger if exists inspection_derive_findings on hse.inspections;
create trigger inspection_derive_findings
  after update of status on hse.inspections
  for each row
  when (old.status in ('draft', 'returned') and new.status = 'submitted')
  execute function private.derive_findings_on_submit();

-- ---------------------------------------------------------------------------------------------------
-- 2) Corrective actions API
-- ---------------------------------------------------------------------------------------------------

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
  if f.id is null then raise exception 'finding_not_found' using errcode = '22023'; end if;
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
  if a.id is null then raise exception 'action_not_found' using errcode = '22023'; end if;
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

  return v_rev;
end $f$;
revoke all on function api.action_update(uuid, uuid, integer, text, uuid, timestamptz, timestamptz, timestamptz) from public, anon, service_role;
grant execute on function api.action_update(uuid, uuid, integer, text, uuid, timestamptz, timestamptz, timestamptz) to authenticated;

-- Appends a note to the action's history at its current status. Readable by anyone who can read the
-- action (hse.actions.read, .manage, .update_assigned or .close_review at its site).
create or replace function api.action_comment(p_tenant_id uuid, p_action_id uuid, p_comment text)
returns uuid language plpgsql security definer set search_path = '' as $f$
declare a hse.corrective_actions; v_id uuid;
begin
  if auth.uid() is null then raise exception 'not_authenticated' using errcode = '42501'; end if;
  select * into a from hse.corrective_actions x where x.tenant_id = p_tenant_id and x.id = p_action_id;
  if a.id is null then raise exception 'action_not_found' using errcode = '22023'; end if;
  if not (private.can_access_hse(p_tenant_id, 'hse.actions.read', a.site_id, false)
       or private.can_access_hse(p_tenant_id, 'hse.actions.manage', a.site_id, false)
       or private.can_access_hse(p_tenant_id, 'hse.actions.update_assigned', a.site_id, false, 'action', a.id)
       or private.can_access_hse(p_tenant_id, 'hse.actions.close_review', a.site_id, false)) then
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

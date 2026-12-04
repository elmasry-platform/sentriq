-- 076 (HSE M04, DRAFT, DE): resubmit rules after a return. Replaces private.inspection_plan and private.inspection_history_write (both are the single place both routes use: api and sync).
-- Rules (product rules for resubmission): (1) the default-reviewer check (075) runs FIRST in the plan, so no_independent_reviewer wins on both routes.
-- (2) A return with flagged questions: at least one flagged question must really change (its answer, its finding, or evidence on its finding). Changes only outside the flagged questions are blocked
--     (resubmit_no_real_change, SY001, detail lists the flagged questions still unchanged). A flagged change plus any unflagged change restarts at stage 1. Flagged changes only: back to the returning stage.
-- (3) A return with no flagged questions: any real change restarts at stage 1. No real change is blocked. The 10 character reply is an optional note and never allows a resubmit alone.
-- (4) Real change: answer compared with a comparison-only normaliser (trim, NFC, Arabic-Indic and Persian digits to ASCII, empty = missing; no inner-space change, no letter folding; stored text is never rewritten);
--     a finding added, removed or edited; a NEW confirmed, not infected, not superseded evidence file (by sha256). Inspection-level evidence (not on a finding) counts as an UNFLAGGED change (one line in the plan: v_gen, easy to flip).
--     Same value sent again is not a change.
-- (5) The baseline for findings and evidence is the state AT RETURN: stored in hse.inspection_history.state_snapshot on the 'returned' row (written by inspection_history_write). A finding added by the reviewer before the return is in the baseline.
--     A file confirmed after the return and before the resubmit counts; a file confirmed after the resubmit is in the next return's snapshot. NULL snapshot (rows from before 076): the findings/evidence rule is skipped, answers only.
-- Note: guard_inspection_update and inspection_submit_apply (062) still hold the old line (returned, noChange, reply under 10 characters: reply_required_when_unchanged). It is dead code under this migration: the plan raises resubmit_no_real_change first and noChange is never true. Those bodies are not changed here.
-- Error detail (JSON array, one object): evidence_ref_invalid and evidence_ref_duplicate carry question_id and detail = the offending evidence id as text (the caller's own value); resubmit_no_real_change carries detail = comma separated unchanged flagged question ids.
-- An id in a photo/file answer is compared by file content (sha256), and the same content twice in one array counts once.
-- Rollback: 202611250076_hse_resubmit_rules.rollback.sql restores the 062/075 bodies; it DROPS the column state_snapshot (copy it out first: the snapshots are lost).
alter table hse.inspection_history add column if not exists state_snapshot jsonb;
create or replace function private.inspection_cmp_text(p_t text) returns text language sql immutable set search_path = '' as $f$
  select case when p_t is null then null else
    regexp_replace(translate(normalize(p_t, NFC), U&'\0660\0661\0662\0663\0664\0665\0666\0667\0668\0669\06F0\06F1\06F2\06F3\06F4\06F5\06F6\06F7\06F8\06F9', '01234567890123456789'), '^\s+|\s+$', '', 'g') end
$f$;
create or replace function private.inspection_cmp_value(p_v jsonb, p_drop text[] default '{}', p_map jsonb default '{}'::jsonb) returns jsonb language sql immutable set search_path = '' as $f$
  select case jsonb_typeof(p_v)
    when 'string' then case when p_map ? (p_v #>> '{}') then p_map -> (p_v #>> '{}') else to_jsonb(private.inspection_cmp_text(p_v #>> '{}')) end
    when 'array' then (select coalesce(jsonb_agg(d.v order by d.v::text), '[]'::jsonb)
                         from (select distinct private.inspection_cmp_value(e, p_drop, p_map) as v from jsonb_array_elements(p_v) e where not (jsonb_typeof(e) = 'string' and (e #>> '{}') = any (p_drop))) d)
    else p_v end
$f$;
-- p_drop: evidence ids that do not count yet (pending, infected, rejected). They are left out of both sides of the comparison, so a pending id neither counts nor blocks.
-- p_map: evidence id -> sha256 of confirmed clean files. An id in an answer array is compared by its file content, so the same bytes under a new id are not a change.
create or replace function private.inspection_cmp_answers(p_answers jsonb, p_drop text[] default '{}', p_map jsonb default '{}'::jsonb) returns jsonb language sql immutable set search_path = '' as $f$
  select coalesce(jsonb_object_agg(s.k, s.v), '{}'::jsonb)
    from (select a->>'questionId' as k, private.inspection_cmp_value(a->'value', p_drop, p_map) as v from jsonb_array_elements(coalesce(p_answers, '[]'::jsonb)) a) s
   where not private.form_is_empty(s.v)
$f$;
-- Which question a file belongs to: (1) the finding it is linked to (that finding's question), else (2) the photo/file question whose answer array holds the evidence id, else (3) inspection-level (unflagged).
-- If the app does not write the evidence id into the answer, add evidence_files.question_id (set at intent, checked against the form version) as a later migration; this one does not need it when the id is in the answer.
create or replace function private.inspection_evidence_refs_check(p_tenant uuid, p_id uuid, p_form_version uuid, p_answers jsonb) returns void language plpgsql stable security definer set search_path = '' as $f$
declare v_def jsonb; r record; v_seen text[] := '{}'; v_elem text;
begin
  select snapshot->'definition' into v_def from hse.form_versions where tenant_id = p_tenant and id = p_form_version;
  for r in select a->>'questionId' as q, a->'value' as v from jsonb_array_elements(coalesce(p_answers, '[]'::jsonb)) a
            where exists (select 1 from jsonb_array_elements(coalesce(v_def->'questions', '[]'::jsonb)) d where d->>'id' = a->>'questionId' and d->>'type' in ('photo', 'file'))
              and jsonb_typeof(a->'value') = 'array' loop
    for v_elem in select e #>> '{}' from jsonb_array_elements(r.v) e where jsonb_typeof(e) = 'string' loop
      if v_elem !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
         or not exists (select 1 from hse.evidence_files e where e.id = v_elem::uuid and e.tenant_id = p_tenant and e.inspection_id = p_id and e.linked_record_type in ('inspection', 'finding')
                          and e.superseded_by is null and e.status <> 'rejected' and e.scan_state <> 'infected') then
        raise exception 'evidence_ref_invalid' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('evidence_ref_invalid', r.q, left(v_elem, 64)))::text;
      end if;
      if v_elem = any (v_seen) then
        raise exception 'evidence_ref_duplicate' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('evidence_ref_duplicate', r.q, left(v_elem, 64)))::text;
      end if;
      v_seen := v_seen || v_elem;
    end loop;
  end loop;
end $f$;
revoke all on function private.inspection_evidence_refs_check(uuid, uuid, uuid, jsonb) from public, anon, authenticated;
create or replace function private.guard_inspection_evidence_refs() returns trigger language plpgsql security definer set search_path = '' as $f$
begin
  if new.answers is distinct from old.answers and new.status in ('draft', 'returned') then
    perform private.inspection_evidence_refs_check(new.tenant_id, new.id, new.form_version_id, new.answers);
  end if;
  return new;
end $f$;
revoke all on function private.guard_inspection_evidence_refs() from public, anon, authenticated;
drop trigger if exists inspection_update_evidence_refs_076 on hse.inspections;
create trigger inspection_update_evidence_refs_076 before update on hse.inspections for each row execute function private.guard_inspection_evidence_refs();
create or replace function private.inspection_state_snapshot(p_tenant uuid, p_id uuid) returns jsonb language sql stable security definer set search_path = '' as $f$
  select jsonb_build_object(
    'findings', coalesce((select jsonb_agg(jsonb_build_object('id', f.id, 'q', f.question_id, 'title', private.inspection_cmp_text(f.title), 'desc', private.inspection_cmp_text(f.description),
                  'priority', f.priority, 'status', f.status) order by f.id) from hse.findings f where f.tenant_id = p_tenant and f.inspection_id = p_id), '[]'::jsonb),
    'evidence', coalesce((select jsonb_agg(jsonb_build_object('sha', e.sha256, 'f', case when e.linked_record_type = 'finding' then e.linked_record_id end, 'id', e.id) order by e.sha256, e.id)
                  from hse.evidence_files e where e.tenant_id = p_tenant and e.inspection_id = p_id and e.status = 'confirmed' and e.scan_state <> 'infected' and e.superseded_by is null and e.sha256 is not null), '[]'::jsonb))
$f$;
revoke all on function private.inspection_state_snapshot(uuid, uuid) from public, anon, authenticated;
create or replace function private.inspection_plan(p_old hse.inspections, p_new_answers jsonb)
returns jsonb language plpgsql stable security definer set search_path = '' as $f$
declare
  v_snap jsonb; v_chain text[]; v_kept jsonb; v_prev jsonb; v_changed text[]; v_flags text[]; v_entry text; v_crit boolean;
  v_resume boolean; n1 jsonb; n2 jsonb; v_insp_user uuid; v_base jsonb; v_cur jsonb; v_fq text[] := '{}'; v_gen boolean := false; v_all text[]; v_flag_changed text[]; v_unflag boolean; v_unchanged text[]; v_unc text[]; v_map jsonb;
begin
  if p_old.status in ('draft', 'returned') and exists (select 1 from hse.inspections x where x.id = p_old.id) then -- update route only: the insert guard also calls the plan for a row that does not exist yet (075 never blocked inserts)
    select m.user_id into v_insp_user from iam.memberships m where m.id = p_old.inspector_membership_id and m.tenant_id = p_old.tenant_id;
    if not private.has_default_reviewer(p_old.tenant_id, p_old.site_id, p_old.id, array_remove(array[v_insp_user, auth.uid()], null)) then
      raise exception 'no_independent_reviewer' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('no_independent_reviewer'))::text,
        hint = 'No independent reviewer is available. Ask the company to add a member with the final reviewer permission and access to this site, other than the inspector.';
    end if;
  end if;
  perform private.inspection_evidence_refs_check(p_old.tenant_id, p_old.id, p_old.form_version_id, p_new_answers);
  select snapshot into v_snap from hse.form_versions where tenant_id = p_old.tenant_id and id = p_old.form_version_id;
  v_chain := private.inspection_chain(v_snap);
  v_crit := exists (select 1 from hse.findings f where f.tenant_id = p_old.tenant_id and f.inspection_id = p_old.id and f.priority = 'critical');
  v_entry := coalesce(v_chain[1], case when v_crit then 'final_reviewer' end);
  v_kept := private.inspection_evaluate(v_snap->'definition', p_new_answers, true)->'kept';
  if p_old.status = 'draft' then
    return jsonb_build_object('event', 'submitted', 'stage', v_entry, 'changed', '[]'::jsonb, 'flags', '[]'::jsonb, 'resumed', false, 'noChange', false,
      'previousStage', null, 'forced', coalesce(array_length(v_chain, 1), 0) = 0 and v_crit, 'kept', v_kept);
  end if;
  select (h.answers_snapshot) into v_prev from hse.inspection_history h
   where h.tenant_id = p_old.tenant_id and h.inspection_id = p_old.id and h.event in ('submitted', 'resubmitted') order by h.revision desc, h.created_at desc, h.id desc limit 1;
  select coalesce(array_agg(e.id::text), '{}') into v_unc from hse.evidence_files e where e.tenant_id = p_old.tenant_id and e.inspection_id = p_old.id
     and not (e.status = 'confirmed' and e.scan_state <> 'infected' and e.sha256 is not null);
  select coalesce(jsonb_object_agg(e.id::text, to_jsonb('sha:' || e.sha256)), '{}'::jsonb) into v_map from hse.evidence_files e where e.tenant_id = p_old.tenant_id and e.inspection_id = p_old.id
     and e.status = 'confirmed' and e.scan_state <> 'infected' and e.sha256 is not null;
  n1 := private.inspection_cmp_answers(coalesce(v_prev, '[]'::jsonb), v_unc, v_map); n2 := private.inspection_cmp_answers(v_kept, v_unc, v_map);
  select coalesce(array_agg(k order by k), '{}') into v_changed from (select k from jsonb_object_keys(n1) k union select k from jsonb_object_keys(n2) k) s
   where n1->k is distinct from n2->k;
  select coalesce(r.flagged_question_ids, '{}') into v_flags from hse.inspection_reviews r
   where r.tenant_id = p_old.tenant_id and r.inspection_id = p_old.id and r.decision = 'returned' order by r.revision desc, r.created_at desc, r.id desc limit 1;
  v_flags := coalesce(v_flags, '{}');
  -- findings and evidence against the state at return (NULL baseline: skipped)
  select h.state_snapshot into v_base from hse.inspection_history h
   where h.tenant_id = p_old.tenant_id and h.inspection_id = p_old.id and h.event = 'returned' order by h.revision desc, h.created_at desc, h.id desc limit 1;
  if v_base is not null then
    v_cur := private.inspection_state_snapshot(p_old.tenant_id, p_old.id);
    select coalesce(array_agg(distinct q) filter (where q is not null), '{}'), coalesce(bool_or(q is null), false) into v_fq, v_gen from (
      select x->>'q' as q from jsonb_array_elements(v_cur->'findings') x where not ((v_base->'findings') @> jsonb_build_array(x))
      union all
      select y->>'q' from jsonb_array_elements(v_base->'findings') y where not ((v_cur->'findings') @> jsonb_build_array(y))
      union all
      select coalesce((select ff->>'q' from jsonb_array_elements(v_cur->'findings') ff where ff->>'id' = e->>'f' limit 1),
                       (select a->>'questionId' from jsonb_array_elements(coalesce(v_kept, '[]'::jsonb)) a where jsonb_typeof(a->'value') = 'array' and (a->'value') @> to_jsonb(e->>'id') limit 1))
        from jsonb_array_elements(v_cur->'evidence') e where not ((v_base->'evidence') @> jsonb_build_array(e - 'id'))) s;
  end if;
  select coalesce(array_agg(distinct k order by k), '{}') into v_all from unnest(v_changed || v_fq) k;
  select coalesce(array_agg(k order by k), '{}') into v_flag_changed from unnest(v_all) k where k = any (v_flags);
  v_unflag := v_gen or exists (select 1 from unnest(v_all) k where not (k = any (v_flags)));
  if coalesce(array_length(v_flags, 1), 0) > 0 then
    if coalesce(array_length(v_flag_changed, 1), 0) = 0 then
      select coalesce(array_agg(k order by k), '{}') into v_unchanged from unnest(v_flags) k;
      raise exception 'resubmit_no_real_change' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('resubmit_no_real_change', null, array_to_string(v_unchanged, ',')))::text;
    end if;
    v_resume := not v_unflag;
  else
    if coalesce(array_length(v_all, 1), 0) = 0 and not v_gen then
      raise exception 'resubmit_no_real_change' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('resubmit_no_real_change'))::text;
    end if;
    v_resume := false;
  end if;
  return jsonb_build_object('event', 'resubmitted', 'stage', case when v_resume then p_old.current_stage else v_entry end,
    'changed', to_jsonb(v_all), 'flags', to_jsonb(v_flags), 'resumed', v_resume, 'noChange', false, 'previousStage', p_old.current_stage,
    'forced', false, 'kept', v_kept);
end $f$;
create or replace function private.inspection_history_write()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_plan jsonb := nullif(current_setting('sentriq.inspection_plan', true), '')::jsonb; v_rev hse.inspection_reviews; v_reply text := nullif(btrim(current_setting('sentriq.inspection_reply', true)), '');
begin
  if old.status in ('draft', 'returned') and new.status in ('submitted', 'approved') and v_plan is not null then
    insert into hse.inspection_history(tenant_id, inspection_id, event, revision, actor_user_id, previous_stage, next_stage, reason, changed_question_ids,
        flagged_question_ids, no_change, resumed, forced_review, answers_snapshot)
    values (new.tenant_id, new.id, v_plan->>'event', new.revision, auth.uid(), v_plan->>'previousStage', new.current_stage,
        case when v_plan->>'event' = 'resubmitted' then v_reply end,
        coalesce(array(select jsonb_array_elements_text(v_plan->'changed')), '{}'), coalesce(array(select jsonb_array_elements_text(v_plan->'flags')), '{}'),
        (v_plan->>'noChange')::boolean, (v_plan->>'resumed')::boolean, (v_plan->>'forced')::boolean, v_plan->'kept');
    perform set_config('sentriq.inspection_plan', '', true);
    perform set_config('sentriq.inspection_reply', '', true);
    if new.status = 'approved' then
      insert into hse.inspection_history(tenant_id, inspection_id, event, revision, actor_user_id, previous_stage, next_stage) values (new.tenant_id, new.id, 'approved', new.revision, auth.uid(), null, null);
    end if;
  elsif old.status in ('submitted', 'in_review') and new.status in ('in_review', 'approved', 'returned') then
    select * into v_rev from hse.inspection_reviews r where r.tenant_id = new.tenant_id and r.inspection_id = new.id order by r.revision desc, r.created_at desc, r.id desc limit 1;
    insert into hse.inspection_history(tenant_id, inspection_id, event, revision, actor_user_id, previous_stage, next_stage, reason, flagged_question_ids, state_snapshot)
    values (new.tenant_id, new.id, case new.status when 'returned' then 'returned' when 'approved' then 'approved' else 'stage_approved' end, new.revision, auth.uid(),
        old.current_stage, case when new.status = 'in_review' then new.current_stage end, v_rev.reason, coalesce(case when new.status = 'returned' then v_rev.flagged_question_ids end, '{}'),
        case when new.status = 'returned' then private.inspection_state_snapshot(new.tenant_id, new.id) end);
  end if;
  return null;
end $function$;

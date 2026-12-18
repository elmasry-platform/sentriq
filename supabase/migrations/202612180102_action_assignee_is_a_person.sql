-- A corrective action is assigned to a person, not to an account.
--
-- The finding case file's dialog offers the workforce directory (api.v_people over hse.people), and
-- api.hse_action_create wrote that id into owner_membership_id, which is a foreign key to
-- iam.memberships. Two id spaces, so every create from the dialog raised 23503 and the backend answered
-- 400 action_reference_invalid. Corrective actions could not be created through the UI at all.
--
-- The directory is the right side. hse.people is the product's workforce: employees, contractors and
-- visitors, most of whom never hold an account, and an action is work assigned to one of them. So:
--
--   * assignee_id and reviewer_id are hse.people ids, and now carry a real foreign key to hse.people.
--   * owner_membership_id is what it says it is - the membership that owns the action - and it becomes
--     nullable, because a person with no account owns nothing. It is filled from the assignee's own
--     membership when that person has one, so every older reader keeps answering.
--   * the four-eye rule is unchanged and still lives on the row: assignee and reviewer are two distinct
--     people (corrective_actions_reviewer_distinct).
--   * the assignee still has to be the person who executes the work. api.hse_action_transition resolves
--     the assignee person to the membership linked to that directory row and compares it to the caller,
--     so "only the assignee starts work" and "no self-closure" keep their meaning for anyone with an
--     account, and a person with no account simply cannot move the action.
--
-- Rows written before this migration stored membership ids in assignee_id; they are translated to the
-- directory row that carries that membership. Account holders who were never added to the directory get
-- one here, so the dialog can offer them.
begin;

-- 1. A directory row for every active membership, linked by membership id. The link is a privileged act
--    (private.guard_people_membership_link), and a migration runs with no caller to hold that permission,
--    so the guard is lifted for exactly the length of this backfill and put straight back.
alter table hse.people disable trigger people_membership_link_guard;

update hse.people p
   set membership_id = m.id
  from iam.memberships m
 where p.membership_id is null
   and p.tenant_id = m.tenant_id
   and m.status = 'active'
   and p.email is not null and lower(p.email) = lower(m.email);

insert into hse.people (tenant_id, display_name, person_kind, status, email, membership_role, membership_id, created_by)
select m.tenant_id,
       coalesce(nullif(btrim(m.display_name), ''), nullif(btrim(m.email), ''),
                (select nullif(btrim(u.email), '') from auth.users u where u.id = m.user_id),
                'Member ' || left(m.id::text, 8)),
       'employee', 'active',
       coalesce(nullif(btrim(m.email), ''), (select u.email from auth.users u where u.id = m.user_id)),
       case when m.member_role in ('company_superadmin','company_admin','hse_reviewer','supervisor','inspector','worker')
            then m.member_role end,
       m.id, m.user_id
  from iam.memberships m
 where m.status = 'active'
   and not exists (select 1 from hse.people p where p.tenant_id = m.tenant_id and p.membership_id = m.id);

alter table hse.people enable trigger people_membership_link_guard;

-- 2. Translate the actions written against a membership. An action row is guarded against any update
--    the caller is not entitled to make (private.guard_action_update), and a migration has no caller, so
--    the guard is lifted for the translation and put straight back. The status-history trigger is left
--    alone: nothing below changes a status, so it writes nothing.
alter table hse.corrective_actions disable trigger action_update_guard;

-- 2. Translate the actions written against a membership into the person that membership belongs to.
update hse.corrective_actions a
   set assignee_id = p.id
  from hse.people p
 where p.tenant_id = a.tenant_id and p.membership_id = a.assignee_id;

update hse.corrective_actions a
   set reviewer_id = p.id
  from hse.people p
 where p.tenant_id = a.tenant_id and p.membership_id = a.reviewer_id;

update hse.corrective_actions a
   set assignee_id = null
 where a.assignee_id is not null
   and not exists (select 1 from hse.people p where p.tenant_id = a.tenant_id and p.id = a.assignee_id);

update hse.corrective_actions a
   set reviewer_id = null
 where a.reviewer_id is not null
   and not exists (select 1 from hse.people p where p.tenant_id = a.tenant_id and p.id = a.reviewer_id);

-- 3. The owner membership follows the assignee's own account, and may now be absent.
update hse.corrective_actions a
   set owner_membership_id = p.membership_id
  from hse.people p
 where p.tenant_id = a.tenant_id and p.id = a.assignee_id and p.membership_id is not null;

alter table hse.corrective_actions enable trigger action_update_guard;

alter table hse.corrective_actions alter column owner_membership_id drop not null;

alter table hse.corrective_actions
  add constraint corrective_actions_assignee_person_fk
  foreign key (tenant_id, assignee_id) references hse.people (tenant_id, id) on delete restrict;

alter table hse.corrective_actions
  add constraint corrective_actions_reviewer_person_fk
  foreign key (tenant_id, reviewer_id) references hse.people (tenant_id, id) on delete restrict;

-- Every foreign key carries a supporting index (fk_index_and_constraint_contract), and the older index on
-- (assignee_id, status) does not lead with the tenant, so it cannot serve the lookup.
create index if not exists corrective_actions_assignee_person_idx
  on hse.corrective_actions (tenant_id, assignee_id);
create index if not exists corrective_actions_reviewer_person_idx
  on hse.corrective_actions (tenant_id, reviewer_id);

-- 4. The candidate list is the directory itself: every active membership now has a directory row, so
--    the account holder the action is assigned to is one of the people the dialog offers.

create or replace function api.hse_action_create(
  p_finding uuid, p_title_en text, p_title_ar text, p_scope_en text, p_priority text,
  p_assignee uuid, p_reviewer uuid, p_due_date date
) returns jsonb language plpgsql security definer set search_path = '' as $$
declare f hse.findings%rowtype; v_id uuid; v_code text; v_seq int; a_name text; r_name text;
        v_assignee_membership uuid;
begin
  select * into f from hse.findings where id = p_finding for update;
  if not found then raise exception 'finding_not_found' using errcode='P0002'; end if;
  if not private.journey_can(f.tenant_id, 'hse.actions.manage', f.site_id) then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if p_assignee = p_reviewer then
    raise exception 'assignee_equals_reviewer' using errcode='22023';
  end if;
  if p_due_date is null or p_due_date < current_date then
    raise exception 'due_date_in_past' using errcode='22023';
  end if;
  if exists (select 1 from hse.corrective_actions
              where finding_id = p_finding and assignee_id = p_assignee and status <> 'closed') then
    raise exception 'duplicate_action' using errcode='23505';
  end if;

  perform pg_advisory_xact_lock(hashtext('hse.action.' || f.tenant_id::text));
  v_code := private.next_code('action', f.tenant_id);

  -- The dialog chooses two people from the workforce directory, so both ids are hse.people ids. The
  -- account that owns the action (owner_membership_id, the deprecated alias) is the assignee's own
  -- membership when the person has one; a contractor with no account is assigned but owns nothing.
  select p.display_name, p.membership_id into a_name, v_assignee_membership
    from hse.people p where p.tenant_id = f.tenant_id and p.id = p_assignee;
  if a_name is null then raise exception 'assignee_not_in_directory' using errcode='22023'; end if;
  select p.display_name into r_name
    from hse.people p where p.tenant_id = f.tenant_id and p.id = p_reviewer;
  if r_name is null then raise exception 'reviewer_not_in_directory' using errcode='22023'; end if;

  insert into hse.corrective_actions(tenant_id, site_id, finding_id, inspection_id, title, title_ar,
                                     description, scope_description_ar, priority, status, owner_membership_id,
                                     assignee_id, assignee_name, reviewer_id, reviewer_name, created_date,
                                     response_due_date, due_date, code, source_finding_code, source_inspection_code,
                                     facility_area, created_by)
  values (f.tenant_id, f.site_id, f.id, f.inspection_id, btrim(p_title_en), p_title_ar,
          p_scope_en, null, p_priority, 'open', v_assignee_membership,
          p_assignee, a_name, p_reviewer, r_name, current_date,
          current_date, p_due_date, v_code, f.code, f.source_inspection_code,
          f.facility_area, auth.uid())
  returning id into v_id;

  update hse.findings set linked_action_ids = linked_action_ids || v_id, status = 'action_created'
   where id = f.id and status = 'open';

  insert into audit.events(tenant_id, actor_user_id, action_key, action_en, action_ar, record_type, record_id, scope_kind)
  values (f.tenant_id, auth.uid(), 'hse.action.create',
          'Corrective action ' || v_code || ' created from ' || f.code,
          'تم إنشاء الإجراء التصحيحي ' || v_code || ' من ' || f.code, 'action', v_id, 'tenant');

  return jsonb_build_object('id', v_id, 'code', v_code);
end $$;

create or replace function api.hse_action_transition(
  p_action uuid,
  p_to text,
  p_note text,
  p_reason text,
  p_attach_evidence boolean,
  p_revision integer
) returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  a hse.corrective_actions%rowtype;
  v_actor uuid := auth.uid();
  v_membership uuid;
  v_allowed boolean;
  v_critical boolean;
  v_assignee_membership uuid;
begin
  select * into a from hse.corrective_actions where id = p_action for update;
  if not found then
    raise exception 'not_found' using errcode = 'P0002';
  end if;

  if not (private.can_access_tenant(a.tenant_id) or private.is_platform_operator()) then
    raise exception 'capability_denied' using errcode = '42501';
  end if;

  if p_revision is distinct from a.revision then
    raise exception 'stale_revision' using errcode = '40001';
  end if;

  if p_to not in ('in_progress','closure_requested','closed') then
    raise exception 'invalid_transition' using errcode = '22023';
  end if;

  if not ((a.status = 'open' and p_to = 'in_progress')
       or (a.status = 'in_progress' and p_to = 'closure_requested')
       or (a.status = 'closure_requested' and p_to in ('closed','in_progress'))) then
    raise exception 'invalid_transition' using errcode = '22023';
  end if;

  select m.id into v_membership
    from iam.memberships m
   where m.tenant_id = a.tenant_id and m.user_id = v_actor
   limit 1;

  -- The assignee is a person in the workforce directory, and the person who executes the work is
  -- whoever holds the account that directory row is linked to. A person with no account is assigned
  -- the work but cannot move it: the comparison below is null and only the capability path remains.
  select p.membership_id into v_assignee_membership
    from hse.people p
   where p.tenant_id = a.tenant_id and p.id = a.assignee_id;

  -- Independent review is an identity rule, not a capability: the assignee is
  -- refused before any capability is evaluated, so no grant can let them close
  -- their own action.
  if a.status = 'closure_requested' and v_membership is not null and v_membership = v_assignee_membership then
    raise exception 'self_closure_forbidden' using errcode = '42501';
  end if;

  if a.status in ('open','in_progress') then
    v_allowed := (v_membership is not null and v_membership = v_assignee_membership)
              or private.has_hse_permission(a.tenant_id, v_membership, 'hse.actions.manage', a.site_id, true, null, null);
  else
    -- Closure review: both capabilities, and critical/high needs the second.
    v_critical := a.priority in ('critical','high');
    v_allowed := private.has_hse_permission(a.tenant_id, v_membership, 'hse.actions.close_review', a.site_id, true, null, null)
             and (not v_critical or private.has_hse_permission(a.tenant_id, v_membership, 'hse.actions.close_review.critical', a.site_id, true, null, null));
  end if;

  if not coalesce(v_allowed, false) then
    raise exception 'capability_denied' using errcode = '42501';
  end if;

  if p_to = 'in_progress' and a.status = 'closure_requested' then
    if p_reason is null or length(btrim(p_reason)) < 5 then
      raise exception 'reason_required' using errcode = '22023';
    end if;
  end if;

  update hse.corrective_actions
     set status = p_to,
         revision = a.revision + 1,
         last_return_reason = case when p_to = 'in_progress' and a.status = 'closure_requested'
                                   then btrim(p_reason) else last_return_reason end,
         closed_date = case when p_to = 'closed' then current_date else closed_date end,
         updated_at = now()
   where id = a.id;

  insert into audit.events (tenant_id, actor_user_id, actor_person_id, actor_role, action_key,
                            action_en, action_ar, record_type, record_id, note, "before", "after", scope_kind)
  values (a.tenant_id, v_actor, v_membership, 'action_transition',
          'hse.action.transition.' || p_to,
          'Action ' || a.code || ' moved to ' || replace(p_to, '_', ' '),
          'الإجراء ' || a.code || ' انتقل إلى ' || p_to,
          'action', a.id, p_note,
          jsonb_build_object('status', a.status),
          jsonb_build_object('status', p_to), 'tenant');

  return jsonb_build_object('id', a.id, 'code', a.code, 'status', p_to, 'revision', a.revision + 1);
end $$;
revoke all on function api.hse_action_create(uuid, text, text, text, text, uuid, uuid, date) from public;
grant execute on function api.hse_action_create(uuid, text, text, text, text, uuid, uuid, date) to authenticated;
alter function api.hse_action_create(uuid, text, text, text, text, uuid, uuid, date) set search_path = '';

revoke all on function api.hse_action_transition(uuid, text, text, text, boolean, integer) from public;
revoke all on function api.hse_action_transition(uuid, text, text, text, boolean, integer) from anon;
grant execute on function api.hse_action_transition(uuid, text, text, text, boolean, integer) to authenticated;
alter function api.hse_action_transition(uuid, text, text, text, boolean, integer) set search_path = '';

commit;

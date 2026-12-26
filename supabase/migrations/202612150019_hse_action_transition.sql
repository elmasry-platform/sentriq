-- The only writer of a corrective action's status.
--
-- Three of the journey's structural rules live here rather than in a service or
-- a screen: the assignee can never close their own action, a return needs a
-- reason of at least five characters, and every transition is guarded by the
-- revision the caller last read. Capability checks are the database's own, so a
-- backend that forgets one still cannot widen a permission.
begin;

create or replace function api.hse_action_transition(
  p_action uuid,
  p_to text,
  p_note text,
  p_reason text,
  p_attach_evidence boolean,
  p_revision integer
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare
  a hse.corrective_actions%rowtype;
  v_actor uuid := auth.uid();
  v_membership uuid;
  v_allowed boolean;
  v_critical boolean;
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

  -- Independent review is an identity rule, not a capability: the assignee is
  -- refused before any capability is evaluated, so no grant can let them close
  -- their own action.
  if a.status = 'closure_requested' and v_membership is not null and v_membership = a.assignee_id then
    raise exception 'self_closure_forbidden' using errcode = '42501';
  end if;

  if a.status in ('open','in_progress') then
    v_allowed := (v_membership is not null and v_membership = a.assignee_id)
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

revoke all on function api.hse_action_transition(uuid, text, text, text, boolean, integer) from public;
grant execute on function api.hse_action_transition(uuid, text, text, text, boolean, integer) to authenticated;

commit;

-- The action history names the person who made each move. The audit row already records both the acting user and
-- the acting membership; what a reader could not do was turn that into a name, because the member directory a
-- company admin can read is narrower than the history she is allowed to see. This adds the name to the history
-- view through one small definer function, so the same history reads the same way for everyone who may read it.

create or replace function private.actor_display_name(p_user_id uuid, p_membership_id uuid)
returns text
language sql
stable
security definer
set search_path to ''
as $$
  -- Only someone who shares a company with the actor may resolve the actor to a name.
  select coalesce(
    (select coalesce(nullif(btrim(m.display_name), ''), u.email)
       from iam.memberships m
       left join auth.users u on u.id = m.user_id
      where m.id = p_membership_id
        and exists (select 1 from iam.memberships me
                     where me.user_id = private.request_actor_id()
                       and me.tenant_id = m.tenant_id
                       and me.status = 'active')),
    (select coalesce(nullif(btrim(m.display_name), ''), u.email)
       from iam.memberships m
       left join auth.users u on u.id = m.user_id
      where m.user_id = p_user_id
        and m.status = 'active'
        and exists (select 1 from iam.memberships me
                     where me.user_id = private.request_actor_id()
                       and me.tenant_id = m.tenant_id
                       and me.status = 'active')
      limit 1)
  );
$$;

comment on function private.actor_display_name(uuid, uuid) is
  'The name to show for an actor in an audit trail, resolved only inside a company the caller belongs to.';

revoke all on function private.actor_display_name(uuid, uuid) from public;
grant execute on function private.actor_display_name(uuid, uuid) to authenticated;

create or replace view api.v_action_updates with (security_invoker = true) as
select u.id,
       u.tenant_id as "workspaceId",
       u.action_id as "actionId",
       u.actor_user_id as "actorId",
       u.status,
       u.comment,
       u.created_at as at,
       -- New columns go at the end: create or replace view can only append, never reorder.
       u.actor_membership_id as "actorMembershipId",
       private.actor_display_name(u.actor_user_id, u.actor_membership_id) as "actorName"
  from hse.action_updates u;

comment on view api.v_action_updates is
  'The history of a corrective action, with the person who made each move named where the caller may know them.';

grant select on api.v_action_updates to authenticated;

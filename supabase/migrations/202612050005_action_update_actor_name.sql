-- The action history names the person who made each move. The audit row already records both the acting user and
-- the acting membership; what a reader could not do was turn that into a name, because the member directory a
-- company admin can read is narrower than the history she is allowed to see. This adds the name to the history
-- view through one small definer function that respects migration 054 email-visibility hierarchy and never
-- touches auth.users.

create or replace function private.actor_display_name(
  p_tenant_id uuid,
  p_user_id uuid,
  p_membership_id uuid
)
returns text
language sql
stable
security definer
set search_path to ''
as $$
  -- Only an active member of p_tenant_id may resolve an actor inside p_tenant_id.
  -- Display names are shared inside the tenant; raw email fallback obeys migration 054 hierarchy
  -- (self, active company_superadmin via can_manage_tenant, or company_admin reading an employee row).
  select case
    when p_tenant_id is null
      or not exists (
        select 1
          from iam.memberships me
         where me.tenant_id = p_tenant_id
           and me.user_id = private.request_actor_id()
           and me.status = 'active')
    then null
    else coalesce(
      (select coalesce(
                nullif(btrim(m.display_name), ''),
                case
                  when m.user_id = private.request_actor_id()
                    or private.can_manage_tenant(p_tenant_id)
                    or (m.member_role = 'employee' and private.is_active_company_admin(p_tenant_id))
                  then m.email
                  else null
                end)
         from iam.memberships m
        where m.tenant_id = p_tenant_id
          and m.id = p_membership_id),
      (select coalesce(
                nullif(btrim(m.display_name), ''),
                case
                  when m.user_id = private.request_actor_id()
                    or private.can_manage_tenant(p_tenant_id)
                    or (m.member_role = 'employee' and private.is_active_company_admin(p_tenant_id))
                  then m.email
                  else null
                end)
         from iam.memberships m
        where m.tenant_id = p_tenant_id
          and m.user_id = p_user_id
          and m.status = 'active'
        limit 1)
    )
  end;
$$;

comment on function private.actor_display_name(uuid, uuid, uuid) is
  'The name to show for an actor in an audit trail, resolved only inside p_tenant_id with migration 054 email hierarchy.';

revoke all on function private.actor_display_name(uuid, uuid, uuid) from public, anon, service_role;
grant execute on function private.actor_display_name(uuid, uuid, uuid) to authenticated;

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
       private.actor_display_name(u.tenant_id, u.actor_user_id, u.actor_membership_id) as "actorName"
  from hse.action_updates u;

comment on view api.v_action_updates is
  'The history of a corrective action, with the person who made each move named where the caller may know them.';

grant select on api.v_action_updates to authenticated;

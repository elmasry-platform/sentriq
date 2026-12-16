-- rollback for 202612150046: put the two-argument private.actor_display_name back.
--
-- The body, comment and ACL below are the ones the deployed database carried, read from
-- staging when the function was dropped; they were never in this repository. The argument
-- list is spelled out on every statement because the three-argument overload of the same
-- name lives next to it.
begin;

create or replace function private.actor_display_name(
  p_user_id uuid,
  p_membership_id uuid
)
returns text
language sql
stable
security definer
set search_path to ''
as $function$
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
$function$;

alter function private.actor_display_name(uuid, uuid) owner to postgres;

comment on function private.actor_display_name(uuid, uuid) is
  'The name to show for an actor in an audit trail, resolved only inside a company the caller belongs to.';

revoke all on function private.actor_display_name(uuid, uuid) from public, anon, service_role;
grant execute on function private.actor_display_name(uuid, uuid) to authenticated;

commit;

-- rollback for 202612150046: put the two-argument private.actor_display_name back.
--
-- This definition is a reconstruction. The original body was never in this repository
-- and the function exists only on the deployed database, so the text below is written
-- from what every caller of that shape passes - a tenant, no user, and a membership -
-- and delegates to the three-argument function, which is where the name resolution
-- actually lives. It restores the callable shape and the grant, not the original text.
begin;

create or replace function private.actor_display_name(p_tenant_id uuid, p_membership_id uuid)
returns text language sql stable security definer set search_path = '' as $$
  select private.actor_display_name(p_tenant_id, null::uuid, p_membership_id)
$$;

revoke all on function private.actor_display_name(uuid, uuid) from public, anon, service_role;
grant execute on function private.actor_display_name(uuid, uuid) to authenticated;

commit;

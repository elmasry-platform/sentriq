-- Rollback of 202612200035: restore the 057 body (default-allow for Sub-owners, explicit granted=false withdraws).
-- WARNING: this re-opens the five ungranted keys to every Sub-owner.
create or replace function private.platform_permission_allowed(p_key text, p_actor uuid default null::uuid)
 returns boolean
 language sql
 stable security definer
 set search_path to ''
as $function$
 select exists(select 1 from iam.platform_operators o where o.user_id=coalesce(p_actor,private.request_actor_id()) and o.active
  and (o.operator_role='owner'
   or (o.operator_role='subowner' and not exists(select 1 from iam.platform_permission_grants g
        where g.user_id=o.user_id and g.permission_key=p_key and not g.granted))))
   and (p_actor is distinct from private.request_actor_id() and p_actor is not null or private.platform_aal_ok())
$function$;
revoke all on function private.platform_permission_allowed(text,uuid) from public, anon, authenticated, service_role;

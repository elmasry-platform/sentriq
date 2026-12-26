-- Back to the history view without the actor's name.
create or replace view api.v_action_updates with (security_invoker = true) as
select id,
       tenant_id as "workspaceId",
       action_id as "actionId",
       actor_user_id as "actorId",
       status,
       comment,
       created_at as at
  from hse.action_updates;

grant select on api.v_action_updates to authenticated;

drop function if exists private.actor_display_name(uuid, uuid, uuid);

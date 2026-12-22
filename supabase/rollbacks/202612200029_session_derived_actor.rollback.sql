-- Rollback of 202612200029_session_derived_actor.
-- Drops the two session-derived functions and restores api.route_authorize as it was. The machine forms keep their
-- service_role grant; the revokes this migration added only removed grants they never had (public, anon, authenticated).
drop function if exists api.create_invitation(uuid,text,text,interval);
drop function if exists api.set_membership_status(uuid,uuid,text,text);
comment on function api.create_invitation(uuid,text,text,uuid,interval) is null;
comment on function api.accept_invitation(text,uuid) is null;
comment on function api.set_membership_status(uuid,uuid,text,uuid,text) is null;

CREATE OR REPLACE FUNCTION api.route_authorize(p_tenant uuid, p_membership uuid, p_capability text, p_action text DEFAULT 'read'::text)
 RETURNS TABLE(allowed boolean, reason_key text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare
  v_ep_allowed boolean;
  v_ep_reason text;
  v_rule_denial boolean;
  v_role_allowed boolean;
begin
  select e.allowed, e.reason_key into v_ep_allowed, v_ep_reason
    from api.effective_permission(p_membership, p_tenant, p_capability, 'company', null) e
   limit 1;

  -- The three reasons that mean a rule row refused the caller. Any other refusal is inherited_deny: no rule row exists,
  -- so the role model decides. This set is the guard's RULE_DENIALS.
  v_rule_denial := v_ep_reason = any (array['expired', 'task_deny_overrides_broader_allow', 'explicit_deny']);

  if v_ep_allowed then
    return query select true, coalesce(v_ep_reason, 'allowed');
    return;
  end if;
  if v_rule_denial then
    return query select false, v_ep_reason;
    return;
  end if;

  v_role_allowed := api.authorize(p_tenant, p_capability, p_action, null, null, null, null);
  return query select v_role_allowed, case when v_role_allowed then 'allowed' else 'inherited_deny' end;
end
$function$

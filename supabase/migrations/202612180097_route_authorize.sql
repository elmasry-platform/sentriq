-- 097: one round trip answers the route question the CapabilityGuard asks.
--
-- The guard asks two questions per guarded route, in this order: api.effective_permission (the only reader of
-- iam.company_access_rules, which can refuse on a rule row) and, when that answers inherited_deny, api.authorize (the
-- role model). On staging each of those resolves the permission catalogue for the caller, so a guarded route paid for
-- two resolutions before its handler ran.
--
-- api.route_authorize() composes the same two calls, in the same order, with the same precedence, and returns the
-- verdict plus the reason the guard reports. It reimplements nothing: it asks the two existing functions and applies the
-- guard's own rule (allow when effective_permission allows; refuse when it refuses on a rule row; otherwise the role
-- model decides). Bodies of effective_permission and authorize are untouched.
--
-- The equivalence it must keep is the guard's, not a new one:
--   allowed  = ep.allowed OR (NOT ep.refused AND authorize(...))
--   reason   = ep.reason_key when effective_permission decides, else 'inherited_deny' / 'allowed'
-- supabase/verification/202612180097_route_authorize_equivalence.sql checks exactly that, per caller and per capability.
--
-- Role: the migration runner. Rollback: supabase/rollbacks/202612180097_route_authorize.rollback.sql.
begin;

create or replace function api.route_authorize(
  p_tenant uuid,
  p_membership uuid,
  p_capability text,
  p_action text default 'read'
) returns table (allowed boolean, reason_key text)
language plpgsql stable security definer set search_path = '' as $f$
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
$f$;

revoke all on function api.route_authorize(uuid, uuid, text, text) from public, anon, service_role;
grant execute on function api.route_authorize(uuid, uuid, text, text) to authenticated;

commit;

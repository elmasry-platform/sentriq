-- api.effective_permission selected iam.memberships.membership_id, a column that
-- does not exist - the table's key is id. The statement is the first thing the
-- function runs, so the RPC raised "column r.membership_id does not exist" for
-- every caller instead of resolving a capability. The suite never exercised it,
-- which is why it survived; the lint step found it.
--
-- Only that column reference changes. The rest of the body is 005's, and the
-- empty search_path 043 set stays on the function.
begin;

create or replace function api.effective_permission(
  p_person uuid,
  p_tenant uuid,
  p_capability text,
  p_scope_type text default 'company',
  p_scope_id uuid default null
) returns table(allowed boolean, reason_key text)
language plpgsql stable security definer set search_path = '' as $$
declare
  v_deny boolean := false;
  v_task_deny boolean := false;
  v_allow boolean := false;
  v_expired boolean := false;
  v_inherited boolean := false;
  v_membership uuid;
begin
  if not (private.can_access_tenant(p_tenant) or private.is_platform_operator()) then
    raise exception 'capability_denied' using errcode = '42501';
  end if;

  select r.id into v_membership
    from iam.memberships r
   where r.tenant_id = p_tenant and r.id = p_person;

  if v_membership is null then
    return query select false, 'inherited_deny'::text;
    return;
  end if;

  select
    bool_or(coalesce(r.expires_at, 'infinity'::date) < current_date) filter (where true),
    bool_or(r.rule = 'denied' and r.scope_type = 'task'),
    bool_or(r.rule = 'denied' and r.scope_type <> 'task'),
    bool_or(r.rule = 'allowed')
  into v_expired, v_task_deny, v_deny, v_allow
    from iam.company_access_rules r
   where r.tenant_id = p_tenant
     and r.person_id = p_person
     and r.capability_key = p_capability
     and (r.scope_type = 'company'
          or (r.scope_type = p_scope_type and r.scope_id = p_scope_id)
          or (r.scope_type = 'task' and p_scope_type = 'task' and r.scope_id = p_scope_id));

  select private.has_hse_permission(p_tenant, p_person, p_capability, p_scope_id, true, null, null)
    into v_inherited;

  if coalesce(v_expired, false) then
    return query select false, 'expired'::text;
  elsif coalesce(v_task_deny, false) then
    return query select false, 'task_deny_overrides_broader_allow'::text;
  elsif coalesce(v_deny, false) then
    return query select false, 'explicit_deny'::text;
  elsif coalesce(v_allow, false) then
    return query select true, 'explicit_allow'::text;
  elsif coalesce(v_inherited, false) then
    return query select true, 'inherited_allow'::text;
  else
    return query select false, 'inherited_deny'::text;
  end if;
end $$;

commit;

-- One call for the capability envelope the workspace needs.
--
-- The client reads an items list of capability keys with an effective decision. Today it builds that from
-- 44 catalogue keys times two RPC calls per page load, and api.effective_permission answers one key at a time.
-- This function answers every key for the caller's own membership in one round trip.
--
-- It reuses private.phase1_permission_allowed rather than re-implementing the decision, so a change to the
-- authorization model cannot drift from the envelope. It resolves the caller's own active membership in
-- p_tenant and refuses when there is none, so it is not a way to read another company's decisions.
begin;

create or replace function api.my_capabilities(p_tenant uuid)
returns table (
  capability_key text,
  module_key text,
  label text,
  label_ar text,
  enabled boolean,
  can_read boolean,
  can_write boolean
)
language plpgsql
stable
security definer
set search_path = ''
as $fn$
declare
  v_membership uuid;
begin
  if p_tenant is null then
    raise exception 'validation_failed' using errcode = '22023', detail = 'p_tenant is required';
  end if;

  select m.id into v_membership
    from iam.memberships m
    join core.tenants t on t.id = m.tenant_id
   where m.tenant_id = p_tenant
     and m.user_id = auth.uid()
     and m.status = 'active'
     and t.status = 'active'
   limit 1;

  if v_membership is null then
    -- No active membership in this company, or no session at all. Never a partial list.
    raise exception 'capability_denied' using errcode = '42501';
  end if;

  return query
    select pc.permission_key,
           pc.module_key,
           pc.label,
           pc.label_ar,
           pc.enabled,
           private.phase1_permission_allowed(p_tenant, pc.permission_key, null, null, false),
           private.phase1_permission_allowed(p_tenant, pc.permission_key, null, null, true)
      from iam.permission_catalog pc
     order by pc.module_key, pc.permission_key;
end
$fn$;

revoke all on function api.my_capabilities(uuid) from public;
revoke all on function api.my_capabilities(uuid) from anon;
grant execute on function api.my_capabilities(uuid) to authenticated;

commit;

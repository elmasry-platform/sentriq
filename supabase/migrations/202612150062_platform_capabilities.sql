-- The platform workspace had no capability envelope at all.
--
-- GET /v1/me/capabilities answers from api.my_capabilities, which needs an active membership in the tenant it is
-- asked about. A platform operator cannot hold one (private.guard_operator_membership_separation), and the platform
-- workspace has no company in scope, so the owner's envelope was never answered: the journey shell read every
-- gated control in the platform workspace as denied, and the invitations screen told the owner its access was
-- read-only while api.authorize answered the same four keys true.
--
-- This answers the tenantless envelope from the same branch api.authorize already has: the four platform keys, for
-- an active operator only, with the owner alone holding platform.operators.manage. A caller with no operator row
-- gets capability_denied rather than an empty envelope, because an empty one hides the difference between a closed
-- door and a broken client. No company key is answered here.
begin;

create or replace function api.my_platform_capabilities()
returns table (
  capability_key text,
  effective text,
  reason_key text,
  scope_type text,
  scope_detail text,
  explicit_deny_reason text,
  can_read boolean,
  can_write boolean
)
language plpgsql
stable
security definer
set search_path = ''
as $fn$
begin
  if not private.is_platform_operator() then
    raise exception 'capability_denied' using errcode = '42501';
  end if;
  return query
  select k.permission_key,
         case when api.authorize(null::uuid, k.permission_key, 'write') then 'allowed' else 'denied' end,
         case when api.authorize(null::uuid, k.permission_key, 'write') then 'platform_operator' else 'no_grant' end,
         'platform',
         null::text,
         null::text,
         api.authorize(null::uuid, k.permission_key, 'read'),
         api.authorize(null::uuid, k.permission_key, 'write')
    from iam.permission_catalog k
   where k.enabled
     and k.permission_key in ('platform.workspace.access', 'platform.tenants.manage',
                              'platform.invitations.manage', 'platform.operators.manage')
   order by k.permission_key;
end
$fn$;

revoke all on function api.my_platform_capabilities() from public;
revoke all on function api.my_platform_capabilities() from anon;
grant execute on function api.my_platform_capabilities() to authenticated;

commit;

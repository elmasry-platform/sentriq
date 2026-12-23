-- Rollback of 202612230001: restore private.journey_can exactly as 202612150023 defined it.
--
-- This reopens both defects deliberately: a suspended company's superadmin regains the journey RPCs
-- (api.site_create, api.org_unit_create, api.site_update, api.org_unit_update and the rest) and
-- core.org_units becomes readable again through phase1_org_select's can_manage_structure arm, and a
-- superadmin again passes journey_can for a module the company does not hold. Use it only to undo the
-- migration, never to "fix" a caller that lost access for a legitimate reason.
begin;

create or replace function private.journey_can(p_tenant uuid, p_key text, p_site uuid default null)
returns boolean language plpgsql stable security definer set search_path = public, pg_temp as $$
declare v_membership uuid; v_role text;
begin
  if private.is_platform_operator() then return true; end if;
  select m.id, m.member_role into v_membership, v_role
    from iam.memberships m
   where m.tenant_id = p_tenant and m.user_id = auth.uid() and m.status = 'active'
   limit 1;
  if v_membership is null then return false; end if;
  if v_role = 'company_superadmin' then return true; end if;
  return coalesce(private.phase1_permission_allowed(p_tenant, p_key, p_site, null, true, null, null), false);
end $$;

revoke all on function private.journey_can(uuid, text, uuid) from public;
revoke all on function private.journey_can(uuid, text, uuid) from anon;

commit;

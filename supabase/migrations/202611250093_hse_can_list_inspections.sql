-- 093 DRAFT v2 (HSE M03/M04): api.can_list_inspections(tenant, optional site). One cheap yes/no for the caller (auth.uid() only): may this caller see at least one inspection row of this tenant?
-- Why: a member with no grant makes the list scan every row and evaluate the policy per row (19 to 96 s measured). This answer lets the app skip that list at once.
-- How: no row scan and no call of can_access_hse. One set-based check: the caller has an active membership and (is company_superadmin, or holds at least one ACTIVE allow grant
--   for one of the six list keys in any source that can_access_hse reads (role version, permission profile, member decision, legacy protected employee role), or has an active task assignment of kind review or inspection).
--   The six keys: hse.inspections.read, .review, .review.reviewer_1, .review.reviewer_2, .review.final_reviewer, .create (the keys of the five branches of the hse.inspections read policy).
--   With a site given, a grant scoped to ANOTHER site does not count (tenant, org unit, task and role-site grants still count).
-- It is a SUPERSET on purpose: deny decisions, entitlements, people scope and stage rules are not repeated here. True with zero rows is allowed. False while the policy shows rows is a defect: the matrix test compares both.
-- Nothing is changed in RLS, table grants, other functions or iam data.
create or replace function api.can_list_inspections(p_tenant_id uuid, p_site_id uuid default null)
returns boolean language plpgsql stable security definer set search_path = '' as $f$
declare
  v_me uuid; v_role text;
  v_keys constant text[] := array['hse.inspections.read', 'hse.inspections.review', 'hse.inspections.review.reviewer_1',
                                  'hse.inspections.review.reviewer_2', 'hse.inspections.review.final_reviewer', 'hse.inspections.create'];
begin
  if auth.uid() is null or p_tenant_id is null then return false; end if;
  select m.id, m.member_role into v_me, v_role from iam.memberships m
   where m.tenant_id = p_tenant_id and m.user_id = auth.uid() and m.status = 'active';
  if v_me is null then return false; end if;
  if v_role = 'company_superadmin' then return true; end if;
  if exists (
    select 1 from iam.member_permission_decisions d
     where d.tenant_id = p_tenant_id and d.membership_id = v_me and d.permission_key = any (v_keys)
       and d.decision = 'allow' and d.status = 'active' and d.starts_at <= now() and (d.ends_at is null or now() < d.ends_at)
       and (d.can_read or d.can_write)
       and (p_site_id is null or d.scope_kind <> 'site' or d.site_id = p_site_id)
  ) then return true; end if;
  if exists (
    select 1 from iam.membership_roles mr
      join iam.roles r on r.id = mr.role_id and r.active
      join iam.role_versions rv on rv.tenant_id = mr.tenant_id and rv.id = mr.role_version_id and rv.role_id = mr.role_id and rv.status = 'published'
      join iam.role_version_permissions rp on rp.role_version_id = rv.id and rp.permission_key = any (v_keys)
     where mr.tenant_id = p_tenant_id and mr.membership_id = v_me and mr.revoked_at is null and mr.starts_at <= now() and (mr.ends_at is null or now() < mr.ends_at)
       and (rp.can_read or rp.can_write)
  ) then return true; end if;
  if exists (
    select 1 from iam.membership_permission_profiles mp
      join iam.permission_profiles p on p.tenant_id = mp.tenant_id and p.id = mp.profile_id and p.active and p.role_family = mp.role_family
      join iam.permission_profile_versions pv on pv.tenant_id = mp.tenant_id and pv.id = mp.profile_version_id and pv.profile_id = p.id
      join iam.permission_profile_permissions pp on pp.tenant_id = p.tenant_id and pp.profile_version_id = pv.id and pp.permission_key = any (v_keys)
     where mp.tenant_id = p_tenant_id and mp.membership_id = v_me and mp.is_current
       and (pp.can_read or pp.can_write)
       and (p_site_id is null or pp.scope_kind <> 'site' or pp.site_id = p_site_id)
  ) then return true; end if;
  if exists (
    select 1 from iam.membership_roles mr
      join iam.roles r on r.id = mr.role_id and r.tenant_id is null and r.protected and r.role_family = 'employee' and r.active
      join iam.role_permissions rp on rp.role_id = r.id and rp.permission_key = any (v_keys) and rp.active
     where mr.tenant_id = p_tenant_id and mr.membership_id = v_me and mr.role_version_id is null and mr.revoked_at is null
       and mr.starts_at <= now() and (mr.ends_at is null or now() < mr.ends_at)
       and (rp.can_read or rp.can_write)
  ) then return true; end if;
  return exists (select 1 from iam.task_assignments ta
                  where ta.tenant_id = p_tenant_id and ta.membership_id = v_me and ta.active and ta.task_kind in ('review', 'inspection')
                    and (p_site_id is null or ta.site_id is null or ta.site_id = p_site_id));
end $f$;
revoke all on function api.can_list_inspections(uuid, uuid) from public, anon;
grant execute on function api.can_list_inspections(uuid, uuid) to authenticated;

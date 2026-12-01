-- 202611250101 hse_assigned_only_route. Adds api.is_assigned_only_inspection_reader (definer, boolean for the caller: only task-assigned inspection access in this tenant).
-- Creates functions only: no table, policy, iam.roles or role_permissions change, no INSERT/UPDATE/DELETE inside the functions.
-- Rollback: drop the function(s) (rollback file sha256 first 12: 9ea6b249958e). Plain body below this header sha256 first 12: 198981293624. Apply order 099, 100, 101; roll back 101, 100 first, then 099.
-- 100 DRAFT (scratch only, NOT applied, NOT in any branch). verified on scratch PG16 superuser only.
-- api.is_assigned_only_inspection_reader(tenant): true only when the caller can see inspections ONLY through task assignments.
-- Why: api.list_assigned_inspections returns only the caller's assigned tasks. For a caller with any other read path the
-- normal list must be used, or rows are missing (measured: u12 with an extra site read grant sees 5,000 rows, 098b returns 300).
-- Rule, from the permission model (no role names): FALSE if the caller has any active source that can give one of the six list keys
-- outside a task scope: member decision allow with scope_kind <> 'assigned_task', published role version permission, current
-- permission profile permission, legacy protected employee role permission, or member_role company_superadmin.
-- TRUE only if none of those exist AND the caller has an active task assignment (kind review or inspection) in the tenant.
-- It is a superset on purpose, like can_list_inspections (093): deny decisions are not read, so a denied caller is routed to the normal list.
-- Not mirrored: the legacy branch of private.has_hse_permission (iam.member_permissions and any active role_permissions). The SELECT policy does not use it (it calls can_access_hse = phase1_permission_allowed OR legacy_global_hse_permission_allowed). Read from code, untested.
-- Definer helper: needs an owner yes. No RLS change, no iam data change.
create or replace function api.is_assigned_only_inspection_reader(p_tenant_id uuid)
returns boolean language plpgsql stable security definer set search_path = '' as $f$
declare
  v_me uuid; v_role text;
  v_keys constant text[] := array['hse.inspections.read', 'hse.inspections.review', 'hse.inspections.review.reviewer_1',
                                  'hse.inspections.review.reviewer_2', 'hse.inspections.review.final_reviewer', 'hse.inspections.create'];
begin
  if auth.uid() is null or p_tenant_id is null then return false; end if;
  select m.id, m.member_role into v_me, v_role from iam.memberships m
   where m.tenant_id = p_tenant_id and m.user_id = auth.uid() and m.status = 'active';
  if v_me is null or v_role = 'company_superadmin' then return false; end if;
  if exists (
    select 1 from iam.member_permission_decisions d
     where d.tenant_id = p_tenant_id and d.membership_id = v_me and d.permission_key = any (v_keys)
       and d.decision = 'allow' and d.status = 'active' and d.starts_at <= now() and (d.ends_at is null or now() < d.ends_at)
       and (d.can_read or d.can_write) and (d.scope_kind <> 'assigned_task' or d.task_id is null)
  ) then return false; end if;
  if exists (
    select 1 from iam.membership_roles mr
      join iam.roles r on r.id = mr.role_id and r.active
      join iam.role_versions rv on rv.tenant_id = mr.tenant_id and rv.id = mr.role_version_id and rv.role_id = mr.role_id and rv.status = 'published'
      join iam.role_version_permissions rp on rp.role_version_id = rv.id and rp.permission_key = any (v_keys)
     where mr.tenant_id = p_tenant_id and mr.membership_id = v_me and mr.revoked_at is null and mr.starts_at <= now() and (mr.ends_at is null or now() < mr.ends_at)
       and (rp.can_read or rp.can_write)
  ) then return false; end if;
  if exists (
    select 1 from iam.membership_permission_profiles mp
      join iam.permission_profiles p on p.tenant_id = mp.tenant_id and p.id = mp.profile_id and p.active and p.role_family = mp.role_family
      join iam.permission_profile_versions pv on pv.tenant_id = mp.tenant_id and pv.id = mp.profile_version_id and pv.profile_id = p.id
      join iam.permission_profile_permissions pp on pp.tenant_id = p.tenant_id and pp.profile_version_id = pv.id and pp.permission_key = any (v_keys)
     where mp.tenant_id = p_tenant_id and mp.membership_id = v_me and mp.is_current and (pp.can_read or pp.can_write)
  ) then return false; end if;
  if exists (
    select 1 from iam.membership_roles mr
      join iam.roles r on r.id = mr.role_id and r.tenant_id is null and r.protected and r.role_family = 'employee' and r.active
      join iam.role_permissions rp on rp.role_id = r.id and rp.permission_key = any (v_keys) and rp.active
     where mr.tenant_id = p_tenant_id and mr.membership_id = v_me and mr.role_version_id is null and mr.revoked_at is null
       and mr.starts_at <= now() and (mr.ends_at is null or now() < mr.ends_at) and (rp.can_read or rp.can_write)
  ) then return false; end if;
  return exists (select 1 from iam.task_assignments ta
                  where ta.tenant_id = p_tenant_id and ta.membership_id = v_me and ta.active and ta.task_kind in ('review', 'inspection'));
end $f$;
revoke all on function api.is_assigned_only_inspection_reader(uuid) from public, anon;
grant execute on function api.is_assigned_only_inspection_reader(uuid) to authenticated;

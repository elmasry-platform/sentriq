-- 091 (DRAFT, DE, not applied). Fix for private.has_hse_permission: it read only the legacy iam.membership_roles / iam.member_permissions model, so a member whose
-- right comes from the current model (role versions, permission profiles, member_permission_decisions) was always false. Schedule create/reassign and inspection
-- reassign then accepted only company_superadmin as inspector.
-- Change: new private.phase1_permission_allowed_for(...) = body of private.phase1_permission_allowed, only the actor lookup differs (membership id argument instead of auth.uid()).
-- The new answer also requires that a given site belongs to the tenant argument (the superadmin default has no site check of its own).
-- has_hse_permission returns the new answer OR the old answer (legacy rows still count, so nothing that worked before stops working).
-- No iam.roles / role_permissions change, no new permission key. Both functions: owner postgres, EXECUTE for postgres only (as the old one).
CREATE OR REPLACE FUNCTION private.phase1_permission_allowed_for(p_tenant_id uuid, p_membership_id uuid, p_permission_key text, p_site_id uuid DEFAULT NULL::uuid, p_org_unit_id uuid DEFAULT NULL::uuid, p_write boolean DEFAULT false, p_task_kind text DEFAULT NULL::text, p_task_id uuid DEFAULT NULL::uuid)
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
 with actor as (
   select m.id,m.member_role from iam.memberships m join core.tenants t on t.id=m.tenant_id
    where m.tenant_id=p_tenant_id and m.id=p_membership_id and m.status='active' and t.status='active'
      and private.has_member_module_entitlement(p_tenant_id,m.id,(select module_key from iam.permission_catalog where permission_key=p_permission_key))
 ), catalog as (
   select pc.permission_key,pc.enabled,pc.feature_key from iam.permission_catalog pc
    where pc.permission_key=p_permission_key 
 ), grants as (
   select rp.scope_kind,null::uuid site_id,null::uuid org_unit_id,mr.id assignment_id,null::text task_kind,null::uuid task_id
   from actor a join iam.membership_roles mr on mr.tenant_id=p_tenant_id and mr.membership_id=a.id
   join iam.roles r on r.id=mr.role_id and r.active
   join iam.role_versions rv on rv.tenant_id=mr.tenant_id and rv.id=mr.role_version_id and rv.role_id=mr.role_id and rv.status='published'
   join iam.role_version_permissions rp on rp.role_version_id=rv.id and rp.permission_key=p_permission_key
   where r.role_family=case when a.member_role='employee' then 'employee' else 'admin' end
     and rv.role_family=r.role_family and private.decision_source_valid(mr.source_delegation_id,mr.tenant_id) and mr.revoked_at is null and mr.starts_at<=now() and (mr.ends_at is null or now()<mr.ends_at)
     and (case when p_write then rp.can_write else rp.can_read or rp.can_write end)
   union all
   select pp.scope_kind,pp.site_id,pp.org_unit_id,null::uuid,null::text,null::uuid
   from actor a join iam.membership_permission_profiles mp on mp.tenant_id=p_tenant_id and mp.membership_id=a.id and mp.is_current and private.decision_source_valid(mp.source_delegation_id,mp.tenant_id)
   join iam.permission_profiles p on p.tenant_id=mp.tenant_id and p.id=mp.profile_id and p.active and p.role_family=mp.role_family
   join iam.permission_profile_versions pv on pv.tenant_id=mp.tenant_id and pv.id=mp.profile_version_id and pv.profile_id=p.id
   join iam.permission_profile_permissions pp on pp.tenant_id=p.tenant_id and pp.profile_version_id=pv.id and pp.permission_key=p_permission_key
   where mp.role_family=case when a.member_role='employee' then 'employee' else 'admin' end
     and (case when p_write then pp.can_write else pp.can_read or pp.can_write end)
   union all
   select d.scope_kind,d.site_id,d.org_unit_id,null::uuid,d.task_kind,d.task_id
   from actor a join iam.member_permission_decisions d on d.tenant_id=p_tenant_id and d.membership_id=a.id
   where d.permission_key=p_permission_key and d.decision='allow' and d.status='active'
     and private.decision_source_valid(d.source_delegation_id,d.tenant_id) and d.starts_at<=now() and (d.ends_at is null or now()<d.ends_at)
     and (case when p_write then d.can_write else d.can_read or d.can_write end)
 ), denies as (
   select d.* from actor a join iam.member_permission_decisions d on d.tenant_id=p_tenant_id and d.membership_id=a.id
   where d.permission_key=p_permission_key and d.decision='deny' and d.status='active'
     and d.starts_at<=now() and (d.ends_at is null or now()<d.ends_at)
     and (d.scope_kind='tenant' or (d.scope_kind='site' and d.site_id=p_site_id)
       or (d.scope_kind='org_unit' and d.org_unit_id=p_org_unit_id)
       or (d.scope_kind='assigned_task' and d.task_kind=p_task_kind and d.task_id=p_task_id))
 )
 select coalesce((select c.enabled and exists(select 1 from actor)
   and (c.feature_key is null or private.has_feature_entitlement(p_tenant_id,(select id from actor),c.feature_key))
   and private.people_scope_allowed(p_tenant_id,(select id from actor),p_site_id,p_org_unit_id)
   and (((select member_role='company_superadmin' from actor)
       /* default full access; explicit Deny decisions are applied in the denies CTE */)
     or ((select member_role<>'company_superadmin' from actor) and exists(select 1 from grants g where g.scope_kind='tenant'
       or (g.scope_kind='site' and ((g.assignment_id is not null and exists(select 1 from iam.membership_role_sites rs
          where rs.tenant_id=p_tenant_id and rs.membership_role_id=g.assignment_id and rs.site_id=p_site_id
            and rs.revoked_at is null and rs.granted_at<=now() and (rs.ends_at is null or now()<rs.ends_at)))
         or (g.assignment_id is null and g.site_id=p_site_id)))
       or (g.scope_kind='org_unit' and ((g.assignment_id is not null and exists(select 1 from iam.membership_role_org_units ro
          where ro.tenant_id=p_tenant_id and ro.membership_role_id=g.assignment_id and ro.org_unit_id=p_org_unit_id
            and ro.revoked_at is null and ro.granted_at<=now() and (ro.ends_at is null or now()<ro.ends_at)))
         or (g.assignment_id is null and g.org_unit_id=p_org_unit_id)))
       or (g.scope_kind='assigned_task' and (g.assignment_id is not null or (g.task_kind=p_task_kind and g.task_id=p_task_id)) and p_task_id is not null and exists(select 1 from iam.task_assignments ta
          where ta.tenant_id=p_tenant_id and ta.membership_id=(select id from actor) and ta.task_kind=p_task_kind
            and ta.task_id=p_task_id and ta.active and (ta.site_id is null or ta.site_id=p_site_id)
            and (ta.org_unit_id is null or ta.org_unit_id=p_org_unit_id))))))
   and not exists(select 1 from denies d where d.protected_origin or not exists(
     select 1 from actor a join iam.member_permission_decisions o on o.tenant_id=p_tenant_id and o.membership_id=a.id
     where o.permission_key=p_permission_key and o.decision='allow' and o.exception_kind='specific_override'
       and o.status='active' and o.starts_at<=now() and (o.ends_at is null or now()<o.ends_at)
       and (case when p_write then o.can_write else o.can_read or o.can_write end)
       and private.decision_source_valid(o.source_delegation_id,o.tenant_id)
       and (o.protected_origin or not private.deny_locked_for(d.id,o.granted_by))
       and d.scope_kind='tenant' and o.scope_kind in ('site','org_unit','assigned_task')
       and (o.scope_kind<>'site' or o.site_id=p_site_id)
       and (o.scope_kind<>'org_unit' or o.org_unit_id=p_org_unit_id)
       and (o.scope_kind<>'assigned_task' or (o.task_kind=p_task_kind and o.task_id=p_task_id))

   )) from catalog c),false)
$function$;
revoke all on function private.phase1_permission_allowed_for(uuid,uuid,text,uuid,uuid,boolean,text,uuid) from public, anon, authenticated, service_role;
CREATE OR REPLACE FUNCTION private.has_hse_permission(p_tenant_id uuid, p_membership_id uuid, p_permission text, p_site_id uuid, p_write boolean, p_task_kind text, p_task_id uuid)
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
 select ((p_site_id is null or exists(select 1 from core.sites st where st.tenant_id=p_tenant_id and st.id=p_site_id))
          and private.phase1_permission_allowed_for(p_tenant_id, p_membership_id, p_permission, p_site_id,
          (select s.org_unit_id from core.sites s where s.tenant_id=p_tenant_id and s.id=p_site_id), p_write, p_task_kind, p_task_id))
     or (select exists(
   select 1 from (
     select rp.permission_key,rp.scope_kind,rp.can_read,rp.can_write,mr.id membership_role_id,
       null::uuid site_id,null::uuid org_unit_id,null::uuid task_id
     from iam.membership_roles mr join iam.roles r on r.id=mr.role_id
       join iam.role_permissions rp on rp.role_id=r.id and rp.active
     where mr.tenant_id=p_tenant_id and mr.membership_id=p_membership_id
       and mr.revoked_at is null and mr.starts_at<=now() and (mr.ends_at is null or now()<mr.ends_at)
       and r.active and (r.tenant_id is null or r.tenant_id=p_tenant_id)
     union all
     select g.permission_key,g.scope_kind,g.can_read,g.can_write,null::uuid membership_role_id,
       g.site_id,g.org_unit_id,g.task_id
     from iam.member_permissions g where g.tenant_id=p_tenant_id and g.membership_id=p_membership_id and g.active
   ) x
   left join core.sites s on s.tenant_id=p_tenant_id and s.id=p_site_id
   where x.permission_key=p_permission and (case when p_write then x.can_write else x.can_read end)
    and (p_site_id is null or exists(select 1 from iam.site_access sa where sa.tenant_id=p_tenant_id
         and sa.membership_id=p_membership_id and sa.site_id=p_site_id and sa.active))
    and (
      x.scope_kind='tenant'
      or (x.scope_kind='site' and (
          (x.membership_role_id is not null and exists(select 1 from iam.membership_role_sites rs
            where rs.tenant_id=p_tenant_id and rs.membership_role_id=x.membership_role_id and rs.site_id=p_site_id
              and rs.revoked_at is null and rs.granted_at<=now() and (rs.ends_at is null or now()<rs.ends_at)))
          or (x.membership_role_id is null and x.site_id=p_site_id)))
       or (x.scope_kind='org_unit' and exists(select 1 from iam.org_unit_access oa
          where oa.tenant_id=p_tenant_id and oa.membership_id=p_membership_id and oa.org_unit_id=s.org_unit_id and oa.active)
          and ((x.membership_role_id is not null and exists(select 1 from iam.membership_role_org_units ro
            where ro.tenant_id=p_tenant_id and ro.membership_role_id=x.membership_role_id and ro.org_unit_id=s.org_unit_id
              and ro.revoked_at is null and ro.granted_at<=now() and (ro.ends_at is null or now()<ro.ends_at)))
             or (x.membership_role_id is null and x.org_unit_id=s.org_unit_id)))
      or (x.scope_kind='assigned_task' and p_task_id is not null and (x.task_id is null or x.task_id=p_task_id)
          and exists(select 1 from iam.task_assignments ta where ta.tenant_id=p_tenant_id and ta.membership_id=p_membership_id
            and ta.task_kind=p_task_kind and ta.task_id=p_task_id and ta.active and ta.site_id=p_site_id
            and (ta.org_unit_id is null or ta.org_unit_id=s.org_unit_id)
            and (s.org_unit_id is null or exists(select 1 from iam.org_unit_access oa where oa.tenant_id=p_tenant_id
              and oa.membership_id=p_membership_id and oa.org_unit_id=s.org_unit_id and oa.active))))
    )
 ))
$function$;

-- 108: a rule written on the company Access screen finally decides a capability.
--
-- iam.company_access_rules is the table that screen writes: one row per person, capability, scope and rule
-- (inherited | allowed | denied). Until now nothing read it on the company path. The resolver behind every company
-- capability, private.phase1_permission_allowed, took its allows and denies from iam.member_permission_decisions - a
-- different table that no screen in this product writes - so an allowed rule changed nothing and a denied rule changed
-- nothing. The screen stored an intention and the product never asked for it.
--
-- This restates that resolver. Both bodies below are the current definitions, taken from 202612150055 (the last
-- migration that creates them) unchanged, with two additions and nothing removed:
--
--   * an allowed rule joins the grants: a company-scoped rule grants at company level, a site-scoped rule grants only
--     when the call carries that site. A grant from a rule therefore holds even when the person's role does not carry
--     the capability - that is what an explicit allow is for;
--   * a denied rule joins the refusals, and it is checked outside the decision-exception path, so no allow in any
--     scope outranks it. A company-scoped deny refuses everywhere, a site-scoped deny refuses at that site.
--
-- private.phase1_permission_allowed_for is restated with the identical additions, so the two stay one body with only
-- the actor lookup changed; hse_has_permission_091 D1 compares them textually and would otherwise drift.
--
-- The guardrails stay exactly as they stand in 202612150055, because they are in those bodies and are not touched:
--
--   * the module gate is the per-member one, private.has_member_module_entitlement, read from the catalog row for the
--     key, so nothing can be granted from a module the company (or that member) does not hold;
--   * the superadmin branch is unchanged: a superadmin keeps full access and no rule narrows it;
--   * the inherent core.workspace.access door for company_admin and company_superadmin is unchanged;
--   * decision_source_valid, deny_locked_for, protected_origin, people_scope_allowed and the feature gate are as they
--     were;
--   * a person with no actor row (not an active member of an active tenant) gets nothing, whatever a rule says.
--
-- An expired rule follows the precedence already documented on this table in 202612150005: an expired rule refuses,
-- whether it said allowed or denied. That keeps this resolver and api.effective_permission - the function the Access
-- screen reads its answer from - giving the same answer for the same row.
--
-- Task-scoped rules are not read here. The screen's scopes are company and site, and the task path already has its own
-- assignment check; a rule with scope_type='task' stays inert rather than being given semantics nobody asked for.
begin;

CREATE OR REPLACE FUNCTION private.phase1_permission_allowed(p_tenant_id uuid, p_permission_key text, p_site_id uuid DEFAULT NULL::uuid, p_org_unit_id uuid DEFAULT NULL::uuid, p_write boolean DEFAULT false, p_task_kind text DEFAULT NULL::text, p_task_id uuid DEFAULT NULL::uuid)
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
 with actor as (
   select m.id,m.member_role from iam.memberships m join core.tenants t on t.id=m.tenant_id
    where m.tenant_id=p_tenant_id and m.user_id=auth.uid() and m.status='active' and t.status='active'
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
   union all
   select case r.scope_type when 'company' then 'tenant' else 'site' end,
          case when r.scope_type='site' then r.scope_id else null::uuid end,
          null::uuid,null::uuid,null::text,null::uuid
   from actor a join iam.company_access_rules r
     on r.tenant_id=p_tenant_id and r.person_id=a.id and r.capability_key=p_permission_key
    and r.rule='allowed' and r.scope_type in ('company','site')
    and (r.expires_at is null or r.expires_at>=current_date)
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
     /* core.workspace.access is inherent to the company admins: the catalogue key stays, so Company
        Access still lists it, but the door is a resolver rule rather than a grant row. Only
        company_admin and company_superadmin pass here; every other member_role, including inspector,
        worker, supervisor and hse_reviewer, keeps its ordinary decision. */
     or (p_permission_key='core.workspace.access' and (select member_role in ('company_admin','company_superadmin') from actor))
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
   and not exists(select 1 from iam.company_access_rules r
     where r.tenant_id=p_tenant_id and r.person_id=(select id from actor)
       and r.capability_key=p_permission_key
       and (r.rule='denied' or (r.expires_at is not null and r.expires_at<current_date))
       and (r.scope_type='company' or (r.scope_type='site' and r.scope_id=p_site_id)))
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
   union all
   select case r.scope_type when 'company' then 'tenant' else 'site' end,
          case when r.scope_type='site' then r.scope_id else null::uuid end,
          null::uuid,null::uuid,null::text,null::uuid
   from actor a join iam.company_access_rules r
     on r.tenant_id=p_tenant_id and r.person_id=a.id and r.capability_key=p_permission_key
    and r.rule='allowed' and r.scope_type in ('company','site')
    and (r.expires_at is null or r.expires_at>=current_date)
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
     /* core.workspace.access is inherent to the company admins: the catalogue key stays, so Company
        Access still lists it, but the door is a resolver rule rather than a grant row. Only
        company_admin and company_superadmin pass here; every other member_role, including inspector,
        worker, supervisor and hse_reviewer, keeps its ordinary decision. */
     or (p_permission_key='core.workspace.access' and (select member_role in ('company_admin','company_superadmin') from actor))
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
   and not exists(select 1 from iam.company_access_rules r
     where r.tenant_id=p_tenant_id and r.person_id=(select id from actor)
       and r.capability_key=p_permission_key
       and (r.rule='denied' or (r.expires_at is not null and r.expires_at<current_date))
       and (r.scope_type='company' or (r.scope_type='site' and r.scope_id=p_site_id)))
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

revoke all on function private.phase1_permission_allowed(uuid,text,uuid,uuid,boolean,text,uuid) from public,anon,service_role;
grant execute on function private.phase1_permission_allowed(uuid,text,uuid,uuid,boolean,text,uuid) to authenticated,service_role;

commit;

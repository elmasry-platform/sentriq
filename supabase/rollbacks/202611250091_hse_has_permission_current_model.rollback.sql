-- rollback of 091: restore the old has_hse_permission body, drop the new function. No data touched.
CREATE OR REPLACE FUNCTION private.has_hse_permission(p_tenant_id uuid, p_membership_id uuid, p_permission text, p_site_id uuid, p_write boolean, p_task_kind text, p_task_id uuid)
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
 select exists(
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
 );
$function$;
drop function if exists private.phase1_permission_allowed_for(uuid,uuid,text,uuid,uuid,boolean,text,uuid);

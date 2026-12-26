-- Rollback for 202612150065_invitation_default_attach_on_inviter_authority.
-- Restores the pre-change definition of private.apply_invitation_phase1_defaults exactly as it stood
-- in 202611250040: the profile attach runs as the accepting member, so it raises
-- 42501 explicit_assignment_source_required whenever the company has a default profile.
CREATE OR REPLACE FUNCTION private.apply_invitation_phase1_defaults()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_membership uuid;v_family text;v_default record;
begin
 if new.accepted_at is null or old.accepted_at is not null then return new;end if;
 select m.id into v_membership from iam.memberships m where m.tenant_id=new.tenant_id
  and m.user_id=new.accepted_by and m.status='active' and m.member_role=new.intended_level;
 if v_membership is null then raise exception 'accepted_membership_missing' using errcode='23514';end if;
 if new.intended_level='company_superadmin' then
  insert into iam.superadmin_capability_limits(tenant_id,membership_id,capability_key,can_use,can_delegate,set_by,reason)
  select new.tenant_id,v_membership,l.permission_key,l.can_use,l.can_delegate,l.set_by,l.reason
   from iam.superadmin_invitation_limits l where l.tenant_id=new.tenant_id and l.invitation_id=new.id
  on conflict(tenant_id,membership_id,capability_key) do update set can_use=excluded.can_use,can_delegate=excluded.can_delegate,set_by=excluded.set_by,reason=excluded.reason,updated_at=now();
  -- Restrictions on catalog permissions become explicit Direct Deny decisions (the
  -- evaluator no longer reads capability limits for catalog keys).
  perform set_config('sentriq.invitation_restriction_deny','on',true);
  insert into iam.member_permission_decisions(tenant_id,membership_id,permission_key,decision,scope_kind,can_read,can_write,status,granted_by,reason)
  select new.tenant_id,v_membership,l.permission_key,'deny','tenant',false,false,'active',l.set_by,
   left('Superadmin invitation restriction: '||coalesce(l.reason,'no reason recorded'),500)
   from iam.superadmin_invitation_limits l join iam.permission_catalog pc on pc.permission_key=l.permission_key and pc.enabled
   where l.tenant_id=new.tenant_id and l.invitation_id=new.id and not l.can_use
    and not exists(select 1 from iam.member_permission_decisions d where d.tenant_id=new.tenant_id and d.membership_id=v_membership
      and d.permission_key=l.permission_key and d.decision='deny' and d.scope_kind='tenant' and d.status='active');
  perform set_config('sentriq.invitation_restriction_deny','off',true);
  update iam.superadmin_invitation_limits set invitation_id=null,membership_id=v_membership where tenant_id=new.tenant_id and invitation_id=new.id;
  return new;
 end if;
 v_family:=case when new.intended_level='employee' then 'employee' else 'admin' end;
 select d.profile_id,d.profile_version_id,d.source_delegation_id into v_default from iam.permission_profile_defaults d
 join iam.permission_profiles p on p.tenant_id=d.tenant_id and p.id=d.profile_id and p.active and p.role_family=d.role_family
 join iam.permission_profile_versions v on v.tenant_id=d.tenant_id and v.id=d.profile_version_id and v.profile_id=p.id
 where d.tenant_id=new.tenant_id and d.role_family=v_family
  and private.decision_source_valid(d.source_delegation_id,d.tenant_id);
 if v_default.profile_id is not null then
  update iam.membership_permission_profiles set is_current=false where tenant_id=new.tenant_id and membership_id=v_membership and is_current;
  insert into iam.membership_permission_profiles(tenant_id,membership_id,role_family,profile_id,profile_version_id,source,assigned_by,is_current,source_delegation_id)
  values(new.tenant_id,v_membership,v_family,v_default.profile_id,v_default.profile_version_id,'invitation_default',new.invited_by,true,v_default.source_delegation_id);
 end if;
 return new;
end $function$;

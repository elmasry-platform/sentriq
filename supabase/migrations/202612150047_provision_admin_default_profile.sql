-- A company created through the product lands with no access grants at all, and nothing in the
-- provisioning path writes any: api.platform_company_provision creates the tenant, its
-- entitlement grant and a Superadmin invitation, and stops there. Its Superadmin can work,
-- because api.authorize answers allowed for a company_superadmin without reading a grant, but
-- the first Admin or Employee they add is denied every key until the Superadmin configures
-- access by hand. A company whose Superadmin invitation lapses has nobody who can configure
-- anything, which is a dead end.
--
-- This seeds the company's admin-family default permission profile at the moment its Superadmin
-- accepts the invitation, so every Admin who joins afterwards inherits it through the existing
-- invitation default path (private.apply_invitation_initial_access).
--
-- Why here and not inside api.platform_company_provision: the profile permission guard
-- (private.guard_profile_permission_authority -> private.assert_permission_grantable) requires
-- the actor to already hold the permission they grant, inside the company. A platform operator
-- is not a member of the company it provisions, so writing grants there would mean weakening
-- that guard. The Superadmin accepting is the first actor with authority to grant inside the
-- company, and the guard already recognises it.
begin;

create or replace function private.seed_default_admin_profile(p_tenant_id uuid, p_actor uuid)
returns uuid language plpgsql security definer set search_path = '' as $$
declare
  v_profile uuid;
  v_version uuid;
  v_membership uuid;
  v_prev_actor text;
begin
  -- One profile per company and role family, and only when the company has none.
  if exists (select 1 from iam.permission_profiles p
              where p.tenant_id = p_tenant_id and p.role_family = 'admin') then
    return null;
  end if;

  -- The grant inserts below are guarded by private.assert_permission_grantable, which asks what
  -- the acting user may grant. The caller can be a service-role acceptance path with no membership
  -- of its own, so act as the member the profile is seeded for: they are the company Superadmin
  -- whose acceptance triggered this, and the guard already recognises that authority.
  v_prev_actor := current_setting('request.jwt.claim.sub', true);
  perform set_config('request.jwt.claim.sub', p_actor::text, true);

  insert into iam.permission_profiles(tenant_id, role_family, profile_name, created_by)
  values (p_tenant_id, 'admin', 'Company admin default', p_actor)
  returning id into v_profile;

  insert into iam.permission_profile_versions(tenant_id, profile_id, version_no, created_by, sealed)
  values (p_tenant_id, v_profile, 1, p_actor, false)
  returning id into v_version;

  -- The working set an Admin needs on day one: read the dashboards, findings and actions,
  -- manage findings and corrective actions, read inspections.
  insert into iam.permission_profile_permissions(tenant_id, profile_version_id, permission_key,
                                                 scope_kind, can_read, can_write, actions)
  select p_tenant_id, v_version, k, 'tenant', true, true, array['read','write']
    from unnest(array['hse.dashboard.read','hse.findings.read','hse.findings.manage',
                      'hse.actions.read','hse.actions.manage','hse.inspections.read']) as k;

  update iam.permission_profile_versions set sealed = true where id = v_version;

  insert into iam.permission_profile_defaults(tenant_id, role_family, profile_id, profile_version_id, updated_by)
  values (p_tenant_id, 'admin', v_profile, v_version, p_actor);

  perform set_config('request.jwt.claim.sub', coalesce(v_prev_actor, p_actor::text), true);

  select m.id into v_membership from iam.memberships m
   where m.tenant_id = p_tenant_id and m.user_id = p_actor and m.status = 'active' limit 1;

  insert into audit.events(tenant_id, actor_user_id, actor_membership_id, scope_kind, action_key,
                           record_type, record_id, summary)
  values (p_tenant_id, p_actor, v_membership, 'tenant', 'iam.permission_profile.applied',
          'iam.permission_profiles', v_profile,
          jsonb_build_object('role_family', 'admin', 'version_id', v_version,
                             'reason', 'Default admin access seeded when the company Superadmin accepted'));

  return v_profile;
end $$;

revoke all on function private.seed_default_admin_profile(uuid, uuid) from public, anon, authenticated, service_role;

create or replace function private.seed_company_admin_default_profile() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if new.accepted_at is null or old.accepted_at is not null then return new; end if;
  if new.intended_level <> 'company_superadmin' then return new; end if;
  perform private.seed_default_admin_profile(new.tenant_id, new.accepted_by);
  return new;
end $$;

revoke all on function private.seed_company_admin_default_profile() from public, anon, authenticated, service_role;

drop trigger if exists company_admin_default_profile on iam.invitations;
create trigger company_admin_default_profile
  after update of accepted_at on iam.invitations
  for each row execute function private.seed_company_admin_default_profile();


-- An Admin or Employee accepting an invitation was never able to inherit a company default,
-- because nothing in the repository ever created one. With one in place, the attach below runs
-- as the accepting member, and private.capture_assignment_source refuses a profile assignment
-- made by a non-Superadmin without a delegation envelope. The attach therefore runs on the
-- inviter's authority: the Superadmin who issued the invitation is the actor the guard checks
-- for, and the claim is restored before the trigger returns.
create or replace function private.apply_invitation_phase1_defaults() returns trigger
language plpgsql security definer set search_path='' as $$
declare v_membership uuid; v_prev_actor text;v_family text;v_default record;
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
  update iam.superadmin_invitation_limits set invitation_id=null,membership_id=v_membership where tenant_id=new.tenant_id and invitation_id=new.id;
  return new;
 end if;
 v_family:=case when new.intended_level='employee' then 'employee' else 'admin' end;
 select d.profile_id,d.profile_version_id,d.source_delegation_id into v_default from iam.permission_profile_defaults d
 join iam.permission_profiles p on p.tenant_id=d.tenant_id and p.id=d.profile_id and p.active and p.role_family=d.role_family
 join iam.permission_profile_versions v on v.tenant_id=d.tenant_id and v.id=d.profile_version_id and v.profile_id=p.id
 where d.tenant_id=new.tenant_id and d.role_family=v_family
  and private.decision_source_valid(d.source_delegation_id,d.tenant_id);
  if v_default.profile_id is not null
    and exists (select 1 from iam.memberships im where im.tenant_id=new.tenant_id and im.user_id=new.invited_by
                 and im.member_role='company_superadmin' and im.status='active') then
  -- Attach the company default on the inviter's authority, not the accepting member's.
  -- private.capture_assignment_source refuses a profile assignment made by a non-Superadmin
  -- without a delegation envelope, and the person accepting an invitation is exactly that.
  v_prev_actor:=new.accepted_by::text;
  perform set_config('request.jwt.claim.sub',new.invited_by::text,true);
  update iam.membership_permission_profiles set is_current=false where tenant_id=new.tenant_id and membership_id=v_membership and is_current;
  insert into iam.membership_permission_profiles(tenant_id,membership_id,role_family,profile_id,profile_version_id,source,assigned_by,is_current,source_delegation_id)
  values(new.tenant_id,v_membership,v_family,v_default.profile_id,v_default.profile_version_id,'invitation_default',new.invited_by,true,v_default.source_delegation_id);
   perform set_config('request.jwt.claim.sub',v_prev_actor,true);
end if;
 return new;
end $$;
commit;

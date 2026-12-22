-- 154: a member exception that is not given an end date ends a year out.
--
-- core.entitlement_grants.expires_at is NOT NULL with check (starts_at < expires_at), but
-- api.platform_set_member_entitlement (202611250040) passes p_expires_at straight through and defaults it to
-- null. So the ordinary call - the one that omits an end date - raised a not-null violation and no exception
-- was ever written. The module-grant path already resolves a missing end date to a year (202612200036); this is
-- the same rule applied to the same kind of object: a grant nobody dates ends in a year, and a permanent one
-- says so with an explicit far date, which leaves both the intent and the audit trail in the row.
--
-- Nothing else moves: same signature, same guard, same audit event, same privileges. The constraint is not
-- touched.
begin;

create or replace function api.platform_set_member_entitlement(
 p_tenant_id uuid, p_membership_id uuid, p_module_key text, p_feature_key text, p_reason text,
 p_can_use boolean default true, p_can_delegate boolean default false,
 p_starts_at timestamptz default null, p_expires_at timestamptz default null
) returns uuid language plpgsql security definer set search_path='' as $$
declare v_actor uuid:=auth.uid(); v_target iam.memberships%rowtype; v_id uuid; v_start timestamptz:=coalesce(p_starts_at,now());
        v_expires timestamptz:=coalesce(p_expires_at, now()+interval '1 year');
begin
 if v_actor is null or not private.is_platform_operator() or not private.platform_permission_allowed('member.entitlements')
  or ((p_module_key is not null)::integer+(p_feature_key is not null)::integer)<>1
  or p_can_use is null or p_can_delegate is null or (p_can_delegate and not p_can_use)
  or p_reason is null or length(btrim(p_reason)) not between 3 and 500
  or (v_expires<=v_start) then
  raise exception 'platform_member_entitlement_not_authorized' using errcode='42501';
 end if;
 select * into v_target from iam.memberships where tenant_id=p_tenant_id and id=p_membership_id and status='active';
 if v_target.id is null or v_target.user_id=v_actor
   or not exists(select 1 from core.tenants where id=p_tenant_id and status='active') then
  raise exception 'platform_member_entitlement_target_invalid' using errcode='22023'; end if;
 if p_module_key is not null and not exists(select 1 from core.modules where module_key=p_module_key and enabled) then
  raise exception 'module_disabled_or_unknown' using errcode='22023'; end if;
 if p_feature_key is not null and not exists(select 1 from core.features where feature_key=p_feature_key and enabled) then
  raise exception 'feature_disabled_or_unknown' using errcode='22023'; end if;
 perform pg_advisory_xact_lock(hashtextextended('sentriq-member-entitlement:'||p_tenant_id::text||':'||p_membership_id::text,0));
 insert into core.entitlement_grants(tenant_id,module_key,feature_key,membership_id,starts_at,expires_at,granted_by,reason,
   billing_treatment,can_use,can_delegate)
 values(p_tenant_id,p_module_key,p_feature_key,p_membership_id,v_start,v_expires,v_actor,btrim(p_reason),
   'platform_absorbed',p_can_use,p_can_delegate) returning id into v_id;
 insert into audit.events(tenant_id,actor_user_id,scope_kind,action_key,record_type,record_id,summary)
 values(p_tenant_id,v_actor,'tenant','iam.platform.member_entitlement.set','core.entitlement_grants',v_id,
  jsonb_build_object('target_membership_id',p_membership_id,'module_key',p_module_key,'feature_key',p_feature_key,
   'can_use',p_can_use,'can_delegate',p_can_delegate,'starts_at',v_start,'expires_at',v_expires,'reason',btrim(p_reason)));
 return v_id;
end $$;

commit;

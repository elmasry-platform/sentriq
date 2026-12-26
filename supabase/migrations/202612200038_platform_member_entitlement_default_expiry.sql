-- 154: a member exception must be given an end date, and is refused by name when it is not.
--
-- His 24 Nov 19:38 message, section 2B: an individual entitlement must "Support a start date and expiration
-- date, including a permanent grant where permitted." Permanent is optional there and gated on permission, not
-- the default for every grant. core.entitlement_grants cannot express it at all - expires_at is NOT NULL with
-- check (starts_at < expires_at) and there is no permanent flag - so permanence is not permitted today, and
-- that is a product question rather than something this RPC may answer.
--
-- api.platform_set_member_entitlement (202611250040) passed p_expires_at straight through, so the ordinary call
-- that omits an end date raised a bare not-null violation from the insert. This replaces that with an explicit
-- refusal under its own name before anything is written. No invented default: a caller that forgets the date is
-- told, rather than silently receiving a grant that ends on a date nobody chose.
--
-- Nothing else moves: same signature, same guard, same audit event, same privileges, same constraint.
begin;

create or replace function api.platform_set_member_entitlement(
 p_tenant_id uuid, p_membership_id uuid, p_module_key text, p_feature_key text, p_reason text,
 p_can_use boolean default true, p_can_delegate boolean default false,
 p_starts_at timestamptz default null, p_expires_at timestamptz default null
) returns uuid language plpgsql security definer set search_path='' as $$
declare v_actor uuid:=auth.uid(); v_target iam.memberships%rowtype; v_id uuid; v_start timestamptz:=coalesce(p_starts_at,now());
begin
 if v_actor is null or not private.is_platform_operator() or not private.platform_permission_allowed('member.entitlements')
  or ((p_module_key is not null)::integer+(p_feature_key is not null)::integer)<>1
  or p_can_use is null or p_can_delegate is null or (p_can_delegate and not p_can_use)
  or p_reason is null or length(btrim(p_reason)) not between 3 and 500
  or (p_expires_at is not null and p_expires_at<=v_start) then
  raise exception 'platform_member_entitlement_not_authorized' using errcode='42501';
 end if;
 if p_expires_at is null then
  raise exception 'platform_member_entitlement_expiry_required' using errcode='22023';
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
 values(p_tenant_id,p_module_key,p_feature_key,p_membership_id,v_start,p_expires_at,v_actor,btrim(p_reason),
   'platform_absorbed',p_can_use,p_can_delegate) returning id into v_id;
 insert into audit.events(tenant_id,actor_user_id,scope_kind,action_key,record_type,record_id,summary)
 values(p_tenant_id,v_actor,'tenant','iam.platform.member_entitlement.set','core.entitlement_grants',v_id,
  jsonb_build_object('target_membership_id',p_membership_id,'module_key',p_module_key,'feature_key',p_feature_key,
   'can_use',p_can_use,'can_delegate',p_can_delegate,'starts_at',v_start,'expires_at',p_expires_at,'reason',btrim(p_reason)));
 return v_id;
end $$;

commit;

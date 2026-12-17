-- The platform portfolio and the operator roster must answer every column the contract promises.
--
-- Both reads go through security-definer RPCs because the base tables are closed to the caller: core.tenants
-- carries platform_company_read_audit_boundary USING (NOT private.is_platform_operator()) and
-- iam.platform_operators has row level security on with no SELECT policy, so the invoker-side views
-- api.v_platform_companies and api.v_platform_operators answer nothing for the operator they are meant for.
--
-- The RPCs themselves answered a reduced row (id, name, status, created_at, member_count, industry_label),
-- so a platform screen served from them would show blank codes, timezones, superadmin emails, module counts
-- and operator names. This returns the columns CompanyDto and OperatorDto already promise. The page limits,
-- the operator check, the audit row and the audit boundary are all unchanged.
begin;

create or replace function api.platform_list_companies(p_limit integer default 50, p_offset integer default 0)
returns jsonb language plpgsql security definer set search_path to ''
as $function$
declare v_rows jsonb;v_event bigint;
begin
 if not private.is_platform_operator() then raise exception 'platform_read_not_authorized' using errcode='42501';end if;
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 10000 then
  raise exception 'platform_read_page_invalid' using errcode='22023';end if;
 select coalesce(jsonb_agg(to_jsonb(page)),'[]'::jsonb) into v_rows from (
  select t.id,t.code,t.name,t.name_ar,t.legal_name,t.registration_number,t.industry_label,t.industry_ar,
         t.region,t.region_ar,t.timezone,t.active_since,t.status,t.primary_superadmin_email,t.profile_complete,
         (select count(*) from core.tenant_entitlements e where e.tenant_id=t.id and e.state='enabled') as active_module_count,
         (select count(*) from iam.memberships m where m.tenant_id=t.id and m.status='active') as member_count,
         t.created_at
   from core.tenants t order by t.name, t.id limit p_limit offset p_offset) page;
 insert into audit.events(tenant_id,actor_user_id,scope_kind,action_key,record_type,summary)
 values(null,private.request_actor_id(),'platform','platform.companies.list','core.tenants',
  jsonb_build_object('limit',p_limit,'offset',p_offset,'returned',jsonb_array_length(v_rows))) returning id into v_event;
 return jsonb_build_object('rows',v_rows,'limit',p_limit,'offset',p_offset,'audit_event_id',v_event);
end $function$;

create or replace function api.platform_operator_roster(p_limit integer default 50, p_offset integer default 0)
returns jsonb language plpgsql security definer set search_path to ''
as $function$
declare v_rows jsonb;v_event bigint;
begin
 if not private.is_platform_operator() then raise exception 'platform_read_not_authorized' using errcode='42501';end if;
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 10000 then
  raise exception 'platform_read_page_invalid' using errcode='22023';end if;
 select coalesce(jsonb_agg(to_jsonb(page)),'[]'::jsonb) into v_rows from (
  select po.user_id,po.name,po.name_ar,coalesce(po.email,u.email) as email,po.operator_role,po.mfa_status,
         po.active,po.created_by,po.created_at,po.deactivated_at,po.last_action_en,po.last_action_ar
    from iam.platform_operators po
    left join auth.users u on u.id=po.user_id
   order by po.created_at, po.user_id limit p_limit offset p_offset) page;
 insert into audit.events(tenant_id,actor_user_id,scope_kind,action_key,record_type,summary)
 values(null,private.request_actor_id(),'platform','platform.operators.list','iam.platform_operators',
  jsonb_build_object('limit',p_limit,'offset',p_offset,'returned',jsonb_array_length(v_rows))) returning id into v_event;
 return jsonb_build_object('rows',v_rows,'limit',p_limit,'offset',p_offset,'audit_event_id',v_event);
end $function$;

commit;

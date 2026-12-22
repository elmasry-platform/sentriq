-- Rollback of 202612200034: restore the asserted default and the three surfaces that echoed the column.
-- WARNING: this restores the false "verified_aal2" display for operators with no factor.
alter table iam.platform_operators alter column mfa_status set default 'verified_aal2';
comment on column iam.platform_operators.mfa_status is null;

create or replace view api.v_platform_operators with (security_invoker = true) as
select o.user_id as id, o.name, o.name_ar, o.email, o.operator_role as role,
       o.mfa_status,
       case when o.active then 'active' else 'deactivated' end as status,
       o.created_at as added_at, o.last_action_en, o.last_action_ar
  from iam.platform_operators o
 where auth.uid() is not null
   and private.is_platform_operator();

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

drop function if exists private.platform_operator_mfa_status(uuid);

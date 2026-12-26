-- rollback for 202612150030: restore the English-only views, the exception
-- function as 028 left it, and drop the Arabic columns.
begin;

create or replace view api.v_company_access_rules with (security_invoker = true) as
select r.id, r.tenant_id as "workspaceId", r.person_id, r.capability_key,
       c.label as capability_label, c.label as capability_label_ar,
       r.scope_type,
       case r.scope_type
         when 'company' then 'Whole company'
         when 'site' then (select s.name from core.sites s where s.id = r.scope_id)
         else (select a.code from hse.corrective_actions a where a.id = r.scope_id)
       end as scope_detail,
       case r.scope_type
         when 'company' then 'الشركة بالكامل'
         when 'site' then (select s.name_ar from core.sites s where s.id = r.scope_id)
         else (select a.code from hse.corrective_actions a where a.id = r.scope_id)
       end as scope_detail_ar,
       r.rule, r.explicit_deny_reason, r.explicit_deny_reason_ar
  from iam.company_access_rules r
  join iam.permission_catalog c on c.permission_key = r.capability_key;

create or replace view api.v_company_entitlements with (security_invoker = true) as
select e.id, e.tenant_id, e.module_key, m.label as name, m.label as name_ar,
       e.state, e.duration_days, e.granted_date, e.expires_date
  from core.tenant_entitlements e
  left join core.modules m on m.module_key = e.module_key;

create or replace function api.platform_exception_create(
  p_tenant uuid, p_target_person uuid, p_capability_name text, p_rationale text,
  p_expires_date date, p_target_email text default null
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v iam.superadmin_exceptions%rowtype; v_person uuid; v_n integer;
begin
  if not private.is_platform_operator() then raise exception 'capability_denied' using errcode='42501'; end if;
  if p_rationale is null or length(btrim(p_rationale)) = 0 then
    raise exception 'rationale_required' using errcode='22023';
  end if;
  if p_expires_date is null or p_expires_date < current_date then
    raise exception 'expiry_in_past' using errcode='22023';
  end if;
  if (p_target_person is null) = (p_target_email is null or length(btrim(p_target_email)) = 0) then
    raise exception 'validation_failed' using errcode='22023',
      detail='give exactly one of p_target_person or p_target_email';
  end if;
  if p_target_person is not null then
    if not exists (select 1 from iam.memberships where id = p_target_person and tenant_id = p_tenant) then
      raise exception 'person_not_found' using errcode='P0002';
    end if;
    v_person := p_target_person;
  else
    -- An ended row for the same address does not make the person ambiguous.
    select count(*), (array_agg(id))[1] into v_n, v_person from iam.memberships
     where tenant_id = p_tenant and lower(email) = lower(btrim(p_target_email)) and status = 'active';
    if v_n = 0 then
      select count(*), (array_agg(id))[1] into v_n, v_person from iam.memberships
       where tenant_id = p_tenant and lower(email) = lower(btrim(p_target_email));
    end if;
    if v_n = 0 then raise exception 'person_not_found' using errcode='P0002'; end if;
    if v_n > 1 then raise exception 'ambiguous_person' using errcode='22023'; end if;
  end if;
  insert into iam.superadmin_exceptions(tenant_id, target_person_id, target_person_name,
                                        capability_name, rationale, expires_date, configured_by)
  values (p_tenant, v_person,
          (select display_name from iam.memberships where id = v_person),
          btrim(p_capability_name), btrim(p_rationale), p_expires_date, auth.uid())
  returning * into v;
  return jsonb_build_object('id', v.id, 'targetPersonId', v.target_person_id,
                            'targetPersonName', v.target_person_name,
                            'capabilityName', v.capability_name, 'rationale', v.rationale,
                            'expiresDate', v.expires_date, 'configuredBy', v.configured_by,
                            'active', v.active);
end $$;

drop view if exists api.v_superadmin_exceptions;

create or replace view api.v_superadmin_exceptions
with (security_invoker = true) as
select e.id, e.tenant_id, e.target_person_id, e.target_person_name,
       e.capability_name, e.capability_name_ar, e.rationale, e.expires_date,
       e.configured_by, e.active
  from iam.superadmin_exceptions e;

revoke all on api.v_superadmin_exceptions from anon;
grant select on api.v_superadmin_exceptions to authenticated;

revoke all on function api.platform_exception_create(uuid,uuid,text,text,date,text) from public;
grant execute on function api.platform_exception_create(uuid,uuid,text,text,date,text) to authenticated;

alter table iam.permission_catalog drop column if exists label_ar;
alter table core.modules drop column if exists label_ar;
alter table core.features drop column if exists label_ar;

commit;

-- 110: the company Access screen can finally write the rule it shows.
--
-- iam.company_access_rules could be read and changed but never created: 202612150016 revokes insert, update and
-- delete from authenticated and anon, and the only writer, api.set_company_access_rule, opens with
-- "select * into v ... where id = p_rule for update" - it changes a row that already exists. Nothing in the product
-- inserts one, so the screen could only ever edit rows put there by hand. 108 made the resolver honour those rows; this
-- gives them a way to exist.
--
-- One function over the existing table, on the existing unique key. It invents no second table and no second resolver:
--
--   * company scope carries no target, site and task scope carry theirs, and the target is checked against the tenant;
--   * 'inherited' is the absence of a rule, so it deletes the row rather than storing a third state;
--   * 'denied' requires its reason, which the table's own check constraint already demands;
--   * expiry is stored as given, and an expired row refuses - the precedence 202612150005 documents and
--     api.effective_permission already answers;
--   * the capability must be in the catalogue and the person must be a membership of that company.
--
-- Authority is the catalogue's own key: only a holder of iam.access_rules.manage can call it, checked through
-- private.journey_can, the same gate the other company RPCs use. The table stays unwritable from the client: the
-- revokes from 202612150016 are restated at the end so a later grant cannot quietly reopen them.
--
-- No subject restriction is added. Whether a Superadmin may be the subject of a deny row is the platform owner's
-- decision and is not taken here; today's table and RPC accept it, and so does this.
begin;

create or replace function api.company_access_rule_set(
  p_tenant_id uuid, p_person_id uuid, p_capability_key text, p_scope_type text,
  p_scope_id uuid default null, p_rule text default 'inherited',
  p_reason text default null, p_expires_at date default null
) returns jsonb language plpgsql security definer set search_path = '' as $$
declare v_id uuid;
begin
  if not private.journey_can(p_tenant_id, 'iam.access_rules.manage') then
    raise exception 'capability_denied' using errcode = '42501';
  end if;
  if p_scope_type is null or p_scope_type not in ('company','site','task') then
    raise exception 'validation_failed' using errcode = '22023', detail = 'p_scope_type must be company, site or task';
  end if;
  if p_rule is null or p_rule not in ('inherited','allowed','denied') then
    raise exception 'validation_failed' using errcode = '22023', detail = 'p_rule must be inherited, allowed or denied';
  end if;
  if p_scope_type = 'company' and p_scope_id is not null then
    raise exception 'validation_failed' using errcode = '22023', detail = 'a company-scoped rule carries no target';
  end if;
  if p_scope_type <> 'company' and p_scope_id is null then
    raise exception 'validation_failed' using errcode = '22023', detail = 'a site or task rule needs its target';
  end if;
  if p_rule = 'denied' and (p_reason is null or length(btrim(p_reason)) = 0) then
    raise exception 'deny_reason_required' using errcode = '22023';
  end if;
  if not exists (select 1 from iam.permission_catalog c where c.permission_key = p_capability_key) then
    raise exception 'not_found' using errcode = 'P0002', detail = 'unknown capability';
  end if;
  if not exists (select 1 from iam.memberships m where m.id = p_person_id and m.tenant_id = p_tenant_id) then
    raise exception 'not_found' using errcode = 'P0002', detail = 'the person is not a member of this company';
  end if;
  if p_scope_type = 'site' and not exists (select 1 from core.sites s where s.id = p_scope_id and s.tenant_id = p_tenant_id) then
    raise exception 'site_not_in_tenant' using errcode = '22023';
  end if;
  if p_scope_type = 'task' and not exists (select 1 from hse.corrective_actions a where a.id = p_scope_id and a.tenant_id = p_tenant_id) then
    raise exception 'not_found' using errcode = 'P0002', detail = 'the task is not in this company';
  end if;

  select r.id into v_id
    from iam.company_access_rules r
   where r.tenant_id = p_tenant_id and r.person_id = p_person_id and r.capability_key = p_capability_key
     and r.scope_type = p_scope_type and r.scope_id is not distinct from p_scope_id;

  if p_rule = 'inherited' then
    if v_id is not null then
      delete from iam.company_access_rules where id = v_id;
    end if;
    return jsonb_build_object('personId', p_person_id, 'capabilityKey', p_capability_key, 'scopeType', p_scope_type,
                              'scopeId', p_scope_id, 'rule', 'inherited', 'deleted', v_id is not null);
  end if;

  if v_id is null then
    insert into iam.company_access_rules(tenant_id, person_id, capability_key, scope_type, scope_id, rule,
                                         explicit_deny_reason, expires_at, created_by)
    values (p_tenant_id, p_person_id, p_capability_key, p_scope_type, p_scope_id, p_rule,
            case when p_rule = 'denied' then btrim(p_reason) else null end, p_expires_at, auth.uid())
    returning id into v_id;
  else
    update iam.company_access_rules
       set rule = p_rule,
           explicit_deny_reason = case when p_rule = 'denied' then btrim(p_reason) else null end,
           expires_at = p_expires_at
     where id = v_id;
  end if;

  return jsonb_build_object('id', v_id, 'personId', p_person_id, 'capabilityKey', p_capability_key,
                            'scopeType', p_scope_type, 'scopeId', p_scope_id, 'rule', p_rule,
                            'expiresAt', p_expires_at, 'deleted', false);
end $$;

revoke all on function api.company_access_rule_set(uuid,uuid,text,text,uuid,text,text,date) from public, anon, service_role;
grant execute on function api.company_access_rule_set(uuid,uuid,text,text,uuid,text,text,date) to authenticated;

revoke insert, update, delete, truncate on iam.company_access_rules from authenticated, anon;

commit;

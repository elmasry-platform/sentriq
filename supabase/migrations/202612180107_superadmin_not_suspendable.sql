-- 107: a company Superadmin is never suspendable, and suspend finally works at all.
--
-- Two defects met in api.person_set_status. The function accepted only 'active' and 'inactive', while the API in front
-- of it sends 'suspended' - so every suspend attempt failed as validation_failed before it touched a row, for every
-- person, not only for Superadmins. And nothing in the path looked at the person's company role, so the screen offered
-- Suspend on a Superadmin and the database would have accepted it.
--
-- The rule is the platform owner's, as he stated it: a Superadmin is never suspendable. This is not a last-Superadmin
-- guard - a company may hold several active Superadmins at once - it is the role itself. Deactivating a Superadmin is
-- done by changing the role first and then suspending the person; until then the answer is superadmin_not_suspendable,
-- which the screen shows as its own sentence rather than as a generic validation failure.
--
-- 'suspended' is accepted here as the same state as 'inactive', so the action the screen offers is the action the
-- database performs.
begin;

create or replace function api.person_set_status(p_tenant_id uuid, p_person_id uuid, p_status text)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v hse.people%rowtype;
begin
  if not private.journey_can(p_tenant_id, 'iam.members.lifecycle') then
    raise exception 'capability_denied' using errcode='42501';
  end if;
  if p_status not in ('active','inactive','suspended') then
    raise exception 'validation_failed' using errcode='22023', detail='p_status must be active, inactive or suspended';
  end if;
  select * into v from hse.people where id = p_person_id and tenant_id = p_tenant_id;
  if not found then raise exception 'not_found' using errcode='P0002'; end if;
  if p_status <> 'active' and v.membership_role = 'company_superadmin' then
    raise exception 'superadmin_not_suspendable' using errcode='42501';
  end if;
  update hse.people
     set status = case when p_status = 'active' then 'active' else 'inactive' end
   where id = p_person_id and tenant_id = p_tenant_id
   returning * into v;
  return jsonb_build_object('id', v.id, 'status', v.status);
end $$;

revoke all on function api.person_set_status(uuid, uuid, text) from public;
grant execute on function api.person_set_status(uuid, uuid, text) to authenticated;

commit;

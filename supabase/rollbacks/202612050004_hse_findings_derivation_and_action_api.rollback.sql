-- Rollback for 202612050004_hse_findings_derivation_and_action_api.
-- Restores private.guard_action_update() and updates_read to their 202611240001/202611190001 definitions
-- and drops what this migration created. Derived findings and created actions remain in tables as data.

drop trigger if exists inspection_derive_findings on hse.inspections;

drop function if exists api.action_comment(uuid, uuid, text);
drop function if exists api.action_update(uuid, uuid, integer, text, uuid, timestamptz, timestamptz, timestamptz);
drop function if exists api.action_create(uuid, uuid, uuid, text, text, text, timestamptz, timestamptz, timestamptz);

drop function if exists private.derive_findings_on_submit();
drop function if exists private.derive_inspection_findings(uuid, uuid, uuid);
drop function if exists private.insert_derived_finding(uuid, uuid, uuid, text, text, text, text, uuid);
drop function if exists private.finding_priority(jsonb, jsonb);

create or replace function private.guard_action_update() returns trigger
language plpgsql security definer set search_path='' as $$
declare v_manage boolean; v_assigned boolean; v_closure boolean;
begin
  v_manage:=private.can_access_hse(old.tenant_id,'hse.actions.manage',old.site_id,true);
  if v_manage then return new; end if;
  v_closure:=private.can_access_hse(old.tenant_id,'hse.actions.close_review',old.site_id,true);
  v_assigned:=private.can_access_hse(old.tenant_id,'hse.actions.update_assigned',old.site_id,true,'action',old.id);
  if v_closure and old.status='closure_requested' and new.status in ('closed','in_progress') then
    if (to_jsonb(new)-array['status','revision','updated_at']) is distinct from (to_jsonb(old)-array['status','revision','updated_at']) then
      raise exception 'closure reviewers can only approve or return closure' using errcode='42501'; end if;
  elsif v_assigned then
    if (to_jsonb(new)-array['status','revision','updated_at']) is distinct from (to_jsonb(old)-array['status','revision','updated_at'])
      or not ((old.status='open' and new.status='in_progress')
        or (old.status='in_progress' and new.status='closure_requested')
        or (old.status='closure_requested' and new.status='in_progress') or new.status=old.status) then
      raise exception 'assigned action fields or transition are restricted' using errcode='42501';
    end if;
  else
    raise exception 'insufficient_privilege' using errcode='42501';
  end if;
  return new;
end $$;
revoke all on function private.guard_action_update() from public, anon, authenticated, service_role;

drop policy if exists updates_read on hse.action_updates;
create policy updates_read on hse.action_updates for select to authenticated using (
  exists (select 1 from hse.corrective_actions a where a.tenant_id=action_updates.tenant_id and a.id=action_updates.action_id
    and (private.can_access_hse(action_updates.tenant_id,'hse.actions.read',a.site_id,false,'action',a.id)
      or private.can_access_hse(action_updates.tenant_id,'hse.actions.update_assigned',a.site_id,false,'action',a.id))));

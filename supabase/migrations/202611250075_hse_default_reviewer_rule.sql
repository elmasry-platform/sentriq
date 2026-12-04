-- 075 (HSE M04, DRAFT, DE): default reviewer rule. Sending an inspection (draft or returned -> submitted) is blocked unless an independent default reviewer exists.
-- Rule (product rule as passed on by Main, not an authority in itself): a default reviewer is a member who holds hse.inspections.review.final_reviewer (by role or direct grant, active, with site access),
-- has an ACTIVE membership in the same company, and is NOT the inspector of the inspection and NOT the person who sends it. Admin or superadmin membership alone does not count.
-- Employees, admins and superadmins are all candidates, but an admin or superadmin counts ONLY with an explicit final_reviewer grant (a direct allow decision with write: tenant, site or this inspection). The default full access of a superadmin does not count. Role path: only an employee-family role carries this key today, so for admins the direct decision is the only explicit grant (a permission profile is not counted for admins: not built, say so).
-- If none qualifies the send is refused with no_independent_reviewer (SY001, so the name reaches the sync result and the api error). The text for the user is shown by the app from this code (the DB has no message catalog).
-- A NULL user (no session, or inspector membership not found) is simply left out of the exclusion list: it never blocks a send by itself. (The 062 guard refuses a send without a session before this trigger runs.)
-- No iam.roles or role_permissions change. The helpers are internal: no grant to authenticated (the trigger is a definer function). Rollback: 202611250075_hse_default_reviewer_rule.rollback.sql.
-- The key test uses private.can_access_hse (same engine as review decide), evaluated for each candidate in turn with the session user set temporarily and put back before returning.
create or replace function private.eligible_default_reviewers(p_tenant_id uuid, p_site_id uuid, p_inspection_id uuid, p_exclude_users uuid[] default '{}', p_limit integer default null)
returns setof uuid language plpgsql volatile security definer set search_path = '' as $f$
declare m record; v_sub text := current_setting('request.jwt.claim.sub', true); v_claims text := current_setting('request.jwt.claims', true); v_n integer := 0; v_ex uuid[] := array_remove(coalesce(p_exclude_users, '{}'), null);
begin
  for m in select x.id, x.user_id, x.member_role from iam.memberships x
            where x.tenant_id = p_tenant_id and x.status = 'active'
              and not (x.user_id = any (v_ex)) order by x.id loop
    perform set_config('request.jwt.claim.sub', m.user_id::text, true);
    perform set_config('request.jwt.claims', '', true);
    -- an admin or superadmin counts only with an EXPLICIT grant (a direct allow decision with write for this key: tenant, this site, or this inspection as assigned task).
    -- The engine gives a superadmin default access: that default must not count. Employees need no extra proof (their access always comes from a grant).
    if m.member_role <> 'employee' and not exists (select 1 from iam.member_permission_decisions d
         where d.tenant_id = p_tenant_id and d.membership_id = m.id and d.permission_key = 'hse.inspections.review.final_reviewer'
           and d.decision = 'allow' and d.status = 'active' and d.can_write and d.starts_at <= now() and (d.ends_at is null or now() < d.ends_at)
           and (d.scope_kind = 'tenant' or (d.scope_kind = 'site' and d.site_id = p_site_id)
                or (d.scope_kind = 'assigned_task' and d.task_kind = 'review' and d.task_id = p_inspection_id))) then
      continue;
    end if;
    if private.can_access_hse(p_tenant_id, 'hse.inspections.review.final_reviewer', p_site_id, true, 'review', p_inspection_id) then
      v_n := v_n + 1;
      return next m.id;
      exit when p_limit is not null and v_n >= p_limit;
    end if;
  end loop;
  perform set_config('request.jwt.claim.sub', coalesce(v_sub, ''), true);
  perform set_config('request.jwt.claims', coalesce(v_claims, ''), true);
  return;
end $f$;
create or replace function private.eligible_default_reviewer_count(p_tenant_id uuid, p_site_id uuid, p_inspection_id uuid, p_exclude_users uuid[] default '{}')
returns integer language sql volatile security definer set search_path = '' as $f$
  select count(*)::integer from private.eligible_default_reviewers(p_tenant_id, p_site_id, p_inspection_id, p_exclude_users, null)
$f$;
-- "at least one": stops at the first match
create or replace function private.has_default_reviewer(p_tenant_id uuid, p_site_id uuid, p_inspection_id uuid, p_exclude_users uuid[] default '{}')
returns boolean language sql volatile security definer set search_path = '' as $f$
  select exists (select 1 from private.eligible_default_reviewers(p_tenant_id, p_site_id, p_inspection_id, p_exclude_users, 1))
$f$;
revoke all on function private.eligible_default_reviewers(uuid, uuid, uuid, uuid[], integer) from public, anon, authenticated;
revoke all on function private.eligible_default_reviewer_count(uuid, uuid, uuid, uuid[]) from public, anon, authenticated;
revoke all on function private.has_default_reviewer(uuid, uuid, uuid, uuid[]) from public, anon, authenticated;

create or replace function private.guard_inspection_default_reviewer() returns trigger language plpgsql security definer set search_path = '' as $f$
declare v_insp_user uuid;
begin
  if old.status in ('draft', 'returned') and new.status in ('submitted', 'approved') then
    select m.user_id into v_insp_user from iam.memberships m where m.id = new.inspector_membership_id and m.tenant_id = new.tenant_id;
    if not private.has_default_reviewer(new.tenant_id, new.site_id, new.id, array_remove(array[v_insp_user, auth.uid()], null)) then
      raise exception 'no_independent_reviewer' using errcode = 'SY001',
        detail = jsonb_build_array(private.form_err('no_independent_reviewer'))::text,
        hint = 'No independent reviewer is available. Ask the company to add a member with the final reviewer permission and access to this site, other than the inspector.';
    end if;
  end if;
  return new;
end $f$;
revoke all on function private.guard_inspection_default_reviewer() from public, anon, authenticated;
-- sorts after inspection_update_guard (062) so the 062 checks and the plan run first
create trigger inspection_update_reviewer_075 before update on hse.inspections for each row execute function private.guard_inspection_default_reviewer();

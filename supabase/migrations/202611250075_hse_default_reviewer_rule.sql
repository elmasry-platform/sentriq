-- 075 (HSE M04, DRAFT, DE): default reviewer rule. Sending an inspection (draft or returned -> submitted) is blocked unless an independent default reviewer exists.
-- Rule (product rule as passed on by Main, not an authority in itself): a default reviewer is a member who holds hse.inspections.review.final_reviewer (by role or direct grant, active, with site access),
-- has an ACTIVE membership in the same company, and is NOT the inspector of the inspection and NOT the person who sends it. Admin or superadmin membership alone does not count.
-- If none qualifies the send is refused with no_independent_reviewer (SY001 on the sync/resubmit path so the name reaches the sync result and the api error, 23514 not used because sync maps only SY001 names).
-- No iam.roles or role_permissions change. The helper is shared: one list function and one count function. Rollback: 202611250075_hse_default_reviewer_rule.rollback.sql.
-- The test of "holds the key" is the same engine the review decision uses (private.can_access_hse), evaluated for each candidate in turn, so role versions, site scope, task scope and explicit denies all count the same way.
-- Only employee memberships are candidates: the final_reviewer role belongs to the employee family, and a superadmin or admin is not a reviewer just by being an admin (the engine gives superadmins default access, which must not count here).
-- The caller's session user is put back before returning.
create or replace function private.eligible_default_reviewers(p_tenant_id uuid, p_site_id uuid, p_inspection_id uuid, p_exclude_users uuid[] default '{}')
returns setof uuid language plpgsql volatile security definer set search_path = '' as $f$
declare m record; v_sub text := current_setting('request.jwt.claim.sub', true); v_claims text := current_setting('request.jwt.claims', true);
begin
  for m in select x.id, x.user_id from iam.memberships x
            where x.tenant_id = p_tenant_id and x.status = 'active' and x.member_role = 'employee'
              and not (x.user_id = any (coalesce(p_exclude_users, '{}'))) order by x.id loop
    perform set_config('request.jwt.claim.sub', m.user_id::text, true);
    perform set_config('request.jwt.claims', '', true);
    if private.can_access_hse(p_tenant_id, 'hse.inspections.review.final_reviewer', p_site_id, true, 'review', p_inspection_id) then
      perform set_config('request.jwt.claim.sub', coalesce(v_sub, ''), true);
      perform set_config('request.jwt.claims', coalesce(v_claims, ''), true);
      return next m.id;
    end if;
  end loop;
  perform set_config('request.jwt.claim.sub', coalesce(v_sub, ''), true);
  perform set_config('request.jwt.claims', coalesce(v_claims, ''), true);
  return;
end $f$;
create or replace function private.eligible_default_reviewer_count(p_tenant_id uuid, p_site_id uuid, p_inspection_id uuid, p_exclude_users uuid[] default '{}')
returns integer language sql volatile security definer set search_path = '' as $f$
  select count(*)::integer from private.eligible_default_reviewers(p_tenant_id, p_site_id, p_inspection_id, p_exclude_users)
$f$;
revoke all on function private.eligible_default_reviewers(uuid, uuid, uuid, uuid[]) from public, anon, authenticated;
revoke all on function private.eligible_default_reviewer_count(uuid, uuid, uuid, uuid[]) from public, anon, authenticated;
grant execute on function private.eligible_default_reviewers(uuid, uuid, uuid, uuid[]) to authenticated;
grant execute on function private.eligible_default_reviewer_count(uuid, uuid, uuid, uuid[]) to authenticated;

create or replace function private.guard_inspection_default_reviewer() returns trigger language plpgsql security definer set search_path = '' as $f$
declare v_insp_user uuid;
begin
  if old.status in ('draft', 'returned') and new.status in ('submitted', 'approved') then
    select m.user_id into v_insp_user from iam.memberships m where m.id = new.inspector_membership_id and m.tenant_id = new.tenant_id;
    if private.eligible_default_reviewer_count(new.tenant_id, new.site_id, new.id, array[v_insp_user, auth.uid()]) < 1 then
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

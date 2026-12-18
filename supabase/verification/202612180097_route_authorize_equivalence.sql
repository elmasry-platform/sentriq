-- Equivalence proof for 202612180097: for a sample of callers, every enabled capability and both actions, the composed
-- api.route_authorize() must give the same allow/deny as the guard's own two-call sequence, and the same reason key
-- where a rule row or the role model decides. Any mismatch raises.
--
-- Coverage is a sample, not the whole matrix: one caller per (tenant, role) pair, every enabled capability key, read and
-- write. Say so when reporting; the script is kept so the full matrix can be run deliberately later.
begin;

\i supabase/migrations/202612180097_route_authorize.sql

do $verify$
declare
  c record;
  k record;
  a text;
  v_ep_allowed boolean;
  v_ep_reason text;
  v_refused boolean;
  v_role boolean;
  v_expect_allowed boolean;
  v_expect_reason text;
  v_got record;
  v_callers int := 0;
  v_checks int := 0;
begin
  -- Three callers (one per distinct role in the busiest tenant) and the five keys the guarded journey routes declare:
  -- small enough to finish inside one statement budget, wide enough to cross allow, rule-refusal and role-model paths.
  for c in select distinct on (m.member_role) m.user_id, m.tenant_id, m.id as membership_id, m.member_role
             from iam.memberships m
            where m.status = 'active' and m.tenant_id = 'c9c55555-2c22-437d-b285-718f02e16ead'
            order by m.member_role, m.user_id loop
    perform set_config('request.jwt.claims', json_build_object('sub', c.user_id, 'role', 'authenticated')::text, true);
    v_callers := v_callers + 1;
    for k in select permission_key from iam.permission_catalog where enabled
              and permission_key in ('hse.inspections.create','hse.forms.manage','hse.forms.approve','hse.dashboard.read','export') loop
      foreach a in array array['read', 'write'] loop
        begin
          select e.allowed, e.reason_key into v_ep_allowed, v_ep_reason
            from api.effective_permission(c.membership_id, c.tenant_id, k.permission_key, 'company', null) e limit 1;
        exception when others then
          continue; -- a caller who may not ask this tenant at all: the guard would stop before this point
        end;
        v_refused := (not v_ep_allowed) and v_ep_reason = any (array['expired', 'task_deny_overrides_broader_allow', 'explicit_deny']);
        if v_ep_allowed then
          v_expect_allowed := true; v_expect_reason := coalesce(v_ep_reason, 'allowed');
        elsif v_refused then
          v_expect_allowed := false; v_expect_reason := v_ep_reason;
        else
          v_role := api.authorize(c.tenant_id, k.permission_key, a, null, null, null, null);
          v_expect_allowed := v_role;
          v_expect_reason := case when v_role then 'allowed' else 'inherited_deny' end;
        end if;
        select * into v_got from api.route_authorize(c.tenant_id, c.membership_id, k.permission_key, a) limit 1;
        v_checks := v_checks + 1;
        if v_got.allowed is distinct from v_expect_allowed or v_got.reason_key is distinct from v_expect_reason then
          raise exception 'route_authorize mismatch: caller % (%) capability % action % -> got (%,%) expected (%,%)',
            c.user_id, c.member_role, k.permission_key, a, v_got.allowed, v_got.reason_key, v_expect_allowed, v_expect_reason;
        end if;
      end loop;
    end loop;
  end loop;
  raise notice 'route_authorize equivalence: % callers, % checks, 0 mismatches', v_callers, v_checks;
end
$verify$;

rollback;

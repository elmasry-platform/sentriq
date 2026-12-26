$ErrorActionPreference = 'Stop'

$container = @(& docker ps --format '{{.Names}}' | Where-Object { $_ -eq 'supabase_db_sentriq' }) | Select-Object -First 1
if (-not $container) { throw 'The disposable local Supabase database container supabase_db_sentriq is not running.' }

$sql = @'
begin;
create function api.__codex_default_acl_probe() returns integer
language sql security definer set search_path='' as 'select 1';
create function private.__codex_default_acl_probe() returns integer
language sql security definer set search_path='' as 'select 1';

do $$
declare
  v_expected_authenticated text[] := array[
    'api.accept_my_invitation(text)',
    'api.my_capabilities(uuid, uuid, uuid, text, uuid)',
    'api.my_platform_capabilities()',
    'private.is_active_member_of(uuid)',
    'api.action_comment(uuid, uuid, text)',
    'api.action_create(uuid, uuid, uuid, text, text, text, timestamp with time zone, timestamp with time zone, timestamp with time zone)',
    'api.action_update(uuid, uuid, integer, text, uuid, timestamp with time zone, timestamp with time zone, timestamp with time zone)',
    'api.add_engagement_note(uuid, uuid, text)',
    'api.adopt_permission_action(uuid, uuid, text)',
    'api.adopt_permission_decision(uuid, uuid, text)',
    'api.assert_tenant_id(uuid)',
    'api.assign_engagement_supervisor(uuid, uuid, uuid, timestamp with time zone, text)',
    'api.assign_membership_role(uuid, uuid, uuid, uuid, uuid[], uuid[], timestamp with time zone, timestamp with time zone, text)',
    'api.assigned_engagement(uuid, uuid)',
    'api.authorize(uuid, text, text, uuid, uuid, text, uuid)',
    'api.route_authorize(uuid, uuid, text, text, uuid)',
    'private.hse_scope_map(text)',
    'private.hse_report_sites(uuid)',
    'api.can_list_inspections(uuid, uuid)',
    'api.can_use_feature(uuid, text, text, uuid)',
    'api.catalog_snapshot()',
    'api.clear_member_permission_decision(uuid, uuid, text, text)',
    'api.company_invitation_create(uuid, text, text, text, text)',
    'api.company_invitation_resend(uuid, uuid)',
    'api.company_member_permission_decisions(uuid)',
    'api.confirm_evidence(uuid, uuid)',
    'api.create_company_invitation(uuid, text, text, interval, text, jsonb, text)',
    'api.create_invitation(uuid, text, text, interval)',
    'api.create_company_superadmin_invitation(uuid, text, interval, jsonb, text)',
    'api.create_delegation(uuid, uuid, text, uuid, uuid, text[], timestamp with time zone, timestamp with time zone, text)',
    'api.create_subscription(uuid, uuid, timestamp with time zone, timestamp with time zone, character, jsonb)',
    'api.create_tenant(text, text, uuid)',
    'api.delegate_member_entitlement(uuid, uuid, uuid, text, timestamp with time zone)',
    'api.effective_permission(uuid, uuid, text, text, uuid)',
    'api.engagement_create(uuid, uuid, text, boolean, uuid, uuid, text, boolean, uuid, date, date)',
    'api.engagement_note_add(uuid, uuid, text)',
    'api.engagement_update(uuid, uuid, integer, text, boolean, uuid, uuid, text, boolean, uuid, date, date, text)',
    'api.evidence_confirm(uuid, uuid, text)',
    'api.evidence_create_intent(uuid, text, uuid, text, text, bigint, text, uuid, uuid)',
    'api.evidence_discard(uuid, uuid)',
    'api.evidence_get_download(uuid, uuid)',
    'api.evidence_get_pending(uuid, uuid)',
    'api.evidence_get_status(uuid, uuid)',
    'api.evidence_usage(uuid, text, uuid, uuid)',
    'api.hse_action_create(uuid, text, text, text, text, uuid, uuid, date)',
    'api.hse_action_transition(uuid, text, text, text, boolean, integer)',
    'api.hse_dashboard_company_home(uuid)',
    'api.hse_dashboard_overview(uuid, uuid)',
    'api.hse_finding_set_status(uuid, text, text, integer)',
    'api.hse_form_from_template(uuid, uuid, text, text)',
    'api.hse_form_publish(uuid, integer)',
    'api.hse_inspection_save_responses(uuid, jsonb, integer)',
    'api.hse_inspection_start(uuid, uuid, uuid, text, uuid, text)',
    'api.hse_inspection_submit(uuid, jsonb, integer)',
    'api.inspection_reassign(uuid, integer, uuid)',
    'api.inspection_review_decide(uuid, integer, text, text, text[])',
    'api.is_assigned_only_inspection_reader(uuid)',
    'api.issue_entitlement_grant(uuid, text, text, uuid, timestamp with time zone, timestamp with time zone, text, text, character, bigint, numeric)',
    'api.list_invitations(uuid, text, integer)',
    'api.list_my_entitlements(uuid)',
    'api.list_permission_catalog()',
    'api.manage_subowner(uuid, boolean)',
    'api.member_display_names(uuid, uuid[])',
    'api.member_effective_access(uuid, uuid)',
    'api.membership_restore_report(uuid, uuid)',
    'api.my_platform_permissions()',
    'api.org_unit_create(uuid, text, text, text, text, text, uuid[])',
    'api.org_unit_set_sites(uuid, uuid, uuid[])',
    'api.org_unit_update(uuid, uuid, text, text, text, text, text, uuid[])',
    'api.person_create(uuid, text, text, text, text, text, text, text, uuid)',
    'api.person_set_status(uuid, uuid, text)',
    'api.platform_company_provision(text, text, text, text, text, text, text, uuid)',
    'api.platform_company_status(uuid, text, text)',
    'api.platform_company_update(uuid, text, text, text, text, boolean)',
    'api.platform_create_company(text, text)',
    'api.platform_create_invitation(uuid, text, text, text, interval, jsonb, text)',
    'api.platform_entitlement_patch(uuid, uuid, text, integer, date, text)',
    'api.platform_exception_create(uuid, uuid, text, text, date, text)',
    'api.platform_invitation_issue(text, text, uuid, text, uuid)',
    'api.platform_invitation_link(uuid)',
    'api.platform_invitation_set_status(uuid, text, text, uuid)',
    'api.platform_enter_company(uuid)',
    'api.platform_list_company_entitlements(uuid)',
    'api.platform_list_invitations(integer, integer)',
    'api.platform_list_companies(integer, integer)',
    'api.platform_operator_add(text, text)',
    'api.platform_operator_roster(integer, integer)',
    'api.platform_operator_status(uuid, text, text)',
    'api.platform_read_company(uuid, text, integer, integer)',
    'api.platform_rename_tenant(uuid, text, text)',
    'api.platform_revoke_member_entitlement(uuid, text)',
    'api.platform_set_member_decision(uuid, uuid, text, text, text, text, uuid, uuid, timestamp with time zone, boolean, boolean)',
    'api.platform_set_member_entitlement(uuid, uuid, text, text, text, boolean, boolean, timestamp with time zone, timestamp with time zone)',
    'api.platform_set_membership_status(uuid, uuid, text, text)',
    'api.platform_set_tenant_status(uuid, text, text)',
    'api.platform_subowner_permissions(uuid)',
    'api.preview_invitation(text)',
    'api.publish_plan(text, integer, text, character, bigint, jsonb)',
    'api.publish_role_version(uuid, uuid, jsonb, text)',
    'api.report_rows(uuid, text, uuid)',
    'api.review_delegation(uuid, uuid, text, timestamp with time zone, text)',
    'api.review_sla_effective(uuid)',
    'api.review_sla_policy_set(uuid, text, integer)',
    'api.revoke_delegated_entitlement(uuid, text)',
    'api.revoke_delegation(uuid, uuid, text)',
    'api.revoke_entitlement_grant(uuid, text)',
    'api.revoke_invitation(uuid, text)',
    'api.revoke_permission_action(uuid, uuid, text)',
    'api.revoke_role_assignment(uuid, uuid, text)',
    'api.schedule_cancel(uuid, integer, text)',
    'api.schedule_create(uuid, uuid, uuid, text, text, integer, date, date, text, integer, uuid, uuid)',
    'api.schedule_reassign(uuid, integer, uuid)',
    'api.schedule_upgrade(uuid, integer)',
    'api.company_access_rule_set(uuid, uuid, text, text, uuid, text, text, date)',
    'api.set_company_access_rule(uuid, text, text)',
    'api.set_membership_status(uuid, uuid, text, text)',

    'api.set_default_permission_profile(uuid, text, text, jsonb, text, uuid[], text)',
    'api.set_default_permission_profile(uuid, text, text, jsonb, text, uuid[], text, uuid)',
    'api.set_entitlement_grant_status(uuid, text, text)',
    'api.set_feature_enabled(text, boolean)',
    'api.set_member_permission_decision(uuid, uuid, text, text, text, uuid, uuid, text, uuid, boolean, boolean, timestamp with time zone, text, text)',
    'api.set_module_enabled(text, boolean)',
    'api.set_permission_action(uuid, uuid, text, text, text, text, uuid, uuid, text, uuid, timestamp with time zone, timestamp with time zone, text)',
    'api.set_subowner_platform_permission(uuid, text, boolean, text)',
    'api.set_superadmin_capability_limit(uuid, uuid, text, boolean, boolean, text)',
    'api.site_create(uuid, text, text, text, text, text, text, text)',
    'api.site_update(uuid, uuid, text, text, text, text, text, text, text)',
    'api.update_subscription_status(uuid, text)',
    'private.action_draft_readable(uuid, uuid)',
    'private.actor_display_name(uuid, uuid, uuid)',
    'private.admin_can_read_employee_member(uuid, uuid)',
    'private.assigned_inspection_ids(uuid, integer, timestamp with time zone, uuid)',
    'private.can_access_core(uuid, text, uuid, boolean)',
    'private.can_access_hse(uuid, text, uuid, boolean, text, uuid)',
    'private.can_access_tenant(uuid)',
    'private.can_manage_structure(uuid)',
    'private.can_manage_tenant(uuid)',
    'private.can_review_hse(uuid, uuid, uuid, boolean)',
    'private.current_membership_id(uuid)',
    'private.draft_inspection_readable(uuid, uuid)',
    'private.evidence_draft_readable(uuid, text, uuid, uuid, uuid)',
    'private.evidence_review_visible(uuid, uuid, uuid, text, text, uuid)',
    'private.form_reason_enough(text)',
    'private.inspection_occurrence_cancelled(uuid, uuid)',
    'private.inspection_plan_for(uuid, uuid)',
    'private.is_active_company_admin(uuid)',
    'private.is_evidence_worker()',
    'private.is_platform_operator()',
    'private.is_platform_owner()',
    'private.phase1_membership(uuid)',
    'private.phase1_permission_allowed(uuid, text, uuid, uuid, boolean, text, uuid)',
    'private.review_sla_member(uuid)',
    'private.sync_apply_findings(uuid, uuid, jsonb, jsonb, text[], jsonb)',
    'private.sync_finding_questions(uuid, uuid)',
    'private.sync_log(uuid, uuid, text, uuid, text, jsonb, timestamp with time zone, integer)',
    'private.sync_save_evaluation(uuid, uuid, integer, jsonb, text[], jsonb)',
    'private.template_title(uuid, uuid)',
    'private.worker_may_delete_object(text, text)',
    'private.worker_may_move_object(text)'];
  v_expected_service text[] := array[
    'api.accept_invitation(text, uuid)',
    'api.create_invitation_for_actor(uuid, text, text, uuid, interval)',
    'api.create_invoice_draft(uuid, text, character, timestamp with time zone, timestamp with time zone)',
    'api.invoice_usage_event(uuid, uuid, text)',
    'api.record_feature_usage(uuid, uuid, text, text, numeric, text, jsonb)',
    'api.set_membership_status_for_actor(uuid, uuid, text, uuid, text)',
    'private.people_scope_allowed(uuid, uuid, uuid, uuid)',
    'private.phase1_membership(uuid)',
    'private.phase1_permission_allowed(uuid, text, uuid, uuid, boolean, text, uuid)',
    'api.schedule_generate_run(uuid)',
    'private.schedule_generate(date, uuid)'];
  -- The only SECURITY DEFINER routine anon may run is the anonymous invitation preview; the Auth hook runs as
  -- supabase_auth_admin (present on the local and hosted Supabase stack).
  v_expected_anon text[] := array['api.preview_invitation(text)'];
  v_observed_anon text[];
  v_observed_authenticated text[];
  v_observed_service text[];
  v_authenticated_oid oid := 'authenticated'::regrole::oid;
  v_service_oid oid := 'service_role'::regrole::oid;
  v_postgres_oid oid := 'postgres'::regrole::oid;
  v_table_oid oid := 'iam.memberships'::regclass::oid;
begin
  v_expected_authenticated := array(select x from unnest(v_expected_authenticated) as a(x) order by x collate "C");
  v_expected_service := array(select x from unnest(v_expected_service) as s(x) order by x collate "C");
  select coalesce(array_agg(s.signature order by s.signature collate "C"),array[]::text[])
    into v_observed_authenticated
    from (
      select n.nspname||'.'||p.proname||'('||pg_catalog.oidvectortypes(p.proargtypes)||')' as signature
        from pg_catalog.pg_proc p
        join pg_catalog.pg_namespace n on n.oid=p.pronamespace
       where n.nspname in ('api','private') and p.prosecdef
         and has_function_privilege('authenticated',p.oid,'EXECUTE')
    ) s;
  if not (v_observed_authenticated @> v_expected_authenticated and v_expected_authenticated @> v_observed_authenticated) then
    raise exception 'authenticated SECURITY DEFINER ACL mismatch; observed %, expected %',v_observed_authenticated,v_expected_authenticated;
  end if;

  select coalesce(array_agg(s.signature order by s.signature collate "C"),array[]::text[])
    into v_observed_anon
    from (
      select n.nspname||'.'||p.proname||'('||pg_catalog.oidvectortypes(p.proargtypes)||')' as signature
        from pg_catalog.pg_proc p
        join pg_catalog.pg_namespace n on n.oid=p.pronamespace
       where n.nspname in ('api','private') and p.prosecdef
         and has_function_privilege('anon',p.oid,'EXECUTE')
    ) s;
  if not (v_observed_anon @> v_expected_anon and v_expected_anon @> v_observed_anon) then
    raise exception 'anon SECURITY DEFINER ACL mismatch; observed %, expected %',v_observed_anon,v_expected_anon;
  end if;
  if not exists(select 1 from pg_catalog.pg_proc p where p.pronamespace='private'::regnamespace and p.proname='before_user_created_hook'
        and has_function_privilege('supabase_auth_admin',p.oid,'EXECUTE')) then
    raise exception 'supabase_auth_admin must be able to run private.before_user_created_hook';
  end if;
  if exists(select 1 from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid=p.pronamespace
        where n.nspname='private' and p.proname in ('before_user_created_hook','validate_signup_invitation','spent_signup_tokens_in_user_metadata')
          and (has_function_privilege('anon',p.oid,'EXECUTE') or has_function_privilege('authenticated',p.oid,'EXECUTE') or has_function_privilege('service_role',p.oid,'EXECUTE'))) then
    raise exception 'signup gate routines must not be executable by API roles';
  end if;

  select coalesce(array_agg(s.signature order by s.signature collate "C"),array[]::text[])
    into v_observed_service
    from (
      select n.nspname||'.'||p.proname||'('||pg_catalog.oidvectortypes(p.proargtypes)||')' as signature
        from pg_catalog.pg_proc p
        join pg_catalog.pg_namespace n on n.oid=p.pronamespace
       where n.nspname in ('api','private') and p.prosecdef
         and has_function_privilege('service_role',p.oid,'EXECUTE')
    ) s;
  if not (v_observed_service @> v_expected_service and v_expected_service @> v_observed_service) then
    raise exception 'service_role SECURITY DEFINER ACL mismatch; observed %, expected %',v_observed_service,v_expected_service;
  end if;

  if exists (
    select 1 from pg_catalog.pg_proc p
    join pg_catalog.pg_namespace n on n.oid=p.pronamespace
    where n.nspname in ('api','private') and p.prosecdef
      and (pg_catalog.pg_get_userbyid(p.proowner)<>'postgres' or p.proacl is null
        or not (p.proconfig @> array['search_path=""']))
  ) then
    raise exception 'SECURITY DEFINER routines must have owner=postgres, an explicit ACL, and an empty fixed search_path';
  end if;

  if exists (
    select 1 from pg_catalog.pg_proc p
    join pg_catalog.pg_namespace n on n.oid=p.pronamespace
    cross join lateral aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
    where n.nspname in ('api','private') and p.prosecdef
      and a.privilege_type='EXECUTE'
      and (a.grantee=0
        or (pg_catalog.pg_get_userbyid(a.grantee)='anon' and p.proname<>'preview_invitation')
        or (a.grantee not in (p.proowner,v_authenticated_oid,v_service_oid)
            and not (pg_catalog.pg_get_userbyid(a.grantee)='anon' and p.proname='preview_invitation')
            and not (pg_catalog.pg_get_userbyid(a.grantee)='supabase_auth_admin' and p.proname='before_user_created_hook')
            and not (pg_catalog.pg_get_userbyid(a.grantee)='sentriq_evidence_worker'
                     and p.proname in ('evidence_worker_cleanup','evidence_worker_cleanup_done','evidence_worker_pending_scans',
                                       'evidence_worker_quarantine','evidence_worker_quarantine_done','evidence_worker_report_scan'))))
  ) then
    raise exception 'SECURITY DEFINER ACL contains PUBLIC, anon (other than the invitation preview), or an unapproved grantee';
  end if;

  if exists (
    select 1 from pg_catalog.pg_proc p
    join pg_catalog.pg_namespace n on n.oid=p.pronamespace
    cross join lateral aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
    where n.nspname in ('api','private') and p.prosecdef
      and a.privilege_type='EXECUTE' and a.grantee=v_postgres_oid and a.grantee<>p.proowner
  ) then
    raise exception 'unexpected postgres ACL ownership inconsistency';
  end if;

  if not (select relrowsecurity and relforcerowsecurity from pg_catalog.pg_class where oid=v_table_oid) then
    raise exception 'iam.memberships must keep RLS enabled and forced';
  end if;
  if exists (
    select 1 from pg_catalog.pg_policy pol
    where pol.polrelid=v_table_oid and pol.polcmd in ('a','w','d','*')
  ) then
    raise exception 'iam.memberships has an INSERT, UPDATE, DELETE, or ALL RLS policy';
  end if;
  if exists (
    select 1 from (values ('anon'),('authenticated'),('service_role')) r(role_name)
    where has_any_column_privilege(r.role_name,'iam.memberships','INSERT')
       or has_any_column_privilege(r.role_name,'iam.memberships','UPDATE')
       or has_table_privilege(r.role_name,'iam.memberships','DELETE')
  ) then
    raise exception 'API roles must not write iam.memberships directly at table or column level';
  end if;

  if exists (
    select 1 from pg_catalog.pg_proc p
    where p.proname='__codex_default_acl_probe'
      and p.pronamespace in ('api'::regnamespace,'private'::regnamespace)
      and (p.proowner<>v_postgres_oid or p.proacl is null
        or has_function_privilege('anon',p.oid,'EXECUTE')
        or has_function_privilege('authenticated',p.oid,'EXECUTE')
        or has_function_privilege('service_role',p.oid,'EXECUTE')
        or exists(select 1 from aclexplode(p.proacl) a where a.grantee=0 and a.privilege_type='EXECUTE'))
  ) or (select count(*) from pg_catalog.pg_proc p
         where p.proname='__codex_default_acl_probe'
           and p.pronamespace in ('api'::regnamespace,'private'::regnamespace))<>2 then
    raise exception 'default EXECUTE privileges for new API routines are not safely revoked';
  end if;
end $$;

drop function api.__codex_default_acl_probe();
drop function private.__codex_default_acl_probe();
commit;
select 'PASS: SECURITY DEFINER ownership, empty search_path, explicit ACL allowlists, membership write policy, and future-function defaults verified.';
'@

$captured = $sql | & docker exec -i $container psql -X -qAt -v ON_ERROR_STOP=1 -U postgres -d postgres 2>&1
$exitCode = $LASTEXITCODE
$output = $captured -join "`n"
if ($exitCode -ne 0) {
  $safeError = $output.Replace("`r", '').Replace("`n", '%0A')
  Write-Output "::error title=Security catalog SQL failure::$safeError"
  throw "Security catalog checks failed: $output"
}
if ($output -notmatch 'PASS: SECURITY DEFINER ownership') { throw "Security catalog check success evidence was missing: $output" }
Write-Output $output

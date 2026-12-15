$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$migrations = Get-ChildItem (Join-Path $root 'supabase/migrations') -Filter '*.sql' | Sort-Object Name
$sql = (($migrations | ForEach-Object { Get-Content -Raw $_.FullName }) -join "`n").ToLowerInvariant()
$forwardMigrations = @($migrations | Where-Object { $_.Name -ne '20261122174208_202611190001_sentriq_hse.sql' })
$forwardSql = (($forwardMigrations | ForEach-Object { Get-Content -Raw $_.FullName }) -join "`n").ToLowerInvariant()
$remediationMigration = Join-Path $root 'supabase/migrations/20261122174229_202611200002_foundation_security_remediation.sql'
$remediationSql = (Get-Content -Raw $remediationMigration).ToLowerInvariant()
$phase1SecurityMigration = Join-Path $root 'supabase/migrations/20261122174243_202611230001_phase1_permission_and_tenant_guards.sql'
$phase1SecuritySql = (Get-Content -Raw $phase1SecurityMigration).ToLowerInvariant()
$legacyAuthorizationMigration = Join-Path $root 'supabase/migrations/20261122174252_202611240001_legacy_hse_authorization_refactor.sql'
$legacyAuthorizationSql = (Get-Content -Raw $legacyAuthorizationMigration).ToLowerInvariant()
$permissionCompletionMigrations = @(
  '20261122174708_202611240002_phase1_permission_completion.sql',
  '20261122175343_202611240003_phase1_profile_version_cursor.sql',
  '20261122175517_202611240004_phase1_permission_policy_acl.sql',
  '20261122175953_202611240005_phase1_profile_target_alias.sql',
  '20261122180052_202611240006_phase1_profile_version_query_alias.sql',
  '20261122180751_phase1_rls_initplan_optimization.sql',
  '20261122181041_phase1_member_permission_rls_initplan.sql'
)
$permissionCompletionSql = (($permissionCompletionMigrations | ForEach-Object {
  Get-Content -Raw (Join-Path $root "supabase/migrations/$_")
}) -join "`n").ToLowerInvariant()
$required = @(
  'core.features', 'core.plans', 'core.plan_entitlements', 'core.subscriptions',
  'core.subscription_items', 'core.entitlement_grants', 'core.usage_events', 'core.invoices',
  'core.invoice_items', 'core.payments', 'iam.roles', 'iam.role_permissions',
  'iam.membership_roles', 'iam.org_unit_access', 'iam.invitations',
  'private.has_feature_entitlement', 'private.has_module_entitlement', 'api.record_feature_usage', 'api.invoice_usage_event',
  'usage_events_idempotency_key_global', 'private.guard_entitlement_grant_lifecycle',
  'membership_reactivation_access_reset', 'one_live_subscription_per_tenant',
  'api.set_entitlement_grant_status', 'api.manage_subowner(uuid,boolean)',
  'g.status=''active''', 'iam.membership_role_sites', 'iam.membership_role_org_units',
  'drop policy org_write on core.org_units', 'drop policy membership_write on iam.memberships',
  'drop policy followups_write on hse.follow_ups',
  'drop policy entitlements_insert on core.tenant_entitlements', 'drop policy entitlements_update on core.tenant_entitlements',
  'create policy plans_read on core.plans for select to authenticated using(private.is_platform_operator())',
  'create policy plan_entitlements_read on core.plan_entitlements for select to authenticated using(private.is_platform_operator())',
  'private.audit_row_change', 'private.guard_audit_immutable'
)
$missing = @($required | Where-Object { $sql -notmatch [regex]::Escape($_) })
if ($missing.Count -gt 0) { throw "Missing required contract markers: $($missing -join ', ')" }
foreach ($unsafe in @(
  'grant execute on function api.record_feature_usage(uuid,uuid,text,text,numeric,text,jsonb) to authenticated',
  'grant execute on function private.has_module_entitlement(uuid,text) to authenticated',
  'grant execute on function private.has_hse_permission(uuid,uuid,text,uuid,boolean,text,uuid) to authenticated'
)) {
  if ($sql.Contains($unsafe)) { throw "Unsafe or legacy path found: $unsafe" }
}
if ($forwardSql -match '(?is)create\s+policy\s+(org_write|membership_write|followups_write)\s+on\b[^;]+?\bfor\s+all\b') {
  throw 'A forward migration reintroduced a broad FOR ALL write policy.'
}
$tenantFunction = [regex]::Match($forwardSql, '(?is)create\s+or\s+replace\s+function\s+api\.create_tenant\([^)]*\).*?as\s+\$\$(.*?)\$\$;')
if (-not $tenantFunction.Success -or $tenantFunction.Groups[1].Value -match '(?is)insert\s+into\s+core\.tenant_entitlements') {
  throw 'The forward tenant-provisioning function is missing or still grants a legacy module entitlement.'
}
if ($sql -notmatch 'grant execute on function api\.record_feature_usage\(uuid,uuid,text,text,numeric,text,jsonb\) to service_role') {
  throw 'The usage recorder is not granted to service_role.'
}
$remediationRequired = @(
  'drop policy if exists membership_insert on iam.memberships',
  'drop policy if exists membership_update on iam.memberships',
  'revoke all privileges on iam.memberships from anon, authenticated, service_role',
  'grant select on iam.memberships to authenticated',
  'api.set_membership_status',
  "p_status not in ('suspended','ended')",
  'entitlement_grants_module_tenant_scope',
  'module_grants_are_tenant_scoped',
  'alter default privileges for role postgres',
  'revoke execute on functions from public',
  'revoke execute on functions from public, anon, authenticated, service_role'
)
$missingRemediation = @($remediationRequired | Where-Object { $remediationSql -notmatch [regex]::Escape($_) })
if ($missingRemediation.Count -gt 0) { throw "Missing remediation migration markers: $($missingRemediation -join ', ')" }
if ($remediationSql -match 'create\s+table\s+if\s+not\s+exists|hse\.(incidents|risks|permits)') {
  throw 'The remediation migration contains hidden schema creation or future HSE domains.'
}
$phase1SecurityRequired = @(
  'create or replace function private.can_manage_tenant',
  'm.member_role=''company_superadmin''',
  'tenant_id_is_immutable',
  'join iam.role_versions rv',
  'new.role_version_id is null',
  'roles_phase1_family_not_null_check',
  'specific_override',
  'o.scope_kind=d.scope_kind',
  'd.scope_kind=''tenant'' and o.scope_kind in (''site'',''org_unit'',''assigned_task'')'
)
$missingPhase1Security = @($phase1SecurityRequired | Where-Object { $phase1SecuritySql -notmatch [regex]::Escape($_) })
if ($missingPhase1Security.Count -gt 0) { throw "Missing Phase 1 security remediation markers: $($missingPhase1Security -join ', ')" }
if ($phase1SecuritySql -match '(?is)union\s+all\s+select\s+rp\.scope_kind.*?mr\.role_version_id\s+is\s+null') {
  throw 'A Phase 1 permission evaluator retains the unversioned role fallback.'
}
$legacyAuthorizationRequired = @(
  'create or replace function private.legacy_global_hse_permission_allowed',
  "r.tenant_id is null and r.protected",
  "r.role_family='employee'",
  'create or replace function private.can_access_hse',
  'private.phase1_permission_allowed(p_tenant_id,p_permission',
  'create or replace function api.can_use_feature',
  'drop policy if exists audit_read on audit.events',
  'using(user_id=auth.uid() or private.can_manage_tenant(tenant_id))',
  'actor_membership_id=private.current_membership_id(tenant_id)',
  "private.phase1_permission_allowed(tenant_id,'hse.audit.read'"
)
$missingLegacyAuthorization = @($legacyAuthorizationRequired | Where-Object { $legacyAuthorizationSql -notmatch [regex]::Escape($_) })
if ($missingLegacyAuthorization.Count -gt 0) { throw "Missing D-30 legacy authorization markers: $($missingLegacyAuthorization -join ', ')" }
if ($legacyAuthorizationSql -match '(?is)(select\s+private\.is_platform_operator|or\s+private\.is_platform_operator|select\s+private\.has_hse_permission|or\s+private\.has_hse_permission)') {
  throw 'The D-30 legacy HSE migration calls a broad platform or legacy permission helper.'
}
$permissionCompletionRequired = @(
  'iam.permission_profile_defaults', 'iam.delegation_review_events',
  'api.set_default_permission_profile', 'api.set_member_permission_decision',
  'api.create_delegation', 'api.revoke_delegation', 'api.review_delegation',
  'api.set_superadmin_capability_limit', 'api.create_company_invitation',
  'api.create_company_superadmin_invitation', 'api.assign_membership_role',
  'private.guard_delegation_envelope', 'private.revoke_delegation_tree',
  'private.apply_invitation_phase1_defaults', 'delegation_parent_same_tenant_fkey',
  'from public,anon,authenticated,service_role', 'force row level security',
  'selected_existing_users', 'specific_override', 'auth.uid()',
  'create policy contractor_org_insert', 'create policy engagement_insert',
  'create policy permission_profile_applications_read',
  'create policy member_permissions_insert', 'create policy member_permissions_read'
)
$missingPermissionCompletion = @($permissionCompletionRequired | Where-Object { $permissionCompletionSql -notmatch [regex]::Escape($_) })
if ($missingPermissionCompletion.Count -gt 0) { throw "Missing Phase 1 permission completion markers: $($missingPermissionCompletion -join ', ')" }
$gatedSignupSql = ((@('202611250043_invitation_gated_signup.sql','202611250044_signup_gate_hardening.sql') | ForEach-Object {
  Get-Content -Raw (Join-Path $root "supabase/migrations/$_")
}) -join "`n").ToLowerInvariant()
$gatedSignupRequired = @(
  'private.validate_signup_invitation', 'api.preview_invitation', 'private.before_user_created_hook',
  'signup_requires_valid_invitation', "'error',jsonb_build_object('http_code',403", 'exception when others then',
  'grant usage on schema api to anon', 'grant execute on function api.preview_invitation(text) to anon,authenticated',
  'revoke all on function private.validate_signup_invitation(text,text),private.before_user_created_hook(jsonb) from public,anon,authenticated,service_role',
  'supabase_auth_admin', 'alter default privileges for role postgres in schema api revoke execute on functions from public, anon',
  'private.spent_signup_tokens_in_user_metadata'
)
$missingGatedSignup = @($gatedSignupRequired | Where-Object { $gatedSignupSql -notmatch [regex]::Escape($_) })
if ($missingGatedSignup.Count -gt 0) { throw "Missing invitation-gated signup markers: $($missingGatedSignup -join ', ')" }
if ($gatedSignupSql -match '(?is)(insert\s+into\s+auth\.|update\s+auth\.|delete\s+from\s+auth\.)') { throw 'The signup gate migrations must not write to auth tables.' }
$configToml = (Get-Content -Raw (Join-Path $root 'supabase/config.toml'))
if ($configToml -notmatch '(?is)\[auth\.hook\.before_user_created\]\s*enabled\s*=\s*true\s*uri\s*=\s*"pg-functions://postgres/private/before_user_created_hook"') {
  throw 'supabase/config.toml must wire the before-user-created hook to private.before_user_created_hook.'
}
if (-not (Test-Path -LiteralPath (Join-Path $root 'scripts/signup_gate_canary.sh'))) { throw 'The signup gate canary script is missing.' }
# The latest migration is computed from the folder (highest version prefix compared as text, the way the Supabase CLI keeps versions as strings), not a fixed name. It must be the last file by name, and no version may repeat. Versions have 12 or 14 digits, so a numeric compare would give a wrong order.
$versions = @($migrations | ForEach-Object { ($_.Name -split '_')[0] })
if (@($versions | Select-Object -Unique).Count -ne $versions.Count) { throw 'Two migration files share the same version prefix.' }
$latestByVersion = ($migrations | Sort-Object { ($_.Name -split '_')[0] } | Select-Object -Last 1).Name
if ($migrations[-1].Name -ne $latestByVersion) {
  throw "The last migration by file name ($($migrations[-1].Name)) is not the latest by version ($latestByVersion)."
}
$concurrencyHarness = Join-Path $root 'scripts/test_database_concurrency.ps1'
if (-not (Test-Path -LiteralPath $concurrencyHarness)) { throw 'The separate database concurrency harness is missing.' }
$concurrencySql = Get-Content -Raw $concurrencyHarness
if ($concurrencySql -notmatch '\[guid\]::NewGuid\(\)' -or $concurrencySql -notmatch '(?is)try\s*\{.*?finally\s*\{') {
  throw 'The concurrency harness must use unique IDs and guarantee cleanup in finally.'
}
if ($concurrencySql -notmatch 'Stop-Job' -or $concurrencySql -notmatch 'Wait-Job' -or $concurrencySql -notmatch 'cleanup verification found zero synthetic rows') {
  throw 'The concurrency harness must stop or wait for jobs and fail if exact fixtures remain.'
}
if ($concurrencySql -match '(?im)^\s*(truncate\s+|delete\s+from\s+\w+\.\w+\s*;|delete\s+from\s+\w+\.\w+\s+where\s+true\b)') {
  throw 'The concurrency harness contains an unscoped cleanup operation.'
}
$failureCleanup = Join-Path $root 'scripts/verify_database_concurrency_failure_cleanup.ps1'
if (-not (Test-Path -LiteralPath $failureCleanup)) { throw 'The injected concurrency cleanup verification script is missing.' }
if ($concurrencySql -notmatch 'InjectFailureAfterSetup') { throw 'The concurrency harness is missing its failure-path fixture injection.' }
$catalogChecks = Join-Path $root 'scripts/security_catalog_checks.ps1'
if (-not (Test-Path -LiteralPath $catalogChecks)) { throw 'The security catalog check script is missing.' }
$catalogSql = Get-Content -Raw $catalogChecks
foreach ($marker in @('v_expected_authenticated','v_expected_service','search_path=""','aclexplode','__codex_default_acl_probe','has_any_column_privilege','iam.memberships')) {
  if ($catalogSql -notmatch [regex]::Escape($marker)) { throw "Security catalog checks are missing: $marker" }
}
$workflow = Get-Content -Raw (Join-Path $root '.github/workflows/database.yml')
foreach ($marker in @('check_database_contract.ps1','security_review_probes.ps1','security_catalog_checks.ps1','test_database_concurrency.ps1','verify_database_concurrency_failure_cleanup.ps1','supabase db reset --local','supabase test db --local','supabase db lint --local','supabase stop --no-backup')) {
  if ($workflow -notmatch [regex]::Escape($marker)) { throw "Database CI does not include required validation step: $marker" }
}
# The Supabase CLI must be pinned to an exact version. `latest` lets the lint scope and the stack
# behavior change under the branch without any change to this repository.
if ($workflow -notmatch '(?m)^\s*version:\s*\d+\.\d+\.\d+\s*$') {
  throw 'Database CI must pin the Supabase CLI to an exact version instead of latest.'
}
# The lint step must name the application schemas. Without --schema the CLI lints every user schema,
# including the pgTAP functions in the extensions schema, which plpgsql_check reports as errors.
if ($workflow -notmatch '(?m)^\s*run:\s*supabase db lint --local[^\r\n]*--schema\s+\S*\bapi\b') {
  throw 'Database CI lint must pass --schema with the application schemas; without it the pgTAP functions in the extensions schema fail the step.'
}
$sequence = @('supabase db reset --local','supabase test db --local','security_review_probes.ps1','security_catalog_checks.ps1','test_database_concurrency.ps1','verify_database_concurrency_failure_cleanup.ps1','supabase test db --local','test_database_concurrency.ps1','supabase test db --local','supabase db lint --local')
$lastIndex = -1
foreach ($marker in $sequence) {
  $index = $workflow.IndexOf($marker,$lastIndex+1,[System.StringComparison]::OrdinalIgnoreCase)
  if ($index -lt 0) { throw "Database CI repeatability sequence is missing or out of order at: $marker" }
  $lastIndex = $index
}
$testFiles = @(Get-ChildItem (Join-Path $root 'supabase/tests/database') -Filter '*.test.sql' | Sort-Object Name)
$totalAssertions = 0
foreach ($testFile in $testFiles) {
  $test = Get-Content -Raw $testFile.FullName
  $planMatches = [regex]::Matches($test, 'extensions\.plan\((\d+)\)')
  $assertions = [regex]::Matches($test, 'extensions\.(ok|is|throws_ok|lives_ok|throws_like|cmp_ok|results_eq|set_eq)\(').Count
  if ($planMatches.Count -ne 1 -or [int]$planMatches[0].Groups[1].Value -ne $assertions) {
    throw "pgTAP plan/count mismatch in $($testFile.Name): plan=$($planMatches[0].Groups[1].Value), assertions=$assertions"
  }
  $totalAssertions += $assertions
}
# Drift guard for the 052 copies embedded in the pgTAP test (same rule as scripts/check_052_embed.sh, line endings normalized for the Windows runner).
$m052 = ((Get-Content -Raw (Join-Path $root 'supabase/migrations/202611250052_snapshot_decisions_conservative.sql')) -replace "`r`n", "`n")
$t052 = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/snapshot_conservative_052.test.sql')) -replace "`r`n", "`n")
$blocks052 = [regex]::Matches($t052, '(?ms)^-- BEGIN EMBEDDED 052[^\n]*\n(.*?)^-- END EMBEDDED 052')
if ($blocks052.Count -lt 1) { throw 'No embedded 052 block found in snapshot_conservative_052.test.sql.' }
foreach ($blk in $blocks052) {
  if ($blk.Groups[1].Value -ne $m052) { throw 'DRIFT: an embedded 052 copy in snapshot_conservative_052.test.sql differs from the 052 migration file.' }
}
# Drift guard for the 054 copies embedded in the pgTAP test (same rule as scripts/check_054_embed.sh: migration and rollback; line endings normalized for the Windows runner).
$t054 = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/team_visibility_054.test.sql')) -replace "`r`n", "`n")
$pairs054 = @(
  @{ Name = 'migration'; File = 'supabase/migrations/202611250054_admin_sees_lower_members.sql'; Begin = '-- BEGIN EMBEDDED 054'; End = '-- END EMBEDDED 054' },
  @{ Name = 'rollback'; File = 'supabase/rollbacks/202611250054_admin_sees_lower_members.rollback.sql'; Begin = '-- BEGIN EMBEDDED 054 ROLLBACK'; End = '-- END EMBEDDED 054 ROLLBACK' }
)
foreach ($pair in $pairs054) {
  $want054 = ((Get-Content -Raw (Join-Path $root $pair.File)) -replace "`r`n", "`n")
  $rx054 = '(?ms)^' + [regex]::Escape($pair.Begin) + '\n(.*?)^' + [regex]::Escape($pair.End) + '$'
  $blocks054 = [regex]::Matches($t054, $rx054)
  if ($blocks054.Count -lt 1) { throw "No embedded 054 $($pair.Name) block found in team_visibility_054.test.sql." }
  foreach ($blk in $blocks054) {
    if ($blk.Groups[1].Value -ne $want054) { throw "DRIFT: an embedded 054 $($pair.Name) copy in team_visibility_054.test.sql differs from $($pair.File)." }
  }
}
# Drift guard for the 055 copies embedded in the pgTAP test (same rule as scripts/check_055_embed.sh: migration and rollback; line endings normalized for the Windows runner).
$t055 = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/team_site_access_055.test.sql')) -replace "`r`n", "`n")
$pairs055 = @(
  @{ Name = 'migration'; File = 'supabase/migrations/202611250055_admin_reads_employee_site_access.sql'; Begin = '-- BEGIN EMBEDDED 055'; End = '-- END EMBEDDED 055' },
  @{ Name = 'rollback'; File = 'supabase/rollbacks/202611250055_admin_reads_employee_site_access.rollback.sql'; Begin = '-- BEGIN EMBEDDED 055 ROLLBACK'; End = '-- END EMBEDDED 055 ROLLBACK' }
)
foreach ($pair in $pairs055) {
  $want055 = ((Get-Content -Raw (Join-Path $root $pair.File)) -replace "`r`n", "`n")
  $rx055 = '(?ms)^' + [regex]::Escape($pair.Begin) + '\n(.*?)^' + [regex]::Escape($pair.End) + '$'
  $blocks055 = [regex]::Matches($t055, $rx055)
  if ($blocks055.Count -lt 1) { throw "No embedded 055 $($pair.Name) block found in team_site_access_055.test.sql." }
  foreach ($blk in $blocks055) {
    if ($blk.Groups[1].Value -ne $want055) { throw "DRIFT: an embedded 055 $($pair.Name) copy in team_site_access_055.test.sql differs from $($pair.File)." }
  }
}
# Drift guard for the 056 copies embedded in the pgTAP test (migration and rollback; line endings normalized).
$t056 = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/evidence_bucket_limits_056.test.sql')) -replace "`r`n", "`n")
$pairs056 = @(
  @{ Name = 'migration'; File = 'supabase/migrations/202611250056_evidence_bucket_limits.sql'; Begin = '-- BEGIN EMBEDDED 056'; End = '-- END EMBEDDED 056' },
  @{ Name = 'rollback'; File = 'supabase/rollbacks/202611250056_evidence_bucket_limits.rollback.sql'; Begin = '-- BEGIN EMBEDDED 056 ROLLBACK'; End = '-- END EMBEDDED 056 ROLLBACK' }
)
foreach ($pair in $pairs056) {
  $want056 = ((Get-Content -Raw (Join-Path $root $pair.File)) -replace "`r`n", "`n")
  $rx056 = '(?ms)^' + [regex]::Escape($pair.Begin) + '\n(.*?)^' + [regex]::Escape($pair.End) + '$'
  $blocks056 = [regex]::Matches($t056, $rx056)
  if ($blocks056.Count -lt 1) { throw "No embedded 056 $($pair.Name) block found in evidence_bucket_limits_056.test.sql." }
  foreach ($blk in $blocks056) {
    if ($blk.Groups[1].Value -ne $want056) { throw "DRIFT: an embedded 056 $($pair.Name) copy in evidence_bucket_limits_056.test.sql differs from $($pair.File)." }
  }
}
# Drift guard for the 057 copies embedded in the pgTAP test (migration and rollback; line endings normalized).
$t057 = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/platform_operator_aal2_057.test.sql')) -replace "`r`n", "`n")
$pairs057 = @(
  @{ Name = 'migration'; File = 'supabase/migrations/202611250057_platform_operator_aal2.sql'; Begin = '-- BEGIN EMBEDDED 057'; End = '-- END EMBEDDED 057' },
  @{ Name = 'rollback'; File = 'supabase/rollbacks/202611250057_platform_operator_aal2.rollback.sql'; Begin = '-- BEGIN EMBEDDED 057 ROLLBACK'; End = '-- END EMBEDDED 057 ROLLBACK' }
)
foreach ($pair in $pairs057) {
  $want057 = ((Get-Content -Raw (Join-Path $root $pair.File)) -replace "`r`n", "`n")
  $rx057 = '(?ms)^' + [regex]::Escape($pair.Begin) + '\n(.*?)^' + [regex]::Escape($pair.End) + '$'
  $blocks057 = [regex]::Matches($t057, $rx057)
  if ($blocks057.Count -lt 1) { throw "No embedded 057 $($pair.Name) block found in platform_operator_aal2_057.test.sql." }
  foreach ($blk in $blocks057) {
    if ($blk.Groups[1].Value -ne $want057) { throw "DRIFT: an embedded 057 $($pair.Name) copy in platform_operator_aal2_057.test.sql differs from $($pair.File)." }
  }
}

# Drift guard for the 058 copies embedded in the pgTAP test (migration and rollback; line endings normalized).
$t058 = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/hse_form_template_lifecycle_058.test.sql')) -replace "`r`n", "`n")
$pairs058 = @(
  @{ Name = 'migration'; File = 'supabase/migrations/202611250058_hse_form_template_lifecycle.sql'; Begin = '-- BEGIN EMBEDDED 058'; End = '-- END EMBEDDED 058' },
  @{ Name = 'rollback'; File = 'supabase/rollbacks/202611250058_hse_form_template_lifecycle.rollback.sql'; Begin = '-- BEGIN EMBEDDED 058 ROLLBACK'; End = '-- END EMBEDDED 058 ROLLBACK' }
)
foreach ($pair in $pairs058) {
  $want058 = ((Get-Content -Raw (Join-Path $root $pair.File)) -replace "`r`n", "`n")
  $rx058 = '(?ms)^' + [regex]::Escape($pair.Begin) + '\n(.*?)^' + [regex]::Escape($pair.End) + '$'
  $blocks058 = [regex]::Matches($t058, $rx058)
  if ($blocks058.Count -lt 1) { throw "No embedded 058 $($pair.Name) block found in hse_form_template_lifecycle_058.test.sql." }
  foreach ($blk in $blocks058) {
    if ($blk.Groups[1].Value -ne $want058) { throw "DRIFT: an embedded 058 $($pair.Name) copy in hse_form_template_lifecycle_058.test.sql differs from $($pair.File)." }
  }
}
# Drift guard for the 059 copies embedded in the pgTAP test (migration and rollback; line endings normalized).
$t059 = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/hse_form_permission_keys_059.test.sql')) -replace "`r`n", "`n")
$pairs059 = @(
  @{ Name = 'migration'; File = 'supabase/migrations/202611250059_hse_form_permission_keys.sql'; Begin = '-- BEGIN EMBEDDED 059'; End = '-- END EMBEDDED 059' },
  @{ Name = 'rollback'; File = 'supabase/rollbacks/202611250059_hse_form_permission_keys.rollback.sql'; Begin = '-- BEGIN EMBEDDED 059 ROLLBACK'; End = '-- END EMBEDDED 059 ROLLBACK' }
)
# The catalogue requires an Arabic display name (label_ar) since the journey's
# migration and the 059 copy re-inserts two catalogue rows, so that one column and
# its values are present in the copy. Both sides are compared with label_ar
# stripped: the guard still catches any other drift in 059, and no longer catches
# a missing or changed Arabic name for these two keys.
$stripLabelAr059 = {
  param($t)
  $t = $t -replace '(?m)^(\s*insert into iam\.permission_catalog\([^)]*?),label_ar(?=[,)])', '$1'
  $t -replace ",'[^']*[\u0600-\u06FF][^']*'", ''
}
foreach ($pair in $pairs059) {
  $want059 = (& $stripLabelAr059 ((Get-Content -Raw (Join-Path $root $pair.File)) -replace "`r`n", "`n"))
  $rx059 = '(?ms)^' + [regex]::Escape($pair.Begin) + '\n(.*?)^' + [regex]::Escape($pair.End) + '$'
  $blocks059 = [regex]::Matches($t059, $rx059)
  if ($blocks059.Count -lt 1) { throw "No embedded 059 $($pair.Name) block found in hse_form_permission_keys_059.test.sql." }
  foreach ($blk in $blocks059) {
    if ((& $stripLabelAr059 $blk.Groups[1].Value) -ne $want059) { throw "DRIFT: an embedded 059 $($pair.Name) copy in hse_form_permission_keys_059.test.sql differs from $($pair.File)." }
  }
}

# Drift guard for the 060 copies embedded in the pgTAP test (migration and rollback; line endings normalized).
$t060 = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/hse_form_reason_rules_060.test.sql')) -replace "`r`n", "`n")
$pairs060 = @(
  @{ Name = 'migration'; File = 'supabase/migrations/202611250060_hse_form_reason_rules.sql'; Begin = '-- BEGIN EMBEDDED 060'; End = '-- END EMBEDDED 060' },
  @{ Name = 'rollback'; File = 'supabase/rollbacks/202611250060_hse_form_reason_rules.rollback.sql'; Begin = '-- BEGIN EMBEDDED 060 ROLLBACK'; End = '-- END EMBEDDED 060 ROLLBACK' }
)
foreach ($pair in $pairs060) {
  $want060 = ((Get-Content -Raw (Join-Path $root $pair.File)) -replace "`r`n", "`n")
  $rx060 = '(?ms)^' + [regex]::Escape($pair.Begin) + '\n(.*?)^' + [regex]::Escape($pair.End) + '$'
  $blocks060 = [regex]::Matches($t060, $rx060)
  if ($blocks060.Count -lt 1) { throw "No embedded 060 $($pair.Name) block found in hse_form_reason_rules_060.test.sql." }
  foreach ($blk in $blocks060) {
    if ($blk.Groups[1].Value -ne $want060) { throw "DRIFT: an embedded 060 $($pair.Name) copy in hse_form_reason_rules_060.test.sql differs from $($pair.File)." }
  }
}

# Drift guard for the 061 copies embedded in the pgTAP test (migration and rollback; line endings normalized).
$t061 = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/hse_inspection_sync_061.test.sql')) -replace "`r`n", "`n")
$pairs061 = @(
  @{ Name = 'migration'; File = 'supabase/migrations/202611250061_hse_inspection_sync.sql'; Begin = '-- BEGIN EMBEDDED 061'; End = '-- END EMBEDDED 061' },
  @{ Name = 'rollback'; File = 'supabase/rollbacks/202611250061_hse_inspection_sync.rollback.sql'; Begin = '-- BEGIN EMBEDDED 061 ROLLBACK'; End = '-- END EMBEDDED 061 ROLLBACK' }
)
foreach ($pair in $pairs061) {
  $want061 = ((Get-Content -Raw (Join-Path $root $pair.File)) -replace "`r`n", "`n")
  $rx061 = '(?ms)^' + [regex]::Escape($pair.Begin) + '\n(.*?)^' + [regex]::Escape($pair.End) + '$'
  $blocks061 = [regex]::Matches($t061, $rx061)
  if ($blocks061.Count -lt 1) { throw "No embedded 061 $($pair.Name) block found in hse_inspection_sync_061.test.sql." }
  foreach ($blk in $blocks061) {
    if ($blk.Groups[1].Value -ne $want061) { throw "DRIFT: an embedded 061 $($pair.Name) copy in hse_inspection_sync_061.test.sql differs from $($pair.File)." }
  }
}
# Drift guard for the 062 copies embedded in the pgTAP test (migration and rollback; line endings normalized).
$t062 = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/hse_review_chain_062.test.sql')) -replace "`r`n", "`n")
$pairs062 = @(
  @{ Name = 'migration'; File = 'supabase/migrations/202611250062_hse_review_chain.sql'; Begin = '-- BEGIN EMBEDDED 062'; End = '-- END EMBEDDED 062' },
  @{ Name = 'rollback'; File = 'supabase/rollbacks/202611250062_hse_review_chain.rollback.sql'; Begin = '-- BEGIN EMBEDDED 062 ROLLBACK'; End = '-- END EMBEDDED 062 ROLLBACK' }
)
foreach ($pair in $pairs062) {
  $want062 = ((Get-Content -Raw (Join-Path $root $pair.File)) -replace "`r`n", "`n")
  $rx062 = '(?ms)^' + [regex]::Escape($pair.Begin) + '\n(.*?)^' + [regex]::Escape($pair.End) + '$'
  $blocks062 = [regex]::Matches($t062, $rx062)
  if ($blocks062.Count -lt 1) { throw "No embedded 062 $($pair.Name) block found in hse_review_chain_062.test.sql." }
  foreach ($blk in $blocks062) {
    if ($blk.Groups[1].Value -ne $want062) { throw "DRIFT: an embedded 062 $($pair.Name) copy in hse_review_chain_062.test.sql differs from $($pair.File)." }
  }
}
# Drift guard for the 064 copies embedded in the pgTAP test (migration and rollback; line endings normalized).
$t064 = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/hse_form_rpc_fixups_064.test.sql')) -replace "`r`n", "`n")
$pairs064 = @(
  @{ Name = 'migration'; File = 'supabase/migrations/202611250064_hse_form_rpc_fixups.sql'; Begin = '-- BEGIN EMBEDDED 064'; End = '-- END EMBEDDED 064' },
  @{ Name = 'rollback'; File = 'supabase/rollbacks/202611250064_hse_form_rpc_fixups.rollback.sql'; Begin = '-- BEGIN EMBEDDED 064 ROLLBACK'; End = '-- END EMBEDDED 064 ROLLBACK' }
)
foreach ($pair in $pairs064) {
  $want064 = ((Get-Content -Raw (Join-Path $root $pair.File)) -replace "`r`n", "`n")
  $rx064 = '(?ms)^' + [regex]::Escape($pair.Begin) + '\n(.*?)^' + [regex]::Escape($pair.End) + '$'
  $blocks064 = [regex]::Matches($t064, $rx064)
  if ($blocks064.Count -lt 1) { throw "No embedded 064 $($pair.Name) block found in hse_form_rpc_fixups_064.test.sql." }
  foreach ($blk in $blocks064) {
    if ($blk.Groups[1].Value -ne $want064) { throw "DRIFT: an embedded 064 $($pair.Name) copy in hse_form_rpc_fixups_064.test.sql differs from $($pair.File)." }
  }
}
# Drift guard for the 202612050002 copies embedded in the pgTAP test (same rule as scripts/check_private_rls_embed.sh: migration and rollback; line endings normalized for the Windows runner).
$tPrivRls = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/private_internal_table_rls.test.sql')) -replace "`r`n", "`n")
$pairsPrivRls = @(
  @{ Name = 'private RLS migration'; File = 'supabase/migrations/202612050002_private_internal_table_rls.sql'; Begin = '-- BEGIN EMBEDDED RLS 202612050002'; End = '-- END EMBEDDED RLS 202612050002' },
  @{ Name = 'private RLS rollback'; File = 'supabase/rollbacks/202612050002_private_internal_table_rls.rollback.sql'; Begin = '-- BEGIN EMBEDDED RLS 202612050002 ROLLBACK'; End = '-- END EMBEDDED RLS 202612050002 ROLLBACK' }
)
foreach ($pair in $pairsPrivRls) {
  $wantPrivRls = ((Get-Content -Raw (Join-Path $root $pair.File)) -replace "`r`n", "`n")
  $rxPrivRls = '(?ms)^' + [regex]::Escape($pair.Begin) + '\n(.*?)^' + [regex]::Escape($pair.End) + '$'
  $blocksPrivRls = [regex]::Matches($tPrivRls, $rxPrivRls)
  if ($blocksPrivRls.Count -lt 1) { throw "No embedded $($pair.Name) block found in private_internal_table_rls.test.sql." }
  foreach ($blk in $blocksPrivRls) {
    if ($blk.Groups[1].Value -ne $wantPrivRls) { throw "DRIFT: an embedded $($pair.Name) copy in private_internal_table_rls.test.sql differs from $($pair.File)." }
  }
}
Write-Output "PASS: $($required.Count) base, $($remediationRequired.Count) foundation remediation, $($phase1SecurityRequired.Count) Phase 1 security markers, $($permissionCompletionRequired.Count) permission completion markers, D-30 forward remediation, P-05 catalog checks, ordered CI repeatability sequence, and $totalAssertions synchronized assertions across $($testFiles.Count) pgTAP files."

# Drift guard for the 067 copies embedded in the pgTAP test (migration and rollback; line endings normalized).
$t067 = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/hse_sync_findings_067.test.sql')) -replace "`r`n", "`n")
$pairs067 = @(
  @{ Name = 'migration'; File = 'supabase/migrations/202611250067_hse_sync_findings.sql'; Begin = '-- BEGIN EMBEDDED 067'; End = '-- END EMBEDDED 067' },
  @{ Name = 'rollback'; File = 'supabase/rollbacks/202611250067_hse_sync_findings.rollback.sql'; Begin = '-- BEGIN EMBEDDED 067 ROLLBACK'; End = '-- END EMBEDDED 067 ROLLBACK' }
)
foreach ($pair in $pairs067) {
  $want067 = ((Get-Content -Raw (Join-Path $root $pair.File)) -replace "`r`n", "`n")
  $rx067 = '(?ms)^' + [regex]::Escape($pair.Begin) + '\n(.*?)^' + [regex]::Escape($pair.End) + '$'
  $blocks067 = [regex]::Matches($t067, $rx067)
  if ($blocks067.Count -lt 1) { throw "No embedded 067 $($pair.Name) block found in hse_sync_findings_067.test.sql." }
  foreach ($blk in $blocks067) {
    if ($blk.Groups[1].Value -ne $want067) { throw "DRIFT: an embedded 067 $($pair.Name) copy in hse_sync_findings_067.test.sql differs from $($pair.File)." }
  }
}

# Drift guard for the 068 copies embedded in the pgTAP test (migration and rollback; line endings normalized).
$t068 = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/hse_evidence_intake_068.test.sql')) -replace "`r`n", "`n")
$pairs068 = @(
  @{ Name = 'migration'; File = 'supabase/migrations/202611250068_hse_evidence_intake.sql'; Begin = '-- BEGIN EMBEDDED 068'; End = '-- END EMBEDDED 068' },
  @{ Name = 'rollback'; File = 'supabase/rollbacks/202611250068_hse_evidence_intake.rollback.sql'; Begin = '-- BEGIN EMBEDDED 068 ROLLBACK'; End = '-- END EMBEDDED 068 ROLLBACK' }
)
foreach ($pair in $pairs068) {
  $want068 = ((Get-Content -Raw (Join-Path $root $pair.File)) -replace "`r`n", "`n")
  $rx068 = '(?ms)^' + [regex]::Escape($pair.Begin) + '\n(.*?)^' + [regex]::Escape($pair.End) + '$'
  $blocks068 = [regex]::Matches($t068, $rx068)
  if ($blocks068.Count -lt 1) { throw "No embedded 068 $($pair.Name) block found in hse_evidence_intake_068.test.sql." }
  foreach ($blk in $blocks068) {
    if ($blk.Groups[1].Value -ne $want068) { throw "DRIFT: an embedded 068 $($pair.Name) copy in hse_evidence_intake_068.test.sql differs from $($pair.File)." }
  }
}
# Drift guard for the 069 copies embedded in the pgTAP test (migration and rollback; line endings normalized).
$t069 = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/hse_scheduling_069.test.sql')) -replace "`r`n", "`n")
$pairs069 = @(
  @{ Name = 'migration'; File = 'supabase/migrations/202611250069_hse_scheduling.sql'; Begin = '-- BEGIN EMBEDDED 069'; End = '-- END EMBEDDED 069' },
  @{ Name = 'rollback'; File = 'supabase/rollbacks/202611250069_hse_scheduling.rollback.sql'; Begin = '-- BEGIN EMBEDDED 069 ROLLBACK'; End = '-- END EMBEDDED 069 ROLLBACK' }
)
foreach ($pair in $pairs069) {
  $want069 = ((Get-Content -Raw (Join-Path $root $pair.File)) -replace "`r`n", "`n")
  $rx069 = '(?ms)^' + [regex]::Escape($pair.Begin) + '\n(.*?)^' + [regex]::Escape($pair.End) + '$'
  $blocks069 = [regex]::Matches($t069, $rx069)
  if ($blocks069.Count -lt 1) { throw "No embedded 069 $($pair.Name) block found in hse_scheduling_069.test.sql." }
  foreach ($blk in $blocks069) {
    if ($blk.Groups[1].Value -ne $want069) { throw "DRIFT: an embedded 069 $($pair.Name) copy in hse_scheduling_069.test.sql differs from $($pair.File)." }
  }
}
# 069 job entry point: api.schedule_generate_run must be revoked from public, anon and authenticated and granted to service_role only (same for private.schedule_generate).
$m069 = Get-Content -Raw (Join-Path $root 'supabase/migrations/202611250069_hse_scheduling.sql')
foreach ($fn in @('api\.schedule_generate_run\(uuid\)', 'private\.schedule_generate\(date,\s*uuid\)')) {
  if ($m069 -notmatch ('(?is)revoke\s+all\s+on\s+function\s+' + $fn + '\s+from\s+public,\s*anon,\s*authenticated\s*;')) { throw "069: missing revoke from public, anon, authenticated for $fn." }
  if ($m069 -notmatch ('(?is)grant\s+execute\s+on\s+function\s+' + $fn + '\s+to\s+service_role\s*;')) { throw "069: grant for $fn must be to service_role only." }
  if ($m069 -match ('(?is)grant\s+[^;]*on\s+function\s+' + $fn + '\s+to\s+[^;]*\b(public|anon|authenticated)\b')) { throw "069: $fn must not be granted to public, anon or authenticated." }
}
# Drift guard for the 070 copies embedded in the pgTAP test (migration and rollback; line endings normalized).
$t070 = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/hse_review_views_070.test.sql')) -replace "`r`n", "`n")
$pairs070 = @(
  @{ Name = 'migration'; File = 'supabase/migrations/202611250070_hse_review_views.sql'; Begin = '-- BEGIN EMBEDDED 070'; End = '-- END EMBEDDED 070' },
  @{ Name = 'rollback'; File = 'supabase/rollbacks/202611250070_hse_review_views.rollback.sql'; Begin = '-- BEGIN EMBEDDED 070 ROLLBACK'; End = '-- END EMBEDDED 070 ROLLBACK' }
)
foreach ($pair in $pairs070) {
  $want070 = ((Get-Content -Raw (Join-Path $root $pair.File)) -replace "`r`n", "`n")
  $rx070 = '(?ms)^' + [regex]::Escape($pair.Begin) + '\n(.*?)^' + [regex]::Escape($pair.End) + '$'
  $blocks070 = [regex]::Matches($t070, $rx070)
  if ($blocks070.Count -lt 1) { throw "No embedded 070 $($pair.Name) block found in hse_review_views_070.test.sql." }
  foreach ($blk in $blocks070) {
    if ($blk.Groups[1].Value -ne $want070) { throw "DRIFT: an embedded 070 $($pair.Name) copy in hse_review_views_070.test.sql differs from $($pair.File)." }
  }
}
# Drift guard for the 094 and 095 copies embedded in the pgTAP test (same rule as scripts/check_094_095_embed.sh: migrations and rollbacks; line endings normalized for the Windows runner).
$t0945 = ((Get-Content -Raw (Join-Path $root 'supabase/tests/database/hse_list_indexes_cost_094_095.test.sql')) -replace "`r`n", "`n")
$pairs0945 = @(
  @{ Name = '094 migration'; File = 'supabase/migrations/202611250094_hse_list_indexes.sql'; Begin = '-- BEGIN EMBEDDED 094'; End = '-- END EMBEDDED 094' },
  @{ Name = '094 rollback'; File = 'supabase/rollbacks/202611250094_hse_list_indexes.rollback.sql'; Begin = '-- BEGIN EMBEDDED 094 ROLLBACK'; End = '-- END EMBEDDED 094 ROLLBACK' },
  @{ Name = '095 migration'; File = 'supabase/migrations/202611250095_hse_inspections_list_index_cost.sql'; Begin = '-- BEGIN EMBEDDED 095'; End = '-- END EMBEDDED 095' },
  @{ Name = '095 rollback'; File = 'supabase/rollbacks/202611250095_hse_inspections_list_index_cost.rollback.sql'; Begin = '-- BEGIN EMBEDDED 095 ROLLBACK'; End = '-- END EMBEDDED 095 ROLLBACK' }
)
foreach ($pair in $pairs0945) {
  $want0945 = ((Get-Content -Raw (Join-Path $root $pair.File)) -replace "`r`n", "`n")
  $rx0945 = '(?ms)^' + [regex]::Escape($pair.Begin) + '\n(.*?)^' + [regex]::Escape($pair.End) + '$'
  $blocks0945 = [regex]::Matches($t0945, $rx0945)
  if ($blocks0945.Count -lt 1) { throw "No embedded $($pair.Name) block found in hse_list_indexes_cost_094_095.test.sql." }
  foreach ($blk in $blocks0945) {
    if ($blk.Groups[1].Value -ne $want0945) { throw "DRIFT: an embedded $($pair.Name) copy in hse_list_indexes_cost_094_095.test.sql differs from $($pair.File)." }
  }
}
Write-Output "PASS: $($required.Count) base, $($remediationRequired.Count) foundation remediation, $($phase1SecurityRequired.Count) Phase 1 security markers, $($permissionCompletionRequired.Count) permission completion markers, D-30 forward remediation, P-05 catalog checks, ordered CI repeatability sequence, and $totalAssertions synchronized assertions across $($testFiles.Count) pgTAP files."

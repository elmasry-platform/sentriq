# Database Migrations & Schema Conventions (`sentriq`, 2026-12-26)

- **Baseline on `main` (`5a6ac2c1`)**: `206` migrations ending at `202612200025_hse_site_scope.sql` (all applied on `recovera` TEST in run `50928536528`).
- **Combined V1 Candidate (`main` + `#101`, `#108`, `#110`, `#111`, `#113`)**: `213` migrations ending at `202612230003_sec06_operator_entry_gate.sql` (`4513` synchronized assertions across `107` pgTAP files; `check_latest_migration.sh` & `check_database_contract.ps1` green).
- **Mandatory Pipeline Rules (`docs/MIGRATION_PIPELINE_RULES.md`)**:
  1. Deploy detects **added** files (`git diff --diff-filter=A`); never patch an unapplied migration in place — renumber above remote ledger head and delete the old file in the same push.
  2. Migrations sorting **below** the remote ledger head are rejected by `scripts/migration_plan.sh`. Always merge lower numbers first: `0028`/`0029` (`#101`) -> `0036` (`#108`) -> `0038` (`#110`) -> `230001` (`#111`) -> `230002`/`230003` (`#113`).
  3. Merge DB migrations and confirm `deploy-migrations` finished on `recovera` **before** merging Backend/UI code calling new columns/signatures (e.g., 5-arg `api.route_authorize`).
- **Owner-Locked Migration Slots (Hold Until Approved)**:
  - `202612200026`–`0027` / `0034`: B1 AAL2/MFA (`#42`, `#99`, `#98`, `#100`).
  - `202612200031`–`0033`: C1 Evidence Worker login & `type_rejected` (`#43`).
  - `202612200035`: A1 Platform Sub-owner default-deny (`#41`).
- **Disabled Post-V1 Modules (Owner V1 Scope Freeze Decision, Approved 2026-12-26)**: `202612150007_core_module_entitlements.sql` seeds `hazards_risk` (Hazards & Risk, Priority 4) and `incident_mgmt` (Incident Management, Priority 5) in `core.modules` with `enabled = false` and `state = 'planned'` in `core.tenant_entitlements`. Both are officially deferred to Post-V1 and must not be reopened during V1 closeout.
- **Function Hardening**: Every `SECURITY DEFINER` function uses `SET search_path = ''`, schema-qualified names, explicit `REVOKE ALL` from `public, anon` (and `service_role` unless machine-only), and registration in `scripts/security_catalog_checks.ps1`.

# Database Migrations & Schema Conventions (`sentriq`)

- **Baseline on `main` (`2ee2f8d`)**: `116` migrations (`supabase/migrations/`), ending at `202612040004_hse_draft_confidentiality_children.sql`, with reversible `.rollback.sql` scripts (`59` rollback files) and `78` pgTAP suites (`supabase/tests/database/`, rising to `79` / `4057`+ assertions on PR #45 with `120` migrations).
- **Strict Prefix Ordering (`scripts/check_latest_migration.sh`, `scripts/check_database_contract.ps1`)**:
  - Migration prefixes must be unique and sort monotonically by both version and filename string (`12` vs `14` digits matters).
  - Unblocked open PR slot allocations ahead of Owner-locked `20261206*` PRs (`#41`–`#43`):
    - PR #38 (`security/p2-01-evidence-storage-confirmed-only`): `202612050001` (`F-DB-08`)
    - PR #40 (`security/p1-private-internal-table-rls`): `202612050002` (`F-DB-02`)
    - PR #39 (`security/null-safe-service-role-checks`): `202612050003` (`F-DB-01`)
    - PR #45 (`feat/findings-derivation-and-action-api`): `202612050004`–`202612050007` (findings derivation + action RPCs + actor display name + single-pass dashboard/reports)
- **API & Private Function Discipline**:
  - Client-callable functions live in `api` with explicit `GRANT EXECUTE TO authenticated` registered in `scripts/security_catalog_checks.ps1`.
  - Internal helpers live in `private` with `SECURITY DEFINER`, `SET search_path = ''`, and `REVOKE ALL ... FROM public, anon, authenticated, service_role` (note triggers/helpers used only by triggers/RPCs stay non-executable by clients).
- **Zero-Stage Auto-Approval**: `private.guard_inspection_update()` routes `reviewStages = 0` submissions (without critical findings) directly to `approved`; `inspection_derive_findings` (`202612050004`) fires when `old.status in ('draft', 'returned') and new.status in ('submitted', 'approved')`.

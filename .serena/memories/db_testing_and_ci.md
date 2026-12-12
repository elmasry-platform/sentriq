# Database Testing, Catalog Contracts & CI (`sentriq`)

- **CI Pipeline (`.github/workflows/database.yml`)**:
  1. `static-contract` (PowerShell): runs `scripts/check_database_contract.ps1` (enforces exact `extensions.plan(N)` assertion counts across every `*.test.sql`, 052 embedded snapshot drift, workflow repeatability order), `scripts/security_catalog_checks.ps1` (audits `SECURITY DEFINER` catalog & `authenticated` ACLs — update allowlists when adding new `api.*` RPCs), and `scripts/check_latest_migration.sh`.
  2. `supabase-database`: spins up a disposable local Supabase stack via Supabase CLI, applies all migrations from an empty DB, runs pgTAP 3 times (initial, after concurrency cleanup tests, and after injected failure tests), verifies Auth signup gate against local Auth, and lints schemas.
  3. `deploy-migrations`: ONLY runs on `push` to `main` (`supabase db push --project-ref ekwimtbmfouiobjwpuev` -> `recovera` TEST).
- **pgTAP Fixture Pitfalls**:
  - `202611250075_hse_default_reviewer_rule.sql`: submitting an inspection requires an active, site-scoped independent member (other than inspector/`auth.uid()`) carrying an explicit `allow` (`can_write=true`) decision or role for `hse.inspections.review.final_reviewer` — plain `company_admin`/`company_superadmin` without an explicit grant does not satisfy `has_default_reviewer()`.
  - `202611250048_superadmin_hardening.sql`: `a00_superadmin_target_guard` blocks `authenticated`/`anon` from inserting `iam.task_assignments` or permission decisions targeting a `company_superadmin` unless `private.is_platform_operator()`.
  - Never query RLS-protected tables inline inside negative `throws_ok` arguments as an unprivileged user (use `pg_temp` setup under `postgres` role beforehand).

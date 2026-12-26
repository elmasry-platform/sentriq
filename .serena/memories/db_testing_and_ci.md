# Database Testing, Catalog Contracts & CI (`sentriq`, 2026-12-26)

- **CI Pipeline (`.github/workflows/database.yml` & `.github/workflows/storage-http.yml`)**:
  1. `static-contract` (`windows-latest`): runs `scripts/check_database_contract.ps1` (validates exact `extensions.plan(N)` counts across all `*.test.sql`, embedded migration/rollback copies, marker checks, and workflow repeatability order).
  2. `workflow-logic`: tests `scripts/migration_plan.sh` parser and `scripts/db_connection.sh` IPv4 pooler checks.
  3. `supabase-database`: disposable local Supabase CLI `3.4.0`, empty-DB migration apply, `export_catalog_snapshot.sh --check`, pgTAP 3x repeatability, F-01/F-02 probes, `scripts/security_catalog_checks.ps1`, Auth signup gate canary, F-03 concurrency + failure cleanup, `supabase db lint`, and `scripts/test_populated_upgrade.sh` (upgrade/rollback over seeded rows — includes `20261223*` series on `#113`).
  4. `storage-http` (`storage-http.yml`): real local Storage + GoTrue HTTP matrix (note: transient Docker port `0.0.0.0:54324` collisions can be resolved with `gh run rerun <id> --failed`).
  5. `pooler-dry-run` / `deploy-migrations`: `deploy-migrations` runs ONLY on `push` to `main` against `recovera` (`ekwimtbmfouiobjwpuev`) over IPv4 pooler `aws-0-eu-central-1.pooler.supabase.com:5432`. Note: `push` runs on `codex/**` fail `pooler-dry-run` by design when remote ledger is behind unmerged PRs.
- **Local Verification (No local Supabase CLI required for static contract)**:
  - `bash scripts/check_latest_migration.sh`
  - `docker run --rm -v "$PWD:/repo" -w /repo mcr.microsoft.com/powershell pwsh ./scripts/check_database_contract.ps1`
- **GitHub CLI Rule**: Never pass `statusCheckRollup` to `gh pr view --json`; inspect via `gh run list` + `gh run view <id> --json status,conclusion,jobs`.
- **pgTAP Pitfalls**: Always reset `request.jwt.claims` to `''` when switching `request.jwt.claim.sub`; keep `iam.platform_operators` `created_by` non-null for `subowner` and null for `owner`; remember `pgTAP` runs as `postgres` unless `set local role authenticated;` is executed (caller-path tests must switch role).

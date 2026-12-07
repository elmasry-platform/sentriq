# SENTRIQ Database (`elmasry-platform/sentriq`) — Core Memory

- **Repository**: `elmasry-platform/sentriq` — PostgreSQL/Supabase source of truth for schema (`core`, `iam`, `hse`, `audit`, `api`, `private`), forced RLS, triggers, RPCs, pgTAP suite, and security catalog tests.
- **CRITICAL DATABASE SAFETY RULE**: Merging/pushing into `main` triggers `.github/workflows/database.yml` (`deploy-migrations` -> `supabase db push` onto Supabase TEST `recovera`, ref `ekwimtbmfouiobjwpuev`). NEVER merge PRs into `main` or run `supabase db push` without explicit Owner authorization.
- **Owner Locks**:
  - `A1`: PR #41 (`202612060001`, Sub-owner default-allow vs default-deny + 5 keys)
  - `B1`: PR #42 (`202612060002`, AAL2 Option A vs Option B)
  - `C1`: PR #43 (`202612060003`/`0004`, Evidence Worker role separation)
- **Shared Cross-Repo Memory**: `../.serena/memories/core.md` (covers Backend `sentriq_backend` & Production UI `sentriq_ui_prod`).

## Focused Memories
- `mem:db_migrations_and_schema` — Schema boundaries, strict migration ordering (`check_latest_migration.sh`), rollback discipline, open PR migration slot allocations (`#38`–`#45`).
- `mem:db_rls_and_authz` — Forced RLS, draft inspection confidentiality, NULL-safe `service_role`/`auth.uid()` guards, `guard_action_update` ownership lock, migration 054 email hierarchy.
- `mem:db_testing_and_ci` — PowerShell static/catalog checks, disposable local Supabase pgTAP 3x repeatability, concurrency cleanup, Auth signup canary, and hosted deploy trigger.

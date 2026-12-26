# SENTRIQ Database (`elmasry-platform/sentriq`) — Core Memory (V1 Closeout, 2026-12-26)

- **Repository**: `elmasry-platform/sentriq` — PostgreSQL/Supabase schema, migrations, forced RLS, triggers, pgTAP suites, catalog/security probes.
- **`main` Baseline**: `5a6ac2c1d7215a5cff1a034ffa620a11883125e8` (`206` migrations, latest `202612200025_hse_site_scope.sql`, applied on `recovera` TEST `ekwimtbmfouiobjwpuev` in run `50928536528`).
- **DEPLOY SAFETY LOCK**: Merging/pushing to `main` triggers `.github/workflows/database.yml` (`deploy-migrations` -> `supabase db push --project-ref ekwimtbmfouiobjwpuev` over IPv4 pooler `aws-0-eu-central-1.pooler.supabase.com:5432`). NEVER merge to `main` or run `supabase db push` without explicit Owner release authorization.
- **V1 Release Candidate PRs (Strict Merge Order — Ascending Migrations)**:
  1. PR `#101` (`security/actor-identity-session-derived` @ `f232d91d`) — `202612200028`–`0029` (session-derived actor, system identity, `effective_permission` anti-oracle, operator null-membership fix in `route_authorize`).
  2. PR `#108` (`fix/platform-module-grant-on-patch` @ `eee45780`, marked ready) — `202612200036` (module switch creates plan row & reactivates grant with finite expiry).
  3. PR `#110` (`fix/member-entitlement-operator-read` @ `4557402f`) — `202612200038` (explicit end date required for member entitlements + pgTAP artifacts).
  4. PR `#111` (`codex/journey-can-status` @ `d25f13a5`) — `202612230001` (closes suspended-company & unentitled-module bypass in `private.journey_can`). *Note: PR `#112` (`4201c9f1`) is the intentionally-red proof test superseded by `#111`.*
  5. PR `#113` (`local/sec-06-site-isolation` @ `131213aa`) — `202612230002`–`0003` (SEC-06 site-scoped reporting/dashboard reads, 5-arg `route_authorize`, `my_capabilities` site scope, operator entry gate).
  6. PR `#107` (`ci/deploy-guard` @ `9c10f825`) — `.github/workflows/main-is-live.yml` (set-equality ledger drift guard).
  7. PR `#46` (`docs/serena-project-memory`) — this Serena memory refresh.
- **Owner Policy Locks (DO NOT MERGE / DO NOT REOPEN)**:
  - `A1`: PR `#41` (`security/p0-platform-permission-default-deny`, draft) — Sub-owner default-allow vs default-deny (`202612200035`).
  - `B1`: PR `#42` (`202612200026`), PR `#98` (`202612200034`), PR `#99` (`202612200027`), PR `#100` (HTTP AAL2 probe) — MFA/AAL2 rollout; NEVER enable `require_aal2` before operator enrollment.
  - `C1`: PR `#43` (`202612200031`–`0033`, draft) — Evidence Worker DB login & `type_rejected` state separation.
  - Draft inventory PR `#44` (`security/secdef-inventory-ci`) — optional post-V1 CI audit check.
- **Formal Owner V1 Scope Freeze Decision (Approved 2026-12-26)**:
  - V1 scope is formally approved and frozen at Priorities 1–3 (Company/People/Sites/Org Units/Engagements/Platform Console; Library/Forms/Inspections/Reviews/Schedules/Evidence; Findings/Corrective Actions/Dashboards/Reports).
  - **Hazards & Risk** (`hazards_risk`, Priority 4) and **Incident Management** (`incident_mgmt`, Priority 5) are **officially deferred to Post-V1** (`enabled = false` in `core.modules`, `state = 'planned'` in `core.tenant_entitlements`, `202612150007`) and must not be reopened during V1 closeout.
  - Existing **17-PR release plan** (7 DB + 6 Backend + 4 Production UI) and 3-stage migration/deployment sequence are confirmed; protected `main` merges, `recovera` migrations, and deployments remain held pending explicit Owner release authorization.
- **Shared Cross-Repo Memory**: `../.serena/memories/core.md`.

## Focused Memories
- `mem:db_migrations_and_schema`
- `mem:db_rls_and_authz`
- `mem:db_testing_and_ci`

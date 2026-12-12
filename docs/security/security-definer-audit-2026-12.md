# SECURITY DEFINER audit, December 2026

Scope: 236 SECURITY DEFINER functions in schemas `api` (90) and `private` (146). Base: repo main 2ee2f8d, compared with the live read-only catalog of the test project. All 236 signatures, body hashes and ACLs were identical. Per-function table: `security-definer-audit-table.md` (and `.csv`).

## Verified counts (live catalog)
- All 236 are owned by postgres with `search_path=""`.
- EXECUTE for PUBLIC: 0. anon: 1 (`api.preview_invitation`). authenticated: 104 (75 api, 29 private). service_role: 11. sentriq_evidence_worker: 6. supabase_auth_admin: 1 (`private.before_user_created_hook`).
- Dynamic EXECUTE: 1, `api.platform_read_company` (static CASE of literals, bound parameters, not injectable).
- `authenticated` has USAGE on schema `private`. `anon` and `service_role` do not. PostgREST exposes api, public and graphql_public only.
- Supabase-managed definers (storage 3, vault 2, pgbouncer 1) were not reviewed.

## Coverage, stated honestly
About 40 bodies were read line by line (all service-role, worker, platform, delegation and restore functions). The rest were checked by rules: grants, identity source, gate calls, tenant binding. The table labels which is which. The local proofs ran on PostgreSQL 16 with a shimmed `auth.uid()` and `auth.role()`, not on Supabase.

## Findings
| ID | Status | Function | Summary |
|---|---|---|---|
| SD-01 | Confirmed (local proof) | api.revoke_permission_action | NULL `auth.uid()` makes `created_by <> v_actor` NULL, so the guard does not raise. A JWT without `sub` revoked another tenant's grant. GoTrue always sets `sub`, so exposure is low. |
| SD-02 | Confirmed (local proof) | api.create_invoice_draft, invoice_usage_event, record_feature_usage | `auth.role() <> 'service_role'` is NULL-unsafe. EXECUTE grant is the only real barrier. |
| SD-03 | Potential, latent | accept_invitation, create_invitation, set_membership_status, schedule_generate_run | Actor or tenant is a parameter. Grant-only protection. No backend caller. Safe only if a future caller binds the actor to a verified session. |
| SD-04 | Potential | api.evidence_worker_* (6) | Cross-tenant by design, grant-only trust in the worker login. |
| SD-05 | Confirmed (design) | private.platform_permission_allowed | Default-allow. Sub-owner holds 5 keys with no grant. |
| SD-06 | Confirmed (config) | private.platform_aal_ok | `require_aal2=false` live, so AAL2 is not enforced anywhere. |
| SD-07 | Potential | api.platform_read_company | No permission key. Sub-owner reads every tenant's HSE data. Audited. |
| SD-08 | Info | api.confirm_evidence | Stub that only raises. |
| SD-09 | Potential, owner decision | platform_set_tenant_status, platform_set_membership_status, guard_membership_role_change, invitation functions | Sub-owner reach (close tenant, reactivate or end superadmin memberships). |
| SD-15 | Accepted exception (probe-verified) | api.set_permission_action | Compares `<>` against the actor with no NULL guard, which rule S14 flags. A NULL-uid probe (local PG16, shimmed auth) raised action_decision_not_authorized and wrote nothing, because the phase1_can_manage gate needs a uid. Listed in sd_exc so a change to it is reviewed. |
| SD-10 to SD-14 | Reclassified safe or internal | review_delegation, revoke_delegation, eligible_default_reviewers, schedule_generate, set_platform_aal2_required, restore_membership_access, role_tenant_restore_blocker, revoke_delegations_on_tenant_suspend, legacy evidence_report_scan and evidence_cleanup_expired | See table. |

## CI check
`supabase/tests/database/security_definer_inventory.test.sql` (pgTAP, 16 rules S01 to S16). It fails when a new definer is added without review, when any grant changes, when a definer lands outside api/private, when search_path or owner drift, when PUBLIC or anon get EXECUTE, when `auth.role() <>` is used, when dynamic EXECUTE or a JWT-claim rewrite is added, when an actor-parameter function is client-executable, when a client function has no identity source or tenant binding, and when private USAGE changes. Known defects are listed in `sd_exc` with their finding ID, so fixing one means deleting its exception row.
After a reviewed change, regenerate registry rows with `scripts/gen_security_definer_registry.sh`.

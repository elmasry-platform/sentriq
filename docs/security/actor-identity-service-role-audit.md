# Actor identity, service-role RPCs and Sub-owner scope: audit (2026-12-06)

Method: live read-only catalog of recovera (Management API, read-only endpoint, `supabase_read_only_user`), repository `elmasry-platform/sentriq` main `2ee2f8d`, backend `elmasry-platform/sentriq_backend` main `ac164c5`. Nothing was written to the hosted database. Function bodies below are as observed live, not as the review described them.

## 1. Caller map of the service-role functions

Functions executable by `service_role` and not by `authenticated` (live ACL): api.accept_invitation, api.create_invitation, api.set_membership_status, api.create_invoice_draft, api.invoice_usage_event, api.record_feature_usage, api.schedule_generate_run, private.people_scope_allowed, private.schedule_generate.

| Function | Actor/tenant param | Caller found in backend repo | Caller found elsewhere in org code | Own role check (live) |
|---|---|---|---|---|
| api.accept_invitation(p_token, p_auth_user_id) | auth user id | none | none (only DB repo docs, tests, scripts) | none (ACL only) -> service_role claim check added in this PR |
| api.create_invitation(p_tenant_id, p_email, p_level, p_actor_user_id, p_ttl) | actor, tenant | none | none | none (ACL only) -> service_role claim check added in this PR |
| api.set_membership_status(..., p_actor_user_id, p_reason) | actor, tenant | none | none | `is distinct from` (NULL-safe) |
| api.create_invoice_draft(p_tenant_id, ...) | tenant | none | none | `<>` NULL-unsafe -> fixed |
| api.invoice_usage_event(p_usage_event_id, p_invoice_id, ...) | none (ids) | none | none | `<>` NULL-unsafe -> fixed |
| api.record_feature_usage(p_tenant_id, p_membership_id, ...) | tenant | none | none | `<>` NULL-unsafe -> fixed |
| api.schedule_generate_run(p_schedule_id) | none | none (docs say the backend never calls it) | none | none (ACL only), see proposals |
| private.people_scope_allowed / private.schedule_generate | tenant | none | none | ACL only, internal helpers |

Decisive evidence: the backend holds no service key. `src/config` accepts only `SUPABASE_ANON_KEY` and refuses to run without it; `PostgrestService.rpc(fn, args, accessToken)` always forwards the caller's own JWT with the anon apikey; every RPC the backend calls (`evidence_*`, `schedule_*`, `inspection_*`, `form_*`, `authorize`) is executable by `authenticated` and derives the actor from `auth.uid()` inside the database. `SupabaseAuthGuard` validates each bearer token against `GET /auth/v1/user`; the tenant id in the body is only an argument that the database re-checks.

So, today, no code in either repository can pass a forged `p_actor_user_id` or `p_auth_user_id`: nothing calls these functions. ADR 0001 names a Laravel application as the intended caller and says it must derive actor UUIDs from its validated session. That application is not in the repositories I can read. Production callers: NOT VERIFIED. Until it exists the only exposure is a holder of the service-role key, who bypasses RLS anyway.

Actor trust inside the functions (live bodies):
- create_invitation: the actor must be an active company_superadmin of an active tenant (`iam.memberships`), level limited to company_admin/employee, TTL <= 30 days. A forged actor id works only if it belongs to a real active superadmin of that tenant; a forged tenant id fails the same membership join. No cross-tenant path.
- accept_invitation_core: the auth user must exist with a confirmed email, the invitation email must equal it, the invitation must be unexpired, unrevoked, in an active tenant, and the inviter must still hold standing. A forged auth user id succeeds only for the real invitee's own email.
- set_membership_status: actor re-validated in the database (platform owner, sub-owner with membership.lifecycle, or active company superadmin of the same tenant who is not the target and not another superadmin). Tenant and membership are joined on both ids.

## 2. Confirmed findings

| ID | Where | Finding | Exploitability | Status |
|---|---|---|---|---|
| SEC-ACTOR-01 | api.create_invoice_draft, api.invoice_usage_event, api.record_feature_usage | `auth.role()<>'service_role'`: NULL role makes the guard NULL, so it is skipped. 3 functions, matching the review. | Needs EXECUTE (postgres or service_role) and a session with no role claim. Not reachable by anon/authenticated. | Fixed in this PR |
| SEC-ACTOR-02 | api.create_invitation, api.accept_invitation | No role check at all, ACL is the only barrier. | Same as above. | Fixed in this PR: both now require the service_role claim (`trusted_invitation_required`). Existing tests that called them without a claim were updated to carry one. |
| SEC-ACTOR-03 | api.revoke_permission_action | With `auth.uid()` NULL, `d.created_by<>v_actor` is NULL and `NULL and not can_manage_tenant()` is NULL, so the whole test is NULL and the revoke proceeds with a NULL audit actor. `created_by` is NOT NULL with an FK, so the NULL-created_by variant cannot occur. | Needs an `authenticated`-role JWT with no `sub`. GoTrue always sets `sub`; a minted token from the JWT secret holder could omit it. Low. | Fixed in this PR |

## 3. Potential findings (not changed, evidence only)

- private.eligible_default_reviewers: rewrites `request.jwt.claim.sub` and `request.jwt.claims` with `set_config(..., true)` for each member and restores them at the end (restoring an unset value as '' rather than NULL). EXECUTE is postgres only, called from private helpers (`has_default_reviewer`, `eligible_default_reviewer_count`, inspection guards). An exception rolls the setting back with the transaction or subtransaction, and a set-returning plpgsql function runs to completion, so the restore always runs. Real risk is design fragility: while looping, `auth.role()` is NULL and `request.jwt.claims` is empty, so any NULL-unsafe role check reached from `can_access_hse` would be skipped. Not user-reachable. Recommended replacement: an actor-parameterised `private.can_access_hse_for(p_membership, ...)` without claim rewriting (changes internals of the review rule, so proposal only).
- api.schedule_generate_run: no role check, ACL only. A `service_role`-claim check would break a postgres/pg_cron caller if one exists. Not changed.
- api.revoke_permission_action: a creator who is no longer an active member can still revoke the grant they created. Revocation only removes access, so low risk; decision: require active membership too?
- Re-invitation upsert in accept_invitation_core can change `member_role` of an ended/suspended membership; trigger `guard_membership_role_change` then calls `is_platform_operator()` which is false for a service-role call, so reinviting an ended company_superadmin (or inviting into the superadmin role over an ended employee row) is blocked with an exception. Functionally safe (fails closed), may surprise the owner. Not tested live.
- private.platform_permission_allowed skips the AAL check when `p_actor` is passed and differs from the request actor (the service-role path of set_membership_status). By design today because the service path has no JWT; with require_aal2 enabled, the service-role path is not covered by AAL2. Belongs to the MFA PR.
- restore_membership_access, role_tenant_restore_blocker, revoke_delegations_on_tenant_suspend (the three unfinished): all internal, EXECUTE postgres only, called from triggers on iam.memberships and core.tenants (`reset_membership_authorizations_on_reactivation`, `delegation_tenant_suspend`) with the snapshot looked up by tenant and membership id. restore_membership_access reads the snapshot by id alone, so an unknown snapshot id would make every `distinct from` comparison true and revoke all rows (fail-closed, destructive); the trigger always passes an existing open snapshot of the same membership and falls back to a clean-slate wipe on exception. role_tenant_restore_blocker is STABLE, read-only and returns a reason or NULL. Classification: safe as called today; add `p_snap` tenant and membership binding as hardening (needs a pgTAP restore test, proposal).
- api.assigned_engagement, api.confirm_evidence, api.preview_invitation (the three api functions executable by authenticated that do not mention auth.uid or private.* authorisation in the body): assigned_engagement calls private.supervisor_context_allowed, confirm_evidence only raises, preview_invitation is anon-executable by design and keyed on a 32+ char token validated by private.validate_signup_invitation. All 75 other authenticated-executable api definer functions reference an authorisation helper; that is a heuristic (regex), not a proof.

## 4. Sub-owner scope decision table (no capability was added or removed)

Live operators: one active owner (ccbd624d...), one active sub-owner (655c6766...), one inactive owner. The sub-owner has explicit grants for 14 of 19 keys; not granted: delegation.review, delegation.revoke, member.entitlements, member.permissions, superadmin.capability. Today default-allow means those five are effective (see the platform-authorization PR for the default-deny change).

| Function | Gate in live body | Sub-owner can today? | Blast radius | Recommended safe default |
|---|---|---|---|---|
| api.platform_read_company | `private.is_platform_operator()` only (active operator + AAL). No permission key, no deny row can restrict it. | Yes: reads any company, any of 60+ resources, including hse.inspections, findings, corrective_actions, evidence_files metadata, form_templates (definition), people (names, worker numbers). Every call writes an audit event. Storage object content is not returned. | All HSE data of all tenants, page of 100 rows per call. | Owner-only by default, or a new `company.read` permission, default-deny for Sub-owner. Needs owner decision. |
| api.platform_set_tenant_status | `company.lifecycle`, plus `company.close` for closed | Yes, both granted live. Suspend/reactivate/close any company. Closed is terminal (function refuses to change a closed tenant). | Whole company locked out, delegations suspended by trigger. Closing is irreversible through this API. | Keep lifecycle; require owner (or a separate explicit grant) for `closed`. Needs owner decision. |
| api.platform_set_membership_status | `membership.lifecycle` (granted). The pre-check that should protect superadmins is redundant with the second check, so it protects nothing extra. | Yes, any membership, including company_superadmin, to active, suspended or ended. Reactivation triggers the access-restore or wipe logic. | End or lock any user of any company, including superadmins. | Make superadmin targets owner-only. Needs owner decision. |
| private.guard_membership_role_change | `is_platform_operator()` (any active operator), no permission key | Sub-owner passes the guard, but there is no direct write path: `iam.memberships` has no INSERT/UPDATE grant for authenticated or service_role and no RPC updates `member_role` except the invitation upsert. So role change is reachable only through invitation acceptance. | Low today. | Keep. Consider operator_role = owner for the trigger. |
| Invite company Superadmins | `superadmin.invite` (granted live) in platform_create_invitation (level company_superadmin) and create_company_superadmin_invitation | Yes. | Creates a full tenant admin in any active company. | Owner approval step or owner-only. Needs owner decision. |

## 5. What this PR changes

Migration `202612050003_null_safe_service_role_and_actor_checks.sql` (rollback in `supabase/rollbacks/`):
1. `auth.role() is distinct from 'service_role'` in the three billing/usage functions.
2. NULL-uid rejection and `is distinct from` in revoke_permission_action.
3. A `service_role` claim check in api.create_invitation and api.accept_invitation (`trusted_invitation_required`, 42501). accept_invitation becomes plpgsql with the same signature and return type.
No grants, ACLs, search_path or owner-level behaviour change. Existing tests set `request.jwt.claim.role='service_role'` before calling these functions; phase1_permission_completion.test.sql was the only file that needed a change (service_role claim, `set local role service_role`, one fixture grant on its temp token table).

Behaviour change to know about: a session with no role claim (a bare postgres connection) can no longer call the three billing/usage functions, create_invitation or accept_invitation. If a migration script, pg_cron job or operator runbook calls them that way it must set the claim first.

Test: `supabase/tests/database/null_safe_service_role_checks.test.sql` (16 assertions). Run only in the repository's CI (disposable local Supabase); not run on recovera.

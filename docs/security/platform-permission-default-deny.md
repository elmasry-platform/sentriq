# Platform permissions: default-deny (migration 202612060001)

Status: READY FOR REVIEW. Not applied to any hosted database. Needs Owner decisions (below).

## What was wrong
`private.platform_permission_allowed` (migration 202611250031) allowed a Sub-owner any key that had no
`iam.platform_permission_grants` row. Only an explicit `granted=false` row withdrew a key.
That was the Owner's recorded decision of 2026-11-24 ("Owner and Sub-owner can do everything except powers the
Owner withdrew"). This change reverses that model at the security reviewer's recommendation. Owner approval of the
reversal is requested in the PR.

Read-only catalog check on recovera (2026-12-06): 19 keys in `iam.platform_permission_catalog`; the one active
Sub-owner has 14 `granted=true` rows and no deny rows; the live function body is identical to migration 057.
So the Sub-owner effectively held five keys it was never granted.

## What changed
`private.platform_permission_allowed(p_key, p_actor)`:
- Sub-owner: allowed only with an explicit `granted=true` row AND the key is in the catalog.
- Owner: allowed for catalog keys only. A NULL or unregistered key is denied (typo safety).
- No row, `granted=false`, inactive operator, NULL key, unknown key: denied.
- The 057 AAL clause is unchanged.
No data is written. The 14 existing grants keep working. The five are not granted.
`private.initialize_subowner_permissions()` is unchanged: a NEW Sub-owner is seeded with `company.lifecycle` only.

Rollback: `supabase/rollbacks/202612060001_platform_permission_default_deny.rollback.sql` (restores the 057 body, re-opens the five keys).

## The five ungranted keys: what each one does (from live function bodies)
Decision for each is the Owner's. Nothing here grants them.

| Key | Gates | Effect of denying it for a Sub-owner |
|---|---|---|
| `delegation.review` | `api.review_delegation` (extend, or confirm expired, an active delegation envelope) | Sub-owner can review only delegation envelopes it created itself. |
| `delegation.revoke` | `api.revoke_delegation` (revokes the envelope and its tree) | Sub-owner can revoke only envelopes it created itself. |
| `member.entitlements` | `api.platform_set_member_entitlement`, `api.platform_revoke_member_entitlement`, member-scoped branch of `api.issue_entitlement_grant`, `api.set_entitlement_grant_status`, `api.revoke_entitlement_grant`, operator branch of `api.revoke_delegated_entitlement` | Sub-owner cannot create, suspend or revoke per-member entitlements. Company-level (tenant) grants still follow `entitlement.issue/status/revoke`. |
| `member.permissions` | `api.platform_set_member_decision` (allow/deny a member permission), `api.platform_create_invitation` with initial decisions, invitation acceptance applying initial "allow" decisions, operator branch of `api.revoke_role_assignment`, `private.operator_decision_actor()` | Sub-owner cannot set member permission decisions, cannot attach initial decisions to invitations, cannot revoke a role assignment as an operator. Inviting without decisions still works with `superadmin.invite`. |
| `superadmin.capability` | `api.set_superadmin_capability_limit` (limits what a company Superadmin can use or delegate) | Sub-owner cannot set or change Superadmin capability limits. |

No Backend code in `sentriq_backend` main (ac164c5) calls any of these RPCs (grep of `src/`, `api/`, `worker/`).
Any UI that calls them from the Owner/Operators console is outside the two repositories reviewed: not verified.

## Regression surface checked
Every function in `api`/`private` that references `platform_permission_allowed` (live catalog, 31 functions): all use
catalog keys that exist today, so none becomes unreachable for the Owner. For a Sub-owner holding exactly the 14
current grants the only behaviour change is the five rows above.
`api.my_platform_permissions` and `api.platform_subowner_permissions` call the same function, so the UI shows the
effective result (the five now report `granted:false`).
`scripts/check_platform_permission_keys.sql` comment updated (it described the fail-open design).

## Tests
- `supabase/tests/database/platform_permission_default_deny_202612060001.test.sql` (22 pgTAP tests): missing row denied, explicit grant allowed, `granted=false` denied, new catalog key denied until granted, NULL/unknown key, inactive operator, non-operator, `api.my_platform_permissions`, `api.platform_subowner_permissions`.
- 13 existing pgTAP files that create a Sub-owner by direct insert and then rely on default-allow now add a one-line full-grant fixture after that insert (they tested powers, not the default).
- `supabase/tests/standalone/run_default_deny.mjs`: runs the REAL migration files (057, 202612060001 and its rollback) on PGlite with a stub schema. See PR for results.

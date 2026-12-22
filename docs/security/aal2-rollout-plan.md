# AAL2 (MFA) readiness and rollout plan (migration 202612200026)

Status: PREPARATION ONLY. This change does not turn AAL2 on. Not applied to any hosted database.

## Live state (read-only catalog queries on recovera, 2026-12-06)
- `iam.platform_security_settings.require_aal2` = `false`, so `private.platform_aal_ok()` returns true for every caller.
  Every `aal2` check in `is_platform_operator`, `is_platform_owner`, `platform_permission_allowed`,
  `operator_decision_actor` and `api.my_platform_permissions` is cosmetic today.
- `iam.platform_operators`: 1 active owner, 1 active sub-owner, 1 inactive owner.
- `auth.mfa_factors`: **0 factors (verified or not) for all three operators.**
  Turning AAL2 on today would lock out the only active Platform Owner. This change makes that impossible through the database:
  the switch cannot be turned on until every active owner has a verified factor.

## Findings
| # | Finding | Where |
|---|---|---|
| F1 | A missing `require_aal2` row meant "not required" (fail-open). | `private.platform_aal_ok` (057) |
| F2 | The switch could be turned on with nobody enrolled, locking everyone out. | `private.set_platform_aal2_required`, guard trigger (057) |
| F3 | `api.set_membership_status` (service_role only) takes `p_actor_user_id` as a parameter, cannot see the actor's aal, and accepts owner/sub-owner actors. It bypasses the MFA boundary by design; 057 relied on the Backend checking aal2. No Backend caller exists in `sentriq_backend` main today (grep of `src/`, `api/`, `worker/`). | `api.set_membership_status` |
| F4 | `private.platform_permission_allowed(p_key, p_actor)` skips the session aal check when `p_actor` is a different user. Used for target lookups (`api.platform_subowner_permissions`) and by F3. It is not executable by API roles. Left unchanged, documented, and covered by F3's guard. | `private.platform_permission_allowed` |
| F5 | Direct `service_role`/`postgres` access to tables bypasses RLS and these functions entirely. Not fixable inside this migration: the service key must never reach a browser, and its use must stay in server code. | platform |

Only one `service_role`-executable function in `api`/`private`/`public` references operator authority: `api.set_membership_status` (catalog scan).

## What changed
1. Missing settings row is now treated as "AAL2 required" (closed). The row cannot be deleted, and TRUNCATE is blocked too.
2. Switching ON (UPDATE or INSERT, any path) requires >= 1 active owner and a verified `auth.mfa_factors` row for EVERY active owner. Switching OFF is always allowed (break-glass).
3. While AAL2 is required, `api.set_membership_status` refuses owner/sub-owner actors with `platform_mfa_required_use_operator_rpc`. Operators use `api.platform_set_membership_status` with their own session. Company Superadmin actors are unchanged.
4. `private.platform_aal2_required()`, `private.platform_owners_mfa_enrolled()`, `private.platform_aal2_rollout_status()` (not executable by API roles).

Rollback file: `supabase/rollbacks/202612200026_platform_aal2_readiness.rollback.sql`.

## Rollout sequence (for Owner approval; nothing below has been done)
1. Review and merge this PR. Apply the migration to TEST (switch stays OFF; behaviour unchanged except the missing-row case and the service-role guard, which only bites once ON).
2. Owner enrols a TOTP factor on the operator account through Supabase Auth MFA (enroll, challenge, verify). The console needs a step-up screen that obtains an aal2 session; this UI was not in the repositories reviewed: NOT VERIFIED.
3. Check: `select private.platform_aal2_rollout_status();` shows `active_owners_with_verified_factor = active_owners` and `safe_to_enable = true`.
4. Sub-owner enrols too. The guard does not require it, but an un-enrolled sub-owner loses operator access once ON.
5. In a browser, sign in as the Owner, complete the second factor, and confirm `api.my_platform_permissions()` succeeds with an aal2 session and returns `platform_mfa_required` with an aal1 session. Keep that aal2 session open during step 6.
6. DB admin runs `select private.set_platform_aal2_required(true, '<reason>');` The trigger re-checks enrolment.
7. Immediately confirm an aal2 Owner session can still use the console, and an aal1 session is refused.

Rollback at any time: `select private.set_platform_aal2_required(false, '<reason>');` (always allowed, audited). Do not delete the settings row: a missing row now means "required".
If the only Owner loses the authenticator after step 6, recovery is the DB-admin disable above. Consider a second Owner or a documented recovery owner before step 6.

## Decisions needed from the Owner
1. Approve missing-row = required (closed). Trade-off: if the row is ever lost by a superuser, all operators need aal2 until it is restored.
2. Approve refusing operator actors in the service_role membership-status path while AAL2 is on.
3. Who enrols, which factor types are accepted (the guard accepts any verified factor), and whether sub-owners must be enrolled before step 6.
4. Whether to add a second Owner or recovery owner first.
5. Date for TEST activation. Production activation is a separate decision.

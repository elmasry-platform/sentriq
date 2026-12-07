# RLS, Tenant Isolation & Security Guards (`sentriq`)

- **Forced RLS Everywhere**: All `core.*`, `iam.*`, `hse.*`, `audit.*` tables enforce RLS; `private.*` internal tables get explicit default-deny RLS in PR #40 (`202612050002`). Client-facing views (`api.v_*`) MUST use `security_invoker = true`.
- **Draft Confidentiality (`202612040003`/`0004`, PR #45 `202612050004`)**:
  - `private.draft_inspection_readable(...)` hides unsubmitted drafts, their findings, corrective actions, action updates, and linked evidence from non-inspectors (even admins and reviewers). `api.action_create`, `api.action_update`, and `api.action_comment` explicitly enforce it.
- **Corrective Action Ownership & Anti-Oracle (`F-DB-04`, PR #45 `202612050004`)**:
  - `private.guard_action_update()` requires `coalesce(old.owner_membership_id = private.current_membership_id(old.tenant_id), false)` for `hse.actions.update_assigned` so tenant-scoped `.update_assigned` cannot mutate another member's action.
  - `api.action_update` evaluates caller authorization BEFORE checking `p_expected_revision` (closing revision probing via `409`).
  - `updates_read` on `hse.action_updates` (`F-DB-05`) grants visibility to `.read`, `.manage`, `.close_review`, and the current assignee with `.update_assigned`.
- **Actor Identity & Email Hierarchy (`F-DB-01`, `F-DB-03`)**:
  - `docs/security/actor-identity-service-role-audit.md` + PR #39 (`202612050003`) eliminate unsafe nullable `service_role` / `auth.uid()` checks.
  - `private.actor_display_name(p_tenant_id, p_user_id, p_membership_id)` (`202612050005`) never reads `auth.users` and obeys migration 054 email visibility hierarchy (no high-rank email leaks to low-rank callers).
- **Evidence Storage Read Gate (`F-DB-08`, PR #38 `202612050001`)**: Restricts `storage.objects` reads to `status = 'confirmed'` and clean scan states.

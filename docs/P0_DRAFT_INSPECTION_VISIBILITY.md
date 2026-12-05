# P0: Draft inspection visibility (migrations 202612040003 and 202612040004)

Status: committed on a feature branch for review. **Not applied to any hosted database (TEST or Production).** Applying it is a separate, explicitly approved step.

## What was wrong
`hse.inspections.inspections_read` (migration 001) had no status predicate. Any holder of site-scoped `hse.inspections.read` (the seeded `inspector` role has it) read other people's Draft rows, including `answers` through `api.v_inspections` (security_invoker). The reviewer-stage branch resolved `hse.inspections.review.||coalesce(current_stage,'reviewer_1')` for a Draft (current_stage is NULL), so a reviewer_1 key also exposed Drafts. Schedules generate Drafts up to 30 days ahead, so future Drafts were exposed too. Findings (written while the inspection is a Draft) and evidence (`hse.evidence_files`, and Storage reads through it) had their own direct `can_access_hse` branches with the same gap. Not a cross-tenant issue.

## The boundary after this migration
Three additive RESTRICTIVE `SELECT` policies (ANDed with every existing permissive policy and with `platform_company_read_audit_boundary`; they can only remove rows):

| Table | Policy | Row visible when |
|---|---|---|
| `hse.inspections` | `inspections_draft_confidentiality` | `status <> 'draft'` (existing rules unchanged) **or** the caller is the tenant's active `company_superadmin`, **or** the row's own inspector (active membership), **or** has an ACTIVE `iam.task_assignments` row with `task_kind='inspection'` and `task_id` = that inspection |
| `hse.findings` | `findings_draft_confidentiality` | the linked inspection is not a Draft, or the caller may view that Draft |
| `hse.evidence_files` | `evidence_files_draft_confidentiality` | no inspection link, or the linked inspection is not a Draft, or the caller may view that Draft |

`hse.inspection_evaluations`, `hse.inspection_history` and `hse.inspection_review_stages` read through `exists (select 1 from hse.inspections ...)` under the caller's RLS and inherit the boundary unchanged. All `api` views are `security_invoker`. Storage `sentriq_evidence_read` reads `hse.evidence_files` under the caller's RLS and inherits it (not exercised: the local harness has no real Storage).

A `review`, `finding`, `action` or `follow_up` assignment, a site-scoped or tenant-wide read key, and a reviewer-stage key do NOT open a Draft. NULL status is treated as Draft (fail closed).

Functions: `private.can_view_draft_inspection(uuid,uuid,uuid)` is SECURITY INVOKER, never reads `hse.inspections`, so the parent policy cannot recurse. `private.draft_inspection_readable(uuid,uuid)` is the only SECURITY DEFINER function (fixed empty `search_path`, EXECUTE for `authenticated` only, none for anon/service_role). It is needed because a hidden Draft must be distinguishable from a nonexistent row; it fails closed.

## Known limits and decisions needed
1. Delegated Company Admins and any "HSE manager" role get NO new Draft access. The authorization model has no explicit permission for it, so the safe default (deny) applies. **Owner decision needed only if such access is wanted.**
2. `private.draft_inspection_readable` relies on the migration owner bypassing RLS when it reads `hse.inspections` (same dependency as existing definer helpers such as `private.inspection_occurrence_cancelled`). If the owner did not bypass RLS the helper over-denies (verified in a local experiment: no leak, positive reads degrade). Confirm in the Supabase local/CI run.
3. Platform Owner/Sub-owner: unchanged. The restrictive platform boundary still applies and this migration cannot add access. `api.platform_read_company` (audited platform read) was not changed.
4. Existing assertions changed because they asserted the vulnerable behavior: `hse_can_list_inspections_093` (12 row counts), `hse_review_views_070` F10 (3 to 2). `hse_evidence_intake_068` drops the new evidence policy first, because that test simulates a pre-068 schema by dropping `evidence_files.inspection_id`.
5. Rolling back an earlier migration that drops `hse.evidence_files.inspection_id` requires rolling this one back first.

## Rollback
`supabase/rollbacks/202612040003_hse_draft_inspection_visibility_rls.rollback.sql` drops the three policies, then `private.draft_inspection_readable`, then `private.can_view_draft_inspection`. No data is touched. Rolling back re-opens the P0 gap. Remove `'private.draft_inspection_readable(uuid, uuid)'` from `scripts/security_catalog_checks.ps1` with it.

## Before merge (not run by the author)
Run the full pgTAP suite and `scripts/security_catalog_checks.ps1` / `scripts/check_database_contract.ps1` against the disposable local Supabase stack (the CI `database` workflow does this). Then, after explicit approval only, apply to TEST.


## Follow-up review (migration 202612040004)
An independent review found paths the first migration did not cover. All were confirmed from source and reproduced by tests that fail when the migration is rolled back.

| # | Bypass | Cause | Resolution |
|---|---|---|---|
| A | `api.evidence_get_download` returned the storage key of another inspector's Draft evidence | SECURITY DEFINER, reads `hse.evidence_files` as owner, authorizes with `evidence.read/upload`/reviewer only | Also requires `private.evidence_draft_readable(...)`; same `42501` as any unauthorized caller |
| B | Evidence linked to an Action or Follow-up of a Draft | `inspection_id` is stamped only for `inspection`/`finding`; NULL meant "no link" | Policy resolves the parent through finding, action and follow-up -> action (tenant-scoped), plus `inspection_id` and `quota_inspection_id`; unresolvable link fails closed |
| C | Actions, action updates, follow-ups of a Draft | read with `hse.actions.read` only | Restrictive select policies on the three tables (`corrective_actions.inspection_id` is NOT NULL, FK-bound) |
| D | `api.evidence_usage` (file count/bytes) and `private.sync_finding_questions` (finding question ids) | DEFINER, no Draft check | Both require the boundary |

Final Draft confidentiality matrix (another person's Draft; "owner" = the row's inspector, "assignee" = active `inspection` assignment on that inspection, "superadmin" = tenant `company_superadmin`):

| Surface | Owner | Assignee | Superadmin | Site/tenant reader, reviewer-stage key, Company Admin, wrong-kind assignee | Other tenant | Platform Owner |
|---|---|---|---|---|---|---|
| `hse.inspections`, `api.v_inspections` | yes | yes | yes | no | no | no direct rows |
| `inspection_evaluations/history/review_stages` (inherit) | yes* | yes* | yes | no | no | no |
| `hse.findings`, `api.v_findings` | yes | yes | yes | no | no | no |
| `hse.evidence_files`, `api.v_evidence`, Storage objects | yes | yes | yes | no | no | no |
| `api.evidence_get_download`, `api.evidence_usage` | yes | yes | yes | denied (`42501`) | denied | n/a |
| `hse.corrective_actions`, `action_updates`, `follow_ups` | yes | yes | yes | no | no | no direct rows |
| `api.platform_read_company` (audited) | n/a | n/a | n/a | n/a | n/a | unchanged, still returns Drafts by design |

\* existing rule: `inspection_evaluations_read` excludes the inspector themself; unchanged.

Rows of non-Draft inspections keep every existing rule. Business effect to confirm: an Action on an inspection that is still a Draft is hidden from its action owner and from `hse.actions.*` holders until the inspection leaves Draft.

Deliberately unchanged (documented, not fixed here): `api.inspection_review_decide` gives a holder of the generic `review` key distinct error codes for a Draft (existence/status/revision oracle, no content); `api.evidence_create_intent` lets an uploader attach evidence to a Draft they cannot read (integrity, not confidentiality); `evidence_get_pending/status` are limited to the caller's own uploads.

Deployment prerequisite: the three definer helpers (`draft_inspection_readable`, `action_draft_readable`, `evidence_draft_readable`) read tables as their owner and need that owner to bypass RLS (Supabase `postgres` has BYPASSRLS; existing helpers such as 092 assume the same). If it does not, they over-deny (fail closed, verified locally: no denial test fails, no leak) and legitimate reads break. Test Q3 asserts this and fails loudly. Before applying anywhere, confirm with a read-only `select rolbypassrls from pg_roles where rolname = 'postgres'`.

Combined rollback: run `202612040004_...rollback.sql` first (restores the 0003 evidence policy and the exact previous bodies of the three functions), then `202612040003_...rollback.sql`. Remove the three helper names from `scripts/security_catalog_checks.ps1`. Tested locally: after both rollbacks there are 0 draft policies, 0 helper functions and the three RPCs keep their original ACLs and byte-identical bodies.

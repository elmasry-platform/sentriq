# Form RPC errors (after migration 064)

Applies to api.form_create_draft, form_save_draft, form_validate, form_submit_for_approval, form_return_to_draft, form_approve_publish, form_set_status.
The client reads the message text (stable key). SQLSTATE tells it whether to retry.

| Message | SQLSTATE | Meaning | Retry? |
| --- | --- | --- | --- |
| form_revision_conflict | P0409 | Someone changed the form since you loaded it. Reload and decide again. | No. Never auto retry. |
| form_locked_try_again | 55P03 | Another session holds the form for more than 3 seconds. | Yes, once or twice with a short wait. |
| form_status_unchanged | 23514 | The form is already in the status you asked for (second tap). | No. Show the current state. |
| form_status_transition_not_allowed | 23514 | The move is not allowed from this status. | No. |
| form_locked_in_approval | 23514 | Content cannot change while the form waits for approval. | No. |
| form_return_reason_required | 23514 | Every return to draft (from in approval or from published) needs a reason of 5+ characters. The reason is stamped in the audit. | No. Fix the input. |
| form_not_found | 22023 | No such form, or you are not a member of the tenant (same answer for both). This holds for api.form_validate too, including a platform operator without a membership in that tenant: it gets form_not_found, by design (no probing of tenants). | No. |
| form_not_permitted | 42501 | Your role lacks the key for this action. | No. |
| text_length_too_large | 22023 (inside form_validation_failed list) | A text question has maxLength above 20000. | No. |
| form_validation_failed | 22023 | The definition has errors, listed in the detail. | No. |
| form_approve_not_permitted, form_approver_must_differ_from_author, form_publish_requires_approval, form_retire_not_permitted | 42501 | Approval rules (060 and earlier). Unchanged. | No. |
| form_content_change_requires_draft, form_insert_must_be_draft | 23514 | Direct table write rules. Unchanged. | No. |
| form_not_in_approval, form_change_note_required, form_reason_required, form_version_not_found | 22023 / 23514 | Earlier rules. Unchanged. | No. |

## Inspection RPCs (062)

| Message | SQLSTATE | Meaning | Retry? |
| --- | --- | --- | --- |
| inspection_revision_conflict | P0409 | The inspection changed since you loaded it (review, resubmit, reassign). | No. Reload. |
| inspection_review_stale | P0409 | A review row lost a race for the same stage and revision (only reachable by two reviews at once). | No. Reload. |

40001 is no longer used for form or inspection conflicts, because clients retry it in a loop.

audit.events: it has only immutability triggers (no hash or chain column), so a direct insert needs no hash-chain writer. Tests A1 and A2 prove it.

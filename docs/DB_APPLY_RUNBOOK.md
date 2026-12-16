# DB apply and rollback runbook (HSE migrations 060 to 082)

Nothing is applied to TEST or production without the owner's go for that step. Local checks do not replace it.

## Apply order (not version order)
060, 061, 062, 064, 067 (together with 072, same sitting), 072, 068, 069, 070, 071, 074, 073, 075, 077, 079, 080, 081, 082, 076, 078.
Approval strings (APPLY_APPROVED): 067 and 072 share one string, `202611250067,202611250072`, and run in the same sitting. Every other step has its own string with its own version only (for example `202611250074`), also for dry runs. 074 needs 069. 078 is step 20, after 076.

## Rules
Never `db push`. Never `--include-all`. No service key in chat. Dry run before real. A lock timeout means stop and retry later by hand: no retry loops.

## Rollback order
Reverse of the apply order: 078 first, then 076, 082, 081, ... and 072 before 067. Only the last applied step can be rolled back.

## Rollbacks only through the apply script
A bare rollback file has no transaction. If a statement fails (for example 069 while 074 is applied: "cannot drop table hse.inspection_occurrences"), the earlier statements stay applied and the database is half done. The script runs each rollback inside one transaction, so a failure changes nothing.

## Copy-out
The 074 REAL apply (it changes how drafts are cancelled) and the rollbacks of 069, 074 and 078 need a copy-out first. Run the script's copy-out mode (read only). The script refuses the step without a copy-out file under 2 hours old.
- 069 and 074: schedules, occurrences, and the inspections they point to.
- 078: all stage rows and all SLA policy rows.

## Checks after every step (read only on TEST)
- iam.roles: 9 rows, md5 b82a2289e0b88eafd968c2cdcd308098, unchanged. iam.role_permissions: 22 rows, md5 325dd03a7edc1398e682d34a5447d793, unchanged. (Values as given by the owner side; the script prints the row counts before and after.)
- 078 post-check (inside the apply transaction): the count of open rows in hse.inspection_review_stages must equal the count of inspections in submitted or in_review with a stage. A silent zero-row backfill fails and rolls back.
- Compare the catalog with the expected-change list the script prints for the step.

## Chain dry run (script v17b, needs the owner's separate go)
- Mode `chaindry` applies every not-yet-applied step up to the given version in ONE transaction and then rolls back. It never commits. It needs APPLY_APPROVED to list every step of the chain and APPLY_CHAIN_DRY=<version>.
- The chain holds its locks until the rollback: up to about 2 minutes (the script waits 120 s for the answer; statement_timeout 60s, lock_timeout 3s). If the answer is lost, the server may continue until its own rollback, so check AFTER. Run it at a quiet time. On a lock timeout stop and retry later by hand; no retry loops.
- A rollback does not undo sequence values or table statistics. Nothing else persists. The script re-reads the counts afterwards and prints SAME or DIFFERENT.
- The script refuses every mode if a migration or rollback file has a top-level commit, end, rollback, begin, start transaction, abort, savepoint, release or prepare transaction (comments, quoted text and dollar-quoted bodies are ignored).
- The same guard refuses alter system, pg_terminate_backend, pg_cancel_backend, dblink, lo_import, lo_export, copy ... program, session-level advisory locks, set_config(...,false), create, alter or drop database or tablespace, vacuum, and concurrent index commands (checked in function bodies too). Also refused: pg_reload_conf, pg_sleep over 1 second (or not a plain number), pg_sleep_for and pg_sleep_until, set role, set session role, set session authorization, and a non-local set of statement_timeout, lock_timeout or an idle timeout. This guard is a net, not a wall: a call built by string concatenation inside execute can bypass it. The real control is the table of pinned file hashes in the script (every step is refused if its migration or rollback file differs) plus the Reviewer reading the files.
- On an HTTP error or a timeout the script prints "NO RESULT, NOTHING APPLIED" and still re-reads the counts. The re-read uses statement_timeout 5s and lock_timeout 2s; if it is blocked it prints "re-read blocked, wait and re-read by hand". Read these lines before anything else.

## Known limits
- The 067 tests R6 to R8 compare md5 of pg_get_functiondef. That text depends on the Postgres version, so a hosted run can show a false red. Compare the function text before treating it as a real failure.
- Embed checks (scripts/check_*_embed.sh, run all with scripts/check_all_embeds.sh) keep the test copies equal to the migration and rollback files. Run them with bash.

## Evidence Worker migrations 084 and 085 (draft notes, local only)

- Rollback order: 085 first, then 084 (085 needs 084). Each rollback runs only through the apply script. The 085 rollback does not drop the quarantine bucket (it may hold objects; empty and remove it by hand in Storage). The 084 rollback restores the 001 user read policy on storage.objects and the 068 confirm function; it drops the role last (the drop fails while another database still holds grants to the role).
- Before 084: run the read-only checks (apply role attributes, duplicate storage_key = 0, storage privileges of the apply role). The unique index on storage_key fails to apply if duplicates exist.
- The guard trigger that blocks status confirmed compares the caller with the owner of api.evidence_confirm. Every security definer function created by the same apply role has the same owner, so any such function could set confirmed. The control is the 084 test (T8): the only function body that sets status confirmed is api.evidence_confirm. Any new function that sets confirmed must fail that test and needs Reviewer sign-off.
- A late infected result on a row that is already rejected is accepted (the row stays rejected, the file moves to quarantine and is deleted after 30 days, not after 7). A late clean result on a rejected row is refused.
- An infected row whose object is gone from the user bucket and absent from quarantine is logged as quarantined with note object_missing, so nothing stays stuck.
- Users can read an object only while its row is confirmed, or pending and their own (084 policy). Rejected and infected objects are unreadable for users, including the uploader, before and after the move to quarantine.

### 086 (optional step 24) and Worker checks
- 086 is applied only after the Worker Auth user exists (created by the Platform owner, no tenant, no role, password only in Vault) and after its own Reviewer gate. Then register the user once: insert into private.evidence_worker_users(user_id). Only one row can exist. Rotate: delete the row, register the new user. Roll back 086 before 085.
- The membership guard runs only at registry insert. Ongoing alert query (read only; run it in the Worker's first call and on a schedule). Any row means the Worker user got a membership and must be fixed at once:
  select w.user_id, m.tenant_id, m.member_role from private.evidence_worker_users w join iam.memberships m on m.user_id = w.user_id;
  Covered by tests A1 and A2 in hse_evidence_worker_storage_086.test.sql. There is no trigger on iam.
- Storage move: the Worker moves an infected object from the evidence bucket to the quarantine bucket with an update that changes bucket_id (policy sentriq_evidence_worker_move). If the Storage API refuses that move on the hosted project (not verified), the fallback is copy (insert into the quarantine bucket) then delete from the evidence bucket. Both are already allowed by the 086 policies (quarantine insert, delete in both buckets). Report quarantine_done only after the object is gone from the evidence bucket.
- Infected after confirm: a confirmed file reported infected becomes rejected, is quarantined and kept 30 days (tests Q33 to Q35).
- Known gap (tests Q36 to Q39, behaviour documented, not changed): if a newer version that superseded an older one is later reported infected, the newer file is rejected and quarantined, but the older file stays marked superseded (superseded_by still points to the rejected file) and stays hidden from reviewers. The target then shows no current evidence until a new upload. Restoring the older file is a design decision (it changes confirmed evidence) and is not in 084 to 086.

## Deploy timing: identical code can pass or fail on the clock alone

A deploy's pending set is read from the remote ledger and then compared with what the push introduces. When two pushes land close together, the second one's check can look before the first one's deploy has written its version, and the same commit then refuses for a reason that has nothing to do with the code.

Seen twice on 2026-12-16:
- Run 49841548153 (main, head efd6bae): pooler-dry-run read the ledger at 170 rows, head 202612150048, and refused with expected {050} against pending {049,050}. Run 49838831807's deploy applied 049 at 16:11Z, four minutes later, and that run's own deploy then applied 050 cleanly.
- PR #59 failed the same check twice on identical code: once because 052 was on main but not yet applied, and once because the run read the ledger at 172 rows, head 202612150050, minutes before 052's deploy wrote 173.

What the check now does about it: `compare` re-reads the remote ledger after the dry run and tolerates one direction only. If the dry run lists FEWER versions than the push introduces and the fresh ledger now holds them, it names them as applied by another run and continues. If the dry run lists a version the push did not introduce, it refuses, prints the versions, and states the remedy: that version needs its own explicit run, and retrying the same run will refuse again.

What it still cannot fix: a merge that sits on main unapplied blocks the next deploy until its own deploy runs. That is by design, and it needs a person, not a retry.

# TG_05 packaging note: title guard 202611250102, options A and B

Status: packaging and description only. Nothing applied. The owner picks A or B. No recommendation is made here.
Branch: de/tg05-title-guard-packaging. Base commit b8bb22d2 (codex/g5-test-fixes). Main is not touched.

## Files on this branch
- supabase/migrations/202611250102_hse_sync_start_title_guard.sql sha256 af7b1ee9bc01 (8435 bytes). Same body as the DRAFT that was reviewed; only the header lines changed to record where it is packaged.
- supabase/rollbacks/202611250102_hse_sync_start_title_guard.rollback.sql sha256 09978496382f (6395 bytes). Restores the 087 body.
- supabase/proposals/TG_05_packaging_A_B.md (this note).

## Steps this packaging depends on, with SHA and source
- TG_01 baseline read-only: /downloads/TG_01_baseline_readonly.sql sha256 d9f6cde2f3a2. Source: DE scratch, read-only. It recorded the prior body md5 ce8b985d245e1ed0d4bb7b3c70f9d43d on TEST.
- TG_02 apply (v3): /downloads/TG_02_apply_v3-75b60205.sql sha256 e0739cff0fc0. Source: DE scratch apply script, relayed byte for byte. It replaces private.sync_apply_op with the title guard version and takes the body md5 to 9826503eb109d86d45ba7866ccbd815c.
- TG_03 rollback: /downloads/TG_03_TEST_rollback.sql sha256 76367dcd702a. Source: the TEST byte source read for this step, sha256 3e83eb0ff6764317b1c82219e33ad5c47a73638b3bfa731760ac8a441984fb7a, md5 ce8b985d, 6130 bytes, wrapped with a gate DO that refuses unless the live body md5 is 9826503e.
- The 102 migration file on this branch: the same function body as TG_02, wrapped with a gate DO that accepts either ce8b985d (087 body) or 9826503e (already this body, so a re-run is a no-op).

Measured on scratch, PostgreSQL 16.2, database built from the repo migrations up to 095 (V):
- apply the branch migration file: body md5 ce8b985d -> 9826503e.
- apply the branch rollback file: 9826503e -> ce8b985d.
- with the migration file applied, the 7 pgTAP files that touch sync_apply_op pass: 441 ok, 0 not ok, each file exit 0.

## Option A: run TG_02 directly on TEST
Migrations path: the function changes, but no migration file is added to the repo and the runner writes no history row. supabase_migrations.schema_migrations then says 202611250102 is not applied while the database body is the new one. A later db push or reset against that database sees 102 as pending. Re-applying is harmless only because the gate accepts the new body, but history and state disagree until a row exists.
To make history match, a row for version 202611250102 would have to be written by the same method used for the earlier TEST-applied files (one transaction that runs the file statements and inserts the row). That is only legitimate when the repo file and the applied body match byte for byte, which is why the file is on this branch. The owner's rule stands: no manual history row that does not match the actual file and the applied state.
CI: no effect. CI builds from an empty database with db reset, so it never sees 102 until a file is in a branch that CI runs. A green CI today says nothing about 102.
Rollback: TG_03 (sha 76367dcd702a) restores the prior body. If a history row was added in A, the rollback step must also delete that row, otherwise the history claims 102 applied after the body is back at 087.

## Option B: add the file to the repo and apply it through the normal path
Migrations path: the runner creates the history row (version 202611250102, name hse_sync_start_title_guard), so there is no drift for 102. It needs the file to be in a branch the runner uses, and a runner that can reach TEST.
This does not close the existing gap: the repo has no files for 096, 097, 098, 099, 100 and 101, while TEST has them applied (Backend baseline: 112 migrations, max 202611250101). A fresh environment built from the repo would be missing those six migrations, so repo and TEST would still differ. Adding 102 alone makes the newest file the only one in that range.
CI: the file enters CI on a push to main or codex/** or on a pull request. CI runs the static migration contract check (unique version prefix, last file by name is the latest version, content guards), then db reset from an empty database, pgTAP three times, the security probes, the catalog checks and db lint. On scratch, the file applies cleanly and the sync tests pass (numbers above). The static contract script and the security catalog checks are PowerShell and were not run here, so CI could still fail on those.
Rollback: the same rollback file, run by hand as with the other versions, because the runner does not track rollbacks. The history row stays unless it is deleted, so the rollback step must delete the row too.

## Open items, not decided here
- Whether 096-101 should be added to the repo as well. That is a separate packaging question and it affects every option.
- Whether the runner used on TEST is db push or a hand-run transaction. The history row mechanics differ.
- The branch name decides whether CI runs: a push to codex/** triggers the workflow, a push to de/** does not until a pull request is opened.

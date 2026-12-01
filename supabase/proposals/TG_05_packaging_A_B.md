# TG_05 packaging note: title guard 202611250102, options A and B (v2)

Status: the owner chose option B (Telegram 43974664, 1 Dec 2026). Nothing applied by me. No merge. This note keeps both options described so the record shows what B means.
Branch: codex/tg05-title-guard-packaging. Base commit b8bb22d2 (codex/g5-test-fixes). Pushed for CI only. Main is not touched.

## Owner decision (Telegram 43974664, 1 Dec 2026)
- Option B: 202611250102 is added to the repository as an official migration and recorded by the usual migration runner, not by a manual history row.
- The branch may be pushed and CI may run. No merge.
- No new application of 102 on TEST now. Any write that settles the migration history needs a baseline, the Reviewer's review and a separate report before it happens.
- 096-101 must also be represented in the repo, from their actual source, on a separate branch and as separate work. No guessed files and no SQL rebuilt from memory.

## Current state of TEST, as reported by Main and Backend (not measured by me)
- TG_02 is already applied on TEST at 01:01:46Z, and re-applied at 11:08:11Z after the TG_03 rehearsal.
- private.sync_apply_op body md5 on TEST is 9826503e (the title guard version).
- supabase_migrations.schema_migrations holds 112 rows, max version 202611250101. There is no row for 202611250102.

So TEST's body is already ahead of its migration history, and the repo has no file for 102.

## Files on this branch
- supabase/migrations/202611250102_hse_sync_start_title_guard.sql sha256 af7b1ee9bc01 (8435 bytes). Same function body as the DRAFT that was reviewed; only the header lines changed to record where it is packaged.
- supabase/rollbacks/202611250102_hse_sync_start_title_guard.rollback.sql sha256 09978496382f (6395 bytes). Restores the 087 body. It has no gate; the header comment says what it restores.
- supabase/proposals/TG_05_packaging_A_B.md (this note).

## Steps this packaging depends on, with SHA and source
- TG_01 baseline read-only: /downloads/TG_01_baseline_readonly.sql sha256 d9f6cde2f3a2. Source: DE scratch, read-only.
- TG_02 apply (v3): /downloads/TG_02_apply_v3-75b60205.sql sha256 e0739cff0fc0. Source: DE scratch apply script, relayed byte for byte. It replaces private.sync_apply_op with the title guard version.
- TG_03 rollback: /downloads/TG_03_TEST_rollback.sql sha256 76367dcd702a. Source: the TEST byte source read for this step, sha256 3e83eb0ff6764317b1c82219e33ad5c47a73638b3bfa731760ac8a441984fb7a, md5 ce8b985d, 6130 bytes, wrapped with a gate DO that refuses unless the live body md5 is 9826503e.
- The 102 migration file on this branch: the same function body as TG_02, wrapped with a gate DO that accepts either ce8b985d (087 body) or 9826503e (already this body, so a re-run rewrites the same body).

## Option A: leave TEST as it is
TEST keeps the title guard body with no history row and no repo file. History says 102 is not applied while the body is new.
Migrations path: a later db push or reset against that database sees 102 as pending. Today a re-apply is harmless because the gate accepts the new body and CREATE OR REPLACE rewrites the same body, but history and state keep disagreeing until a row exists.
Writing a row to close the gap would need its own approval, and the row would have to match the actual file and the applied state.
CI: no effect. CI builds from an empty database, so it never sees 102 until a file is in a branch that CI runs.
Rollback: on TEST the rollback is TG_03, which is gated on 9826503e. Either rollback leaves TEST without the guard. If a history row exists, it must be deleted in the same step, otherwise history claims 102 applied while the body is back at 087.

## Option B: add the file to the repo and apply it through the normal path
Migrations path: the file is in the repo (this branch), the runner applies it and writes the history row for version 202611250102. The gate accepts the live 9826503e, CREATE OR REPLACE rewrites the same body, so the database content does not change; only the history gains the row. This needs one later TEST write, with its own request, the Reviewer's YES and the owner's decision.
It does not close the older gap: the repo has no files for 096, 097, 098, 099, 100 and 101, while TEST has them applied. A fresh environment built from the repo would be missing those six. Adding 102 alone leaves the repo with a single file in that range.
CI, read from .github/workflows/database.yml (C, not run): on a push to main or codex/**, or on a pull request, CI runs the static migration contract check, then db reset from an empty database, pgTAP three times, the security probes, the catalog checks and db lint.
Run 164 is red and G5 is open (supabase test db with pg_prove). No green CI is claimed for B, and this note does not say the CI path is proven.
Rollback: the same rollback file, run by hand, because the runner does not track rollbacks. The history row stays unless it is deleted, so the rollback step must delete the row too.

## Measurements on scratch, PostgreSQL 16.2, database built from the repo migrations to 095 (no 096-101)
- Apply the branch migration file: body md5 ce8b985d -> 9826503e. Apply the branch rollback file: 9826503e -> ce8b985d. V, measured.
- The file depends only on the 087 base body and on helpers that already exist in the repo chain. It applies on a database that has none of 096-101. V, measured.
- With the file applied, the 7 pgTAP files that touch sync_apply_op pass: 441 ok, 0 not ok, each file exit 0. V, measured by me on scratch PG16.2.
- The static migration contract script and the security catalog checks are PowerShell. I did not run them. V that they were not run; their result is unknown.

## Open items
- 096-101 are not in the repo. Whether to package them too is a separate question and it affects both options.
- Which runner TEST uses (db push or a hand-run transaction) is not established. Nobody has shown how 096-101 were applied to TEST; any statement that 102 would follow the same method as those files is unverified.
- This branch is under codex/**, so the push triggers the existing workflow. No pull request is opened and no merge is allowed. Whatever CI reports is a result of that run only.

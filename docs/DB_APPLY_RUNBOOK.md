# DB apply and rollback runbook (HSE migrations 060 to 082)

Nothing is applied to TEST or production without the owner's go for that step. Local checks do not replace it.

## Apply order (not version order)
060, 061, 062, 064, 067 (together with 072, same sitting), 072, 068, 069, 070, 071, 074, 073, 075, 077, 079, 080, 081, 082, 076, 078.
Each of 074, 073, 075, 077, 079, 080, 081, 082, 076 and 078 needs its own approval string. 074 needs 069. 078 is step 20, after 076.

## Rollback order
Reverse of the apply order: 078 first, then 076, 082, 081, ... and 072 before 067. Only the last applied step can be rolled back.

## Rollbacks only through the apply script
A bare rollback file has no transaction. If a statement fails (for example 069 while 074 is applied: "cannot drop table hse.inspection_occurrences"), the earlier statements stay applied and the database is half done. The script runs each rollback inside one transaction, so a failure changes nothing.

## Copy-out before rollback
Rollbacks of 069, 074 and 078 delete data. Run the script's copy-out mode first (read only). The script refuses the rollback without a copy-out file under 2 hours old.
- 069 and 074: schedules, occurrences, and the inspections they point to.
- 078: all stage rows and all SLA policy rows.

## Checks after apply
- 078 post-check (inside the apply transaction): the count of open rows in hse.inspection_review_stages must equal the count of inspections in submitted or in_review with a stage. A silent zero-row backfill fails and rolls back.
- Compare the catalog with the expected-change list the script prints for the step.

## Known limits
- The 067 tests R6 to R8 compare md5 of pg_get_functiondef. That text depends on the Postgres version, so a hosted run can show a false red. Compare the function text before treating it as a real failure.
- Embed checks (scripts/check_*_embed.sh, run all with scripts/check_all_embeds.sh) keep the test copies equal to the migration and rollback files. Run them with bash.

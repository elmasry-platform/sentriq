# 096-101 registry packaging note

Purpose: three migrations that are applied on TEST but were never in the repository are now in it as files whose bytes equal the statement text stored in supabase_migrations.schema_migrations, so each hash verifies against the registry. Nothing here is applied again. Nothing is registered by us. Nothing is merged.

## Files and their registry identity
| repo file | registry version | registry name | stored statements md5 | bytes |
|---|---|---|---|---|
| supabase/migrations/202611250099_hse_inspection_template_version.sql | 202611250099 | hse_inspection_template_version | 068b3adc0b00a7ad52b611476f48c5cf | 4703 |
| supabase/migrations/202611250100_hse_assigned_inspections_page.sql | 202611250100 | hse_assigned_inspections_page | 979d46f27b9781cc7cdd21e1be0c5f93 | 6790 |
| supabase/migrations/202611250101_hse_assigned_only_route.sql | 202611250101 | hse_assigned_only_route | 3bf8ac6bf26e9b08a9c64b49506f271f | 5371 |

Each file was copied as-is from the stored statement text. No editor, no reformatting, no trimming. Each md5 was re-checked after the copy.

## The applied statement is the draft body plus a header (measured)
For each version, hashing the applied text from its own DRAFT line to the end gives exactly the same bytes as hashing the draft from its own first line to the end:

| version | draft | sha256 of the body from the DRAFT line | body bytes | applied file bytes | header bytes |
|---|---|---|---|---|---|
| 202611250099 | DRAFT_099_inspection_template_version.sql | 7494880afe68 | 4081 | 4703 | 622 |
| 202611250100 | DRAFT_098b_assigned_page_loop.sql | e1f436ee5ac1 | 6226 | 6790 | 564 |
| 202611250101 | DRAFT_100_assigned_only_route.sql | 198981293624 | 4865 | 5371 | 506 |

So the applied statement equals the draft body with a short header added above it, and nothing inside the body was changed. The drafts on disk are not themselves the applied files: their full-file md5s are 1366324d86ed, dd5eac4fa4f6 and 6e3aae2130bc, against 068b3adc, 979d46f2 and 3bf8ac6b in the registry, because the drafts on disk never had that header.

## Mapping to the draft names
- 202611250099 was authored as draft 099 (DRAFT_099_inspection_template_version.sql).
- 202611250100 was authored as draft 098b (DRAFT_098b_assigned_page_loop.sql).
- 202611250101 was authored as draft 100 (DRAFT_100_assigned_only_route.sql).

## Wording inside the bodies is historical
The three bodies still carry DRAFT wording, "not applied" and "scratch PG16" lines, and some cite draft numbers that do not match the registry version. That wording was true when it was written and it is false as of TEST today. It is kept unchanged so the stored md5 stays verifiable. It must not be read as the current state.

## Rollbacks, never run, drafts
- 202611250100: supabase/rollbacks/202611250100_hse_assigned_inspections_page.rollback.sql, sha256 47028d32f24c, 363 bytes. Never run. Draft. Its sha is quoted inside the 202611250100 applied statement itself.
- 202611250101: supabase/rollbacks/202611250101_hse_assigned_only_route.rollback.sql, sha256 9ea6b249958e, 201 bytes. Never run. Draft. Its sha is quoted inside the 202611250101 applied statement itself.
- 202611250099: the applied statement cites no rollback file and quotes no rollback sha. A draft rollback exists (DRAFT_099_inspection_template_version_rollback.sql, sha256 582ecf85e3eb) but it is not cited, so it is not added here. Recorded as not cited.
- Limit: the registry stores only the up statement, so these two rollback files cannot be verified against TEST. They are corroborated only by the sha quoted inside their own applied statement, and they were never run.

## 099 caveat
The 099 DO block would fail on a fresh replay if any of the eight named triggers it disables were already disabled for another reason. Recorded, not changed, because the file must stay byte-identical to the registry text.

## 096, 097, 098
Draft numbers superseded before application; no registry row and no object; cannot prove nothing was ever run under those numbers, and this note does not say they were never applied. A gap in this table is not anomalous: versions 039, 063, 065 and 066 are absent from the same window, and versions 031 to 042 have n_stmt 0, so the registry does not store source for every version either.

Two consequences, both stated plainly:
- Having no files for 096-098 is also a safety property: no runner can apply what was never on TEST, so a fresh replay cannot invent them.
- A fresh environment built from this repo would not reproduce TEST for 096-098, because those versions exist there without source and without a registry row.

## What a runner would do with these three
The registry already has rows for 099, 100 and 101, so a migration runner working against TEST would skip them. Nothing is registered or applied by this branch.

## Not done
No application on TEST, no history row written, no merge, and no edit to any file to make a hash fit.

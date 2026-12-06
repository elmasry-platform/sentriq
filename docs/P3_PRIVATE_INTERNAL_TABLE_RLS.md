# P3: Default-deny RLS on three private internal tables (migration 202612050002)

Status: PR only. Not applied to any hosted database. Verdict: see the PR description.

## Tables
`private.inspection_review_ok`, `private.inspection_reassign_ok`, `private.schedule_timezones`.
The two marker tables are the trust anchor of two workflow guards (`private.guard_inspection_update`): an INSERT into them would let a caller who already passes the reviewer or manager check move an inspection stage without a review decision, or reassign an inspection while skipping the tenant, active-status, site-access and self-reassign checks of `api.inspection_reassign`. `schedule_timezones` is a copy of `pg_timezone_names` (1152 rows on TEST).

## What the migration actually changes
Live state on the TEST project (PostgreSQL 17.6, read-only catalog queries, 2026-12-06): all three tables are owned by `postgres`, ACL `{postgres=arwdDxtm/postgres}`, no column ACLs, RLS off, FORCE off. Migrations 062 and 088 already revoked API access. So the REVOKE in this migration is idempotent and changes nothing on TEST. The real change is `ENABLE` plus `FORCE ROW LEVEL SECURITY` with zero policies. This is defense in depth. It is not a fix for an open hole.

## What it does not protect against
- `FORCE ROW LEVEL SECURITY` only removes the table-owner exemption. Roles with `BYPASSRLS` or `SUPERUSER` always skip row security. FORCE RLS does not protect against BYPASSRLS roles.
- Roles with BYPASSRLS on TEST: `postgres` (owner), `supabase_admin` (superuser), `supabase_etl_admin`, `supabase_read_only_user`, `service_role`. `postgres`, `supabase_etl_admin` and `supabase_read_only_user` are members of `pg_read_all_data`, which grants SELECT and schema USAGE through role membership. REVOKE cannot remove that.
- `service_role` has BYPASSRLS and no privilege on these tables today. The ACL is what stops it. If anyone grants it a privilege, RLS will not.
- FORCE is inert while the owner is `postgres`, because `postgres` bypasses RLS. If ownership ever moves to a role without BYPASSRLS, FORCE with zero policies denies every access and the five dependents stop working. The migration guard refuses to run in that case and the pgTAP test pins the prerequisite.

## Column privileges
The earlier draft said a table-level REVOKE does not clear independently granted column privileges. That is wrong. PostgreSQL 17, REVOKE: "When revoking privileges on a table, the corresponding column privileges (if any) are automatically revoked on each column of the table, as well. On the other hand, if a role has been granted privileges on a table, then revoking the same privileges from individual columns will have no effect." The column-level REVOKE block was dead code and is removed. A column-level REVOKE would not remove a table-level grant.

## Dependents (verified on TEST and in the test)
All are `postgres`-owned, SECURITY DEFINER, `search_path=""`:
`api.inspection_reassign(uuid,int,uuid)`, `api.schedule_create(12 args)`, `api.schedule_reassign(uuid,int,uuid)`, `private.apply_inspection_review()` (trigger `inspection_review_apply` on `hse.inspection_reviews`), `private.guard_inspection_update()` (trigger `inspection_update_guard` on `hse.inspections`). No views, rules, policies, foreign keys, SQL-body functions or user triggers on the tables. No reference in `sentriq_backend`. The five functions are the only matches across all non-system schemas (source text).

## Dependency guard: scope
The migration's DO block aborts if it finds a table owner without BYPASSRLS, a function (prosrc or SQL-standard body, all non-system schemas) naming a table that is not a definer owned by a bypassing role, any normal `pg_depend` dependent, or a user trigger on the tables. It is a point-in-time catalog check. It cannot see dynamic SQL that builds the name at run time, clients outside the database, other databases, or objects created later.

## Rollback
`supabase/rollbacks/202612050002_private_internal_table_rls.rollback.sql` sets both flags to false in one DO block (one transaction). It cannot restore grants the forward migration removed. On TEST none were removed, so it restores the pre-migration state exactly. The round trip (rollback, stray grant, forward again, forward twice) is tested.

## Duplicate migration version
Branch `codex/phase2-private-table-rls` carries the same change as `20261205165353_private_internal_table_rls.sql` (14 digits, no guard) and a test with the same file name as this PR's test. Versions compare as text: `202612050002` sorts before `20261205165353` and after the hosted head `202612040004`. If the 14-digit file were applied to TEST first, `202612050002` would sit below the remote's last version and `supabase db push` would refuse it without `--include-all`; the deploy workflow runs `supabase db push --project-ref ...` without that flag. Neither version is applied to TEST (ledger checked: 0 rows for both). Resolution: keep `202612050002` and do not merge the codex branch; its test file path collides with this one (add/add conflict). Closing or deleting that branch is the owner's call.

## Verification record
See the PR description for what ran where.

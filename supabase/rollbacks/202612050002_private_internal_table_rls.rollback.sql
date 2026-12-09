-- Rollback for 202612050002_private_internal_table_rls.sql.
-- Restores both row security flags to false (the state at 202612040004). It is NOT a full inverse: it cannot restore
-- grants the forward migration removed. On the TEST project the forward REVOKE removed nothing (ACLs were already
-- owner-only), so the pre-migration state is restored exactly. On any other database where a grant existed, the grant
-- stays removed.
-- The three ALTER TABLE statements run in one DO block, so they are one statement and one transaction: a lock timeout on
-- the third table leaves all three unchanged. Run it through the apply script, and with a lock_timeout set.
do $rb$
begin
  alter table private.inspection_review_ok no force row level security;
  alter table private.inspection_review_ok disable row level security;
  alter table private.inspection_reassign_ok no force row level security;
  alter table private.inspection_reassign_ok disable row level security;
  alter table private.schedule_timezones no force row level security;
  alter table private.schedule_timezones disable row level security;
end
$rb$;

-- 202612150060 added a second, set-based form of the permission resolver: private.phase1_permission_allowed_set.
-- It was a parked experiment. Measured on staging it took 6.4 s against 3.0 s for the per-key function it was meant
-- to replace, so the decision was to keep it out of the applied chain and work on caching and fewer calls instead.
--
-- It reached main by accident, inside the pull request that added api.my_platform_capabilities, so the ledger
-- carries its row and this migration removes the one thing it created. Nothing calls the function: api.my_capabilities
-- still calls private.phase1_permission_allowed per key, exactly as before 060. Do not resurrect it as a win: the
-- numbers are in this comment, and the envelope work that did help is caching (202612150062 and the client side).
--
-- The 060 row stays in supabase_migrations.schema_migrations as history. This migration does not rewrite the ledger.
-- Rollback: supabase/rollbacks/202612150063_drop_parked_set_resolver.rollback.sql
begin;

drop function if exists private.phase1_permission_allowed_set(uuid, text[], uuid, uuid, boolean, text, uuid);

commit;

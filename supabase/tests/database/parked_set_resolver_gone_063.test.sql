-- 063: the parked set-based resolver is gone, and the per-key function it was meant to replace is still the one
-- api.my_capabilities uses. T01 is the guard: if 202612150060 ever comes back with its body, this fails.
--
-- Counted by name rather than with to_regproc(<name>(<arg types>)): that form answers null for this function even
-- though it exists, so an assertion built on it would pass for the wrong reason.
begin;
select extensions.plan(2);
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;

select extensions.is(
  (select count(*)::int from pg_proc p join pg_namespace n on n.oid = p.pronamespace
    where n.nspname = 'private' and p.proname = 'phase1_permission_allowed_set'),
  0,
  'T01 the parked set-based resolver is not in the database');

select extensions.is(
  (select count(*)::int from pg_proc p join pg_namespace n on n.oid = p.pronamespace
    where n.nspname = 'private' and p.proname = 'phase1_permission_allowed'),
  1,
  'T02 the per-key resolver api.my_capabilities calls is still there');

select extensions.finish();
rollback;

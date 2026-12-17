-- 063: the parked set-based resolver is gone, and the per-key function it was meant to replace is still the one
-- api.my_capabilities uses. The first assertion is the guard: if 202612150060 ever comes back, this fails.
begin;
select extensions.plan(2);
grant usage on schema extensions to anon, authenticated, service_role;
grant execute on all functions in schema extensions to anon, authenticated, service_role;

select extensions.is(
  to_regproc('private.phase1_permission_allowed_set(uuid,text[],uuid,uuid,boolean,text,uuid)') is null,
  true,
  'T01 the parked set-based resolver is not in the database');

select extensions.is(
  to_regproc('private.phase1_permission_allowed(uuid,text,uuid,uuid,boolean,text,uuid)') is not null,
  true,
  'T02 the per-key resolver api.my_capabilities calls is still there');

select extensions.finish();
rollback;

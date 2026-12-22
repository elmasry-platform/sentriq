-- Rollback for 202612200031_hse_evidence_worker_login.sql.
-- Drops the login identity. The password (if the owner set one) is not stored in any file, so it disappears with the role.
-- The privilege role sentriq_evidence_worker is left as 084 created it: NOLOGIN, holding the six RPC grants.

do $m$ begin
  if exists (select 1 from pg_roles where rolname = 'sentriq_evidence_worker_login') then
    execute 'drop role sentriq_evidence_worker_login';
  end if;
  if exists (select 1 from pg_roles where rolname = 'sentriq_evidence_worker') then
    execute 'alter role sentriq_evidence_worker nologin noinherit';
  end if;
end $m$;

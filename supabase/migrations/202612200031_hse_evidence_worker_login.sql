-- 202612200031_hse_evidence_worker_login.sql
-- HSE M05: a login identity for the Evidence Worker, separate from the privilege set it uses. Local draft only, NOT applied to any hosted project. Needs 084 and 085.
--
-- Why: 084 creates sentriq_evidence_worker with NOLOGIN, so the worker cannot authenticate at all and no evidence has ever been scanned.
-- The privilege role keeps its shape: NOLOGIN, NOINHERIT, NOBYPASSRLS, no table privileges, USAGE on api, EXECUTE on exactly six worker RPCs.
-- This migration adds a second role that can log in, holds no privilege of its own, and is granted the privilege role:
--   sentriq_evidence_worker_login  LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS, connection limit 3, worker timeouts.
-- Rotating the credential then touches only the login role, and rotating the privilege set touches only the NOLOGIN role.
--
-- No password is written here or in any other file. The role is created without one, so it cannot authenticate until the owner sets it
-- out of band (alter role ... password), stores it in the vault, and points WORKER_DATABASE_URL at it. See worker/IDENTITY.md in
-- elmasry-platform/sentriq_backend for the connection form, the verification queries, and what is still unverified.
-- Roll back with supabase/rollbacks/202612200031_hse_evidence_worker_login.rollback.sql.

do $m$ begin
  if not exists (select 1 from pg_roles where rolname = 'sentriq_evidence_worker') then
    raise exception 'sentriq_evidence_worker_missing: apply 202611250084_hse_evidence_scan_worker first';
  end if;
  if not exists (select 1 from pg_roles where rolname = 'sentriq_evidence_worker_login') then
    execute 'create role sentriq_evidence_worker_login login inherit nosuperuser nocreatedb nocreaterole noreplication nobypassrls';
  end if;
  -- Only settings that do not touch role attributes: a CREATEROLE executor may not change the SUPERUSER attribute of an existing role,
  -- and the attributes are fixed at creation above. Drift is caught by hse_evidence_worker_login_202612200031.test.sql, which asserts them.
  execute 'alter role sentriq_evidence_worker_login connection limit 3';
  execute 'alter role sentriq_evidence_worker_login set statement_timeout = ''30s''';
  execute 'alter role sentriq_evidence_worker_login set lock_timeout = ''5s''';
  execute 'alter role sentriq_evidence_worker_login set idle_in_transaction_session_timeout = ''30s''';
end $m$;

-- Exactly one membership: the login role may use the privilege role, and nothing else.
do $m$ begin
  if not exists (
    select 1 from pg_auth_members am join pg_roles r on r.oid = am.roleid join pg_roles m on m.oid = am.member
     where r.rolname = 'sentriq_evidence_worker' and m.rolname = 'sentriq_evidence_worker_login'
  ) then
    execute 'grant sentriq_evidence_worker to sentriq_evidence_worker_login';
  end if;
end $m$;

-- Hygiene: the privilege role was granted to postgres in an earlier session. Nothing needs it (the tests grant it to themselves inside
-- their own transaction), and a NOLOGIN role that holds privileges should not also be assumable by every superuser session.
do $m$ begin
  if exists (
    select 1 from pg_auth_members am join pg_roles r on r.oid = am.roleid join pg_roles m on m.oid = am.member
     where r.rolname = 'sentriq_evidence_worker' and m.rolname = 'postgres'
  ) then
    execute 'revoke sentriq_evidence_worker from postgres';
  end if;
end $m$;

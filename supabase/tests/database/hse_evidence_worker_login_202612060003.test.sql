-- 202612060003 test: the Evidence Worker login identity. Needs 084, 085 and 202612060003.
-- The privilege role sentriq_evidence_worker stays NOLOGIN and holds the six RPC grants; the login role holds nothing of its own
-- and is granted the privilege role. Nothing here needs a password: the migration must not create one.
begin;
select extensions.plan(12);
select extensions.is((select rolcanlogin from pg_roles where rolname = 'sentriq_evidence_worker_login'), true, 'L1 the login role can log in');
select extensions.is((select (rolsuper or rolbypassrls or rolcreaterole or rolcreatedb or rolreplication) from pg_roles where rolname = 'sentriq_evidence_worker_login'), false, 'L2 no superuser, bypassrls, createrole, createdb or replication');
select extensions.is((select rolinherit from pg_roles where rolname = 'sentriq_evidence_worker_login'), true, 'L3 it inherits, so it can use the granted privilege role');
select extensions.is((select rolconnlimit from pg_roles where rolname = 'sentriq_evidence_worker_login'), 3, 'L4 connection limit 3');
select extensions.ok(has_schema_privilege('sentriq_evidence_worker_login','api','usage') and not has_schema_privilege('sentriq_evidence_worker_login','hse','usage') and not has_schema_privilege('sentriq_evidence_worker_login','storage','usage'), 'L5 usage on schema api only, nothing on hse or storage');
select extensions.is((select count(*)::int from pg_auth_members am join pg_roles m on m.oid = am.member where m.rolname = 'sentriq_evidence_worker_login'), 1, 'L6 exactly one membership');
select extensions.is((select r.rolname::text from pg_auth_members am join pg_roles r on r.oid = am.roleid join pg_roles m on m.oid = am.member where m.rolname = 'sentriq_evidence_worker_login'), 'sentriq_evidence_worker', 'L7 and it is the privilege role');
select extensions.is((select count(*)::int from information_schema.role_table_grants where grantee = 'sentriq_evidence_worker_login'), 0, 'L8 no table privilege of its own');
select extensions.is((select count(*)::int from information_schema.role_routine_grants where grantee = 'sentriq_evidence_worker_login'), 0, 'L9 no routine privilege of its own (everything comes from the membership)');
select extensions.is((select count(*)::int from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = 'api' and p.proname like 'evidence\_worker\_%' and has_function_privilege('sentriq_evidence_worker_login', p.oid, 'execute')), 6, 'L10 it can execute exactly the six worker RPCs');
select extensions.is(has_function_privilege('sentriq_evidence_worker_login', 'api.evidence_confirm(uuid,uuid,text)', 'execute'), false, 'L11 it cannot execute api.evidence_confirm');
select extensions.is((select rolcanlogin from pg_roles where rolname = 'sentriq_evidence_worker'), false, 'L12 the privilege role itself still cannot log in');
select * from extensions.finish();
rollback;

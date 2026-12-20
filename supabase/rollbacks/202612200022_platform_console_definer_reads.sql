-- Rollback of 122. Drops the two platform read surfaces. The base tables and policies are untouched.
begin;
drop view if exists api.v_platform_company_entitlements;
drop view if exists api.v_platform_company_names;
commit;

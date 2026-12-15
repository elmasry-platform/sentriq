-- rollback for 202612150015.
begin;
drop function if exists api.report_rows(uuid, text, uuid);
drop function if exists api.hse_dashboard_overview(uuid, uuid);
drop function if exists api.hse_dashboard_company_home(uuid);
drop function if exists api.assert_tenant_id(uuid);
commit;

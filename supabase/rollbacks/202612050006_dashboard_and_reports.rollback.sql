-- Removes the dashboard and report aggregates.
drop function if exists api.dashboard_summary(uuid);
drop function if exists api.report_findings(uuid, uuid, timestamptz, timestamptz);
drop function if exists api.report_actions(uuid, uuid, timestamptz, timestamptz);

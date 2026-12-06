-- Rollback for 202612060001_hse_findings_derivation_and_action_api.
-- Drops only what that migration created. Rows already derived stay in hse.findings and actions already
-- created stay in hse.corrective_actions (they are data, and both tables predate this migration);
-- delete them by hand if the rollback is meant to undo the demo data too.

drop trigger if exists inspection_derive_findings on hse.inspections;

drop function if exists api.action_comment(uuid, uuid, text);
drop function if exists api.action_update(uuid, uuid, integer, text, uuid, timestamptz, timestamptz, timestamptz);
drop function if exists api.action_create(uuid, uuid, uuid, text, text, text, timestamptz, timestamptz, timestamptz);

drop function if exists private.derive_findings_on_submit();
drop function if exists private.derive_inspection_findings(uuid, uuid, uuid);
drop function if exists private.insert_derived_finding(uuid, uuid, uuid, text, text, text, text, uuid);
drop function if exists private.finding_priority(jsonb, jsonb);

-- Rollback of 061. Drops the sync log and the stored evaluations (their data is lost); inspections and their answers stay.
drop function if exists api.inspection_sync(jsonb);
drop function if exists private.sync_apply_op(jsonb);
drop function if exists private.inspection_finish_on_retired_allowed();
drop function if exists private.sync_save_evaluation(uuid, uuid, int, jsonb, text[], jsonb);
drop function if exists private.sync_finding_questions(uuid, uuid);
drop function if exists private.sync_log(uuid, uuid, text, uuid, text, jsonb);
drop table if exists hse.inspection_evaluations;
drop table if exists hse.sync_operations;
drop function if exists private.inspection_evaluate(jsonb, jsonb, boolean);
drop function if exists private.form_visibility(jsonb, jsonb);
drop function if exists private.form_condition_matches(jsonb, jsonb, text);
drop function if exists private.form_is_empty(jsonb);

-- private.actor_display_name(uuid, uuid) is a leftover. Nothing in this repository
-- creates it: the two-argument form predates 202612050005, which introduced the
-- three-argument one and every caller since uses that. It still sits on the deployed
-- database, where it is dead weight on a private schema that the security review
-- treats as a narrow surface.
--
-- Checked before dropping, not assumed:
--   * no function body, view, policy, index expression or grant in the schema calls
--     the two-argument form - the three dependents (api.dashboard_summary,
--     api.report_actions and api.v_action_updates) all call the three-argument one,
--   * no migration in the repository defines it, so on a database built from this
--     chain the statement below is a no-op.
-- The three-argument function is untouched.
begin;

drop function if exists private.actor_display_name(uuid, uuid);

commit;

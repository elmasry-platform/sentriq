-- rollback for 202612150005.
begin;
drop function if exists api.effective_permission(uuid, uuid, text, text, uuid);
drop trigger if exists company_access_rules_touch on iam.company_access_rules;
drop table if exists iam.company_access_rules;
delete from iam.permission_catalog where permission_key in
  ('platform.workspace.access','platform.operators.manage','platform.tenants.manage',
   'platform.invitations.manage','core.workspace.access','iam.members.lifecycle',
   'iam.access_rules.manage','core.entitlements.read','hse.actions.close_review.critical');
commit;

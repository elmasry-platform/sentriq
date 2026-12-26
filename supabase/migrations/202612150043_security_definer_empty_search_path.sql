-- Every SECURITY DEFINER routine in this database fixes an empty search_path, so
-- a caller cannot redirect an unqualified name inside it. The journey's routines
-- were written with `search_path = public, pg_temp`, which is not empty and lets a
-- session's own objects shadow a name the body resolves. Their bodies already name
-- every table and helper schema-qualified, so the fix is the setting alone.
--
-- 043 changes the setting, not a body: alter function ... set search_path = ''
-- keeps the signature, the owner, the ACL and the definition.
begin;

alter function api.assert_tenant_id(uuid) set search_path = '';
alter function api.company_invitation_create(uuid, text, text, text, text) set search_path = '';
alter function api.company_invitation_resend(uuid, uuid) set search_path = '';
alter function api.effective_permission(uuid, uuid, text, text, uuid) set search_path = '';
alter function api.engagement_create(uuid, uuid, text, boolean, uuid, uuid, text, boolean, uuid, date, date) set search_path = '';
alter function api.engagement_note_add(uuid, uuid, text) set search_path = '';
alter function api.engagement_update(uuid, uuid, integer, text, boolean, uuid, uuid, text, boolean, uuid, date, date, text) set search_path = '';
alter function api.hse_action_create(uuid, text, text, text, text, uuid, uuid, date) set search_path = '';
alter function api.hse_action_transition(uuid, text, text, text, boolean, integer) set search_path = '';
alter function api.hse_dashboard_company_home(uuid) set search_path = '';
alter function api.hse_dashboard_overview(uuid, uuid) set search_path = '';
alter function api.hse_finding_set_status(uuid, text, text, integer) set search_path = '';
alter function api.hse_form_from_template(uuid, uuid, text, text) set search_path = '';
alter function api.hse_form_publish(uuid, integer) set search_path = '';
alter function api.hse_inspection_save_responses(uuid, jsonb, integer) set search_path = '';
alter function api.hse_inspection_start(uuid, uuid, uuid, text, uuid, text) set search_path = '';
alter function api.hse_inspection_submit(uuid, jsonb, integer) set search_path = '';
alter function api.org_unit_create(uuid, text, text, text, text, text, uuid[]) set search_path = '';
alter function api.org_unit_set_sites(uuid, uuid, uuid[]) set search_path = '';
alter function api.org_unit_update(uuid, uuid, text, text, text, text, text, uuid[]) set search_path = '';
alter function api.person_create(uuid, text, text, text, text, text, text, text, uuid) set search_path = '';
alter function api.person_set_status(uuid, uuid, text) set search_path = '';
alter function api.platform_company_provision(text, text, text, text, text, text, text, uuid) set search_path = '';
alter function api.platform_company_status(uuid, text, text) set search_path = '';
alter function api.platform_company_update(uuid, text, text, text, text, boolean) set search_path = '';
alter function api.platform_entitlement_patch(uuid, uuid, text, integer, date, text) set search_path = '';
alter function api.platform_exception_create(uuid, uuid, text, text, date, text) set search_path = '';
alter function api.platform_invitation_issue(text, text, uuid, text, uuid) set search_path = '';
alter function api.platform_invitation_set_status(uuid, text, text, uuid) set search_path = '';
alter function api.platform_operator_add(text, text) set search_path = '';
alter function api.platform_operator_status(uuid, text, text) set search_path = '';
alter function api.report_rows(uuid, text, uuid) set search_path = '';
alter function api.set_company_access_rule(uuid, text, text) set search_path = '';
alter function api.site_create(uuid, text, text, text, text, text, text, text) set search_path = '';
alter function api.site_update(uuid, uuid, text, text, text, text, text, text, text) set search_path = '';
alter function private.journey_can(uuid, text, uuid) set search_path = '';

commit;

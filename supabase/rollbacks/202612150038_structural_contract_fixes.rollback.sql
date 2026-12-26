-- rollback for 202612150038: drop the indexes, unforce RLS and restore the three views.
begin;
drop index if exists iam.company_access_rules_capability_idx;
drop index if exists iam.company_access_rules_person_idx;
drop index if exists iam.platform_request_keys_tenant_idx;
drop index if exists iam.superadmin_exceptions_configured_by_idx;
drop index if exists iam.superadmin_exceptions_target_person_idx;
alter table core.site_org_units no force row level security;
alter table hse.public_form_templates no force row level security;
alter table iam.company_access_rules no force row level security;
alter table iam.platform_invitations no force row level security;
alter table iam.platform_request_keys no force row level security;
alter table iam.superadmin_exceptions no force row level security;
create or replace view api.v_platform_operators with (security_invoker = true) as
select o.user_id as id, o.name, o.name_ar, o.email, o.operator_role as role, o.mfa_status,
       case when o.active then 'active' else 'deactivated' end as status,
       o.created_at as added_at, o.last_action_en, o.last_action_ar
  from iam.platform_operators o;
create or replace view api.v_engagement_notes with (security_invoker = true) as
select n.id, n.tenant_id as "workspaceId", n.engagement_id,
       coalesce(n.author_name, m.display_name) as author_name, n.created_at, n.note as text
  from hse.engagement_supervisor_notes n
  left join iam.memberships m on m.id = n.author_membership_id;
create or replace view api.v_library_templates with (security_invoker = true) as
select t.id, t.code, t.category, t.title_en, t.title_ar, t.summary_en, t.summary_ar,
       t.typical_users_en, t.typical_users_ar, t.version, t.updated_at,
       coalesce(jsonb_array_length(t.sections), 0) as section_count,
       coalesce((select sum(jsonb_array_length(coalesce(s->'questions', '[]'::jsonb)))
                   from jsonb_array_elements(t.sections) s), 0) as question_count,
       t.sections
  from hse.public_form_templates t
 where t.is_active;
commit;

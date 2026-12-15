-- Three structural rules the base suite enforces, which the journey's new objects broke.
--
-- 1. Every app table has RLS enabled and forced. Six of the new tables enabled it
--    and did not force it, so a table owner or a definer function bypassed the
--    policies. Forced now, as the rest of the schema is.
-- 2. Every foreign key that is not an audit user column has a supporting index.
--    Five new ones had none, so a delete on the parent scanned the child.
-- 3. A user with no membership sees no row. Three views exposed rows to any
--    authenticated caller: the operator roster, engagement notes and the public
--    template library. Each now requires the caller to hold what the view is for.
begin;

alter table core.site_org_units force row level security;
alter table hse.public_form_templates force row level security;
alter table iam.company_access_rules force row level security;
alter table iam.platform_invitations force row level security;
alter table iam.platform_request_keys force row level security;
alter table iam.superadmin_exceptions force row level security;

create index if not exists company_access_rules_capability_idx on iam.company_access_rules (capability_key);
create index if not exists company_access_rules_person_idx on iam.company_access_rules (person_id);
create index if not exists company_access_rules_person_only_idx on iam.company_access_rules (person_id);
create index if not exists platform_request_keys_tenant_idx on iam.platform_request_keys (tenant_id);
create index if not exists superadmin_exceptions_configured_by_idx on iam.superadmin_exceptions (configured_by);
create index if not exists superadmin_exceptions_target_person_idx on iam.superadmin_exceptions (target_person_id);

create or replace view api.v_platform_operators with (security_invoker = true) as
select o.user_id as id, o.name, o.name_ar, o.email, o.operator_role as role,
       o.mfa_status,
       case when o.active then 'active' else 'deactivated' end as status,
       o.created_at as added_at, o.last_action_en, o.last_action_ar
  from iam.platform_operators o
 where private.is_platform_operator();

create or replace view api.v_engagement_notes with (security_invoker = true) as
select n.id, n.tenant_id as "workspaceId", n.engagement_id,
       coalesce(n.author_name, m.display_name) as author_name,
       n.created_at, n.note as text
  from hse.engagement_supervisor_notes n
  left join iam.memberships m on m.id = n.author_membership_id
 where exists (select 1 from iam.memberships me
                where me.user_id = auth.uid() and me.tenant_id = n.tenant_id and me.status = 'active');

create or replace view api.v_library_templates
with (security_invoker = true) as
select t.id, t.code, t.category, t.title_en, t.title_ar, t.summary_en, t.summary_ar,
       t.typical_users_en, t.typical_users_ar, t.version, t.updated_at,
       coalesce(jsonb_array_length(t.sections), 0) as section_count,
       coalesce((select sum(jsonb_array_length(coalesce(s->'questions', '[]'::jsonb)))
                   from jsonb_array_elements(t.sections) s), 0) as question_count,
       t.sections
  from hse.public_form_templates t
 where t.is_active
   and exists (select 1 from iam.memberships me
                where me.user_id = auth.uid() and me.status = 'active');

commit;

-- Two views still returned rows to a caller with no identity.
--
-- api.v_platform_operators and api.v_engagement_notes guard on the caller, but
-- neither checked that there is a caller at all. A session with no JWT subject -
-- which is what a pgTAP run looks like unless the test sets one, and what a
-- request that arrives without a token looks like - compares NULL and lets the
-- row through in the operator view's case. Both now require an identified caller
-- before they return anything.
begin;

create or replace view api.v_platform_operators with (security_invoker = true) as
select o.user_id as id, o.name, o.name_ar, o.email, o.operator_role as role,
       o.mfa_status,
       case when o.active then 'active' else 'deactivated' end as status,
       o.created_at as added_at, o.last_action_en, o.last_action_ar
  from iam.platform_operators o
 where auth.uid() is not null
   and private.is_platform_operator();

create or replace view api.v_engagement_notes with (security_invoker = true) as
select n.id, n.tenant_id as "workspaceId", n.engagement_id,
       coalesce(n.author_name, m.display_name) as author_name,
       n.created_at, n.note as text
  from hse.engagement_supervisor_notes n
  left join iam.memberships m on m.id = n.author_membership_id
 where auth.uid() is not null
   and exists (select 1 from iam.memberships me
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
   and auth.uid() is not null
   and exists (select 1 from iam.memberships me
                where me.user_id = auth.uid() and me.status = 'active');

commit;

-- The nine views the journey API reads, plus the operator profile columns the
-- roster renders and the journey columns the site view must expose.
--
-- Every view is security_invoker so it reads with the caller's token and the
-- existing RLS does the scoping; a view never widens what a caller can see.
begin;

alter table iam.platform_operators add column if not exists name text;
alter table iam.platform_operators add column if not exists name_ar text;
alter table iam.platform_operators add column if not exists email text;
alter table iam.platform_operators add column if not exists mfa_status text not null default 'verified_aal2';
alter table iam.platform_operators add column if not exists last_action_en text;
alter table iam.platform_operators add column if not exists last_action_ar text;

create unique index if not exists platform_operators_email_key
  on iam.platform_operators (lower(email)) where email is not null;

-- v_sites grows the journey columns and the org-unit id array. The column list
-- changes, so the view is replaced rather than altered.
drop view if exists api.v_sites;
create view api.v_sites with (security_invoker = true) as
select s.id,
       s.tenant_id as "workspaceId",
       s.name,
       s.code,
       s.city,
       s.status,
       s.name_ar,
       s.location,
       s.location_ar,
       s.site_lead_name,
       coalesce((select array_agg(l.org_unit_id order by l.org_unit_id)
                   from core.site_org_units l where l.site_id = s.id), '{}'::uuid[]) as org_unit_ids
  from core.sites s;
grant select on api.v_sites to authenticated;
revoke all on api.v_sites from anon;

create or replace view api.v_my_tenants with (security_invoker = true) as
select t.id, t.code, t.name, t.name_ar, t.status, m.member_role as role
  from iam.memberships m
  join core.tenants t on t.id = m.tenant_id
 where m.status = 'active'
   and m.user_id = auth.uid();

create or replace view api.v_platform_companies with (security_invoker = true) as
select t.id, t.code, t.name, t.name_ar, t.legal_name, t.registration_number,
       t.industry_label, t.industry_ar, t.region, t.region_ar, t.timezone,
       t.active_since, t.status, t.primary_superadmin_email, t.profile_complete,
       (select count(*) from core.tenant_entitlements e
         where e.tenant_id = t.id and e.state = 'enabled') as active_module_count
  from core.tenants t;

create or replace view api.v_platform_operators with (security_invoker = true) as
select o.user_id as id, o.name, o.name_ar, o.email, o.operator_role as role,
       o.mfa_status,
       case when o.active then 'active' else 'deactivated' end as status,
       o.created_at as added_at, o.last_action_en, o.last_action_ar
  from iam.platform_operators o;

create or replace view api.v_org_units with (security_invoker = true) as
select u.id, u.tenant_id as "workspaceId", u.code, u.name, u.name_ar,
       u.description, u.description_ar,
       coalesce((select array_agg(l.site_id order by l.site_id)
                   from core.site_org_units l where l.org_unit_id = u.id), '{}'::uuid[]) as site_ids
  from core.org_units u;

create or replace view api.v_people with (security_invoker = true) as
select p.id, p.tenant_id as "workspaceId", p.badge_code, p.display_name as name,
       p.name_ar, p.email, p.job_title, p.job_title_ar, p.membership_role,
       p.primary_site_id, s.name as primary_site_name, p.status,
       (select count(*) from hse.person_engagements e where e.person_id = p.id) as engagement_count
  from hse.people p
  left join core.sites s on s.id = p.primary_site_id;

create or replace view api.v_engagements with (security_invoker = true) as
select e.id, e.tenant_id as "workspaceId", e.person_id, e.engagement_type, e.is_primary,
       e.site_id, e.org_unit_id, e.contractor_company, e.requires_internal_supervisor,
       e.internal_supervisor_id, e.start_date, e.ends_at, e.status,
       e.needs_contractor_remediation,
       p.display_name as person_name, p.name_ar as person_name_ar,
       s.name as site_name, u.name as org_unit_name,
       sup.display_name as supervisor_name
  from hse.person_engagements e
  left join hse.people p on p.id = e.person_id
  left join core.sites s on s.id = e.site_id
  left join core.org_units u on u.id = e.org_unit_id
  left join iam.memberships sup on sup.id = e.internal_supervisor_id;

create or replace view api.v_engagement_notes with (security_invoker = true) as
select n.id, n.tenant_id as "workspaceId", n.engagement_id,
       coalesce(n.author_name, m.display_name) as author_name,
       n.created_at, n.note as text
  from hse.engagement_supervisor_notes n
  left join iam.memberships m on m.id = n.author_membership_id;

create or replace view api.v_company_access_rules with (security_invoker = true) as
select r.id, r.tenant_id as "workspaceId", r.person_id, r.capability_key,
       c.label as capability_label, c.label as capability_label_ar,
       r.scope_type,
       case r.scope_type
         when 'company' then 'Whole company'
         when 'site' then (select s.name from core.sites s where s.id = r.scope_id)
         else (select a.code from hse.corrective_actions a where a.id = r.scope_id)
       end as scope_detail,
       case r.scope_type
         when 'company' then 'الشركة بالكامل'
         when 'site' then (select s.name_ar from core.sites s where s.id = r.scope_id)
         else (select a.code from hse.corrective_actions a where a.id = r.scope_id)
       end as scope_detail_ar,
       r.rule, r.explicit_deny_reason, r.explicit_deny_reason_ar
  from iam.company_access_rules r
  join iam.permission_catalog c on c.permission_key = r.capability_key;

create or replace view api.v_company_entitlements with (security_invoker = true) as
select e.id, e.tenant_id, e.module_key, m.label as name, m.label as name_ar,
       e.state, e.duration_days, e.granted_date, e.expires_date
  from core.tenant_entitlements e
  left join core.modules m on m.module_key = e.module_key;

revoke all on api.v_my_tenants, api.v_platform_companies, api.v_platform_operators,
              api.v_org_units, api.v_people, api.v_engagements, api.v_engagement_notes,
              api.v_company_access_rules, api.v_company_entitlements from anon;
grant select on api.v_my_tenants, api.v_platform_companies, api.v_platform_operators,
                api.v_org_units, api.v_people, api.v_engagements, api.v_engagement_notes,
                api.v_company_access_rules, api.v_company_entitlements to authenticated;

commit;

-- 113: api.v_people carries the membership a person already belongs to.
--
-- The journey is people-centric: the Access screen holds a person id from GET /v1/people, while
-- api.company_access_rule_set keys the subject on iam.memberships. The backend resolves one to the other from this
-- column, so no caller has to carry an identity the rest of the API never exposes, and the access-rule function keeps
-- its membership contract unchanged.
--
-- Additive only: the new column is appended after every column the view has today, which keep their names, types and
-- order. No grant and no policy is touched here; the view keeps the grants 202612150021 gave it.
begin;

create or replace view api.v_people with (security_invoker = true) as
select p.id, p.tenant_id as "workspaceId", p.badge_code, p.display_name as name,
       p.name_ar, p.email, p.job_title, p.job_title_ar, p.membership_role,
       p.primary_site_id, s.name as primary_site_name, p.status,
       (select count(*) from hse.person_engagements e where e.person_id = p.id) as engagement_count,
       p.membership_id
  from hse.people p
  left join core.sites s on s.id = p.primary_site_id;

commit;

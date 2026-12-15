-- rollback for 202612150004: removes the three guards. The delegation trigger
-- was never ours and is left in place.
begin;
drop trigger if exists engagement_site_org_unit on hse.person_engagements;
drop function if exists private.guard_engagement_site_org_unit();
drop trigger if exists engagement_contractor_company on hse.person_engagements;
drop function if exists private.guard_engagement_contractor_company();
drop trigger if exists engagement_single_primary on hse.person_engagements;
drop function if exists private.guard_engagement_single_primary();
commit;

-- rollback for 202612150040: take the read grant back off the two base tables.
begin;
revoke select on iam.platform_operators from authenticated;
revoke select on hse.engagement_supervisor_notes from authenticated;
commit;

-- rollback for 202612150018.
begin;
drop function if exists api.platform_invitation_issue(text, text, uuid, text, uuid);
drop function if exists api.platform_company_provision(text, text, text, text, text, text, text, uuid);
drop table if exists iam.platform_request_keys;
commit;

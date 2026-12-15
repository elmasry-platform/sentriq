-- rollback for 202612150022.
begin;
drop function if exists api.platform_invitation_set_status(uuid,text);
drop function if exists api.platform_operator_status(uuid,text);
drop function if exists api.platform_operator_add(text,text);
drop function if exists api.platform_exception_create(uuid,uuid,text,text,date);
drop function if exists api.platform_entitlement_patch(uuid,uuid,text,integer,date);
drop function if exists api.platform_company_status(uuid,text,text);
drop function if exists api.platform_company_update(uuid,text,text,text,text,boolean);
commit;

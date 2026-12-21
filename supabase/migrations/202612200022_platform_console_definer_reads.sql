-- 122: the platform console reads a company's entitlements and a company's name through definer surfaces.
--
-- The same fault as 202612200020, in two more places. core.tenant_entitlements and core.tenants both carry the
-- restrictive policy `using (not private.is_platform_operator())` from 202611250025, and the console read both through
-- security_invoker views with the operator's own token:
--
--   api.v_company_entitlements -> GET /v1/platform/companies/{id}/entitlements answered {"items":[]} for a company
--                                 whose activeModuleCount was 1, and the module-key PATCH answered
--                                 entitlement_not_found for a module the company has.
--   api.v_platform_companies   -> the audit screen's company join returns nothing, so every audit row would show a
--                                 null company even once its own read surface exists.
--
-- These two views are the platform side's own read surfaces: definer, operator-gated, and read-only by construction.
-- The base policies are untouched, so an operator still reads zero rows from api.v_company_entitlements,
-- api.v_platform_companies, api.v_audit_events and the tables behind them, and a tenant member is unaffected.
begin;

create or replace view api.v_platform_company_entitlements as
  select e.id, e.tenant_id, e.module_key, m.label as name, m.label as name_ar,
         e.state, e.duration_days, e.granted_date, e.expires_date
    from core.tenant_entitlements e
    left join core.modules m on m.module_key = e.module_key
   where private.is_platform_operator();

comment on view api.v_platform_company_entitlements is
  'A company''s module rows, for the platform console. Definer view: it reads past the tenant read boundary by design, and only for a platform operator. Read-only.';

create or replace view api.v_platform_company_names as
  select t.id, t.code, t.name, t.name_ar, t.status
    from core.tenants t
   where private.is_platform_operator();

comment on view api.v_platform_company_names is
  'Company identity for the platform console''s joins (audit, invitations). Definer view, operator-gated, read-only. The register itself still reads api.platform_list_companies.';

grant select on api.v_platform_company_entitlements, api.v_platform_company_names to authenticated;
revoke all on api.v_platform_company_entitlements, api.v_platform_company_names from anon;

commit;

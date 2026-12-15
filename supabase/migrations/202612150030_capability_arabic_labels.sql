-- Capability display names in Arabic.
--
-- The technical key stays the API and database identifier, but a screen that
-- shows a capability to a person managing the system must show a name they can
-- read. Until now the catalogue carried English only, so the views handed the
-- English label to the Arabic screen and the UI fell back to the raw key.
--
-- This adds label_ar to the catalogue, to modules and to features, fills every
-- row, and makes the column NOT NULL so a new key cannot arrive with English
-- only. No key is renamed and no key is translated in place.
begin;

alter table iam.permission_catalog add column if not exists label_ar text;
alter table core.modules add column if not exists label_ar text;
alter table core.features add column if not exists label_ar text;

update iam.permission_catalog c set label_ar = v.label_ar
  from (values
    ('core.entitlements.read', 'عرض اشتراكات الوحدات'),
    ('core.structure.manage', 'إدارة المواقع والهياكل'),
    ('core.workspace.access', 'الدخول إلى مساحة الشركة'),
    ('iam.access_rules.manage', 'إدارة قواعد الوصول'),
    ('iam.decisions.manage', 'إدارة قرارات الصلاحيات'),
    ('iam.members.lifecycle', 'إدارة دورة حياة الأعضاء'),
    ('iam.profiles.manage', 'إدارة الملفات الأساسية'),
    ('iam.roles.manage', 'إدارة أدوار الشركة'),
    ('permissions.specific_override', 'تجاوز منع الشركة'),
    ('platform.invitations.manage', 'إدارة دعوات المنصة'),
    ('platform.operators.manage', 'إدارة مشغلي المنصة'),
    ('platform.tenants.manage', 'إدارة الشركات'),
    ('platform.workspace.access', 'الدخول إلى مساحة المنصة'),
    ('contractors', 'إدارة شركات المقاولين'),
    ('create_edit', 'إنشاء سجلات الأفراد وتعديلها'),
    ('engagements', 'إدارة ارتباطات الأفراد'),
    ('export', 'تصدير سجلات الأفراد'),
    ('hse.actions.close_review', 'مراجعة إغلاق الإجراءات'),
    ('hse.actions.close_review.critical', 'اعتماد إغلاق الإجراءات الحرجة'),
    ('hse.actions.manage', 'إدارة الإجراءات التصحيحية'),
    ('hse.actions.read', 'عرض الإجراءات التصحيحية'),
    ('hse.actions.update_assigned', 'تحديث الإجراءات المسندة'),
    ('hse.audit.read', 'عرض سجل التدقيق'),
    ('hse.copilot.use', 'استخدام مساعد السلامة'),
    ('hse.dashboard.read', 'عرض لوحة السلامة'),
    ('hse.evidence.read', 'عرض الأدلة'),
    ('hse.evidence.upload', 'رفع الأدلة'),
    ('hse.findings.manage', 'إدارة الملاحظات'),
    ('hse.findings.read', 'عرض الملاحظات'),
    ('hse.forms.approve', 'اعتماد النماذج'),
    ('hse.forms.manage', 'إنشاء النماذج ونشرها'),
    ('hse.forms.read', 'عرض النماذج'),
    ('hse.forms.retire', 'سحب النماذج'),
    ('hse.inspections.create', 'إنشاء التفتيشات وتحديثها'),
    ('hse.inspections.read', 'عرض التفتيشات'),
    ('hse.inspections.review', 'مراجعة التفتيشات المسندة'),
    ('hse.inspections.review.final_reviewer', 'المراجعة النهائية للتفتيش'),
    ('hse.inspections.review.reviewer_1', 'المراجعة الأولى للتفتيش'),
    ('hse.inspections.review.reviewer_2', 'المراجعة الثانية للتفتيش'),
    ('hse.people.assigned', 'مشرف الارتباطات المسندة'),
    ('hse.reports.read', 'عرض التقارير'),
    ('membership_link', 'ربط الأفراد بحسابات الدخول'),
    ('scope_assign', 'إدارة النطاقات التشغيلية'),
    ('view_all', 'عرض سجلات الأفراد والقوى العاملة')
  ) as v(permission_key, label_ar)
 where c.permission_key = v.permission_key;

update core.modules m set label_ar = v.label_ar
  from (values
    ('analytics_export', 'تصدير التحليلات'),
    ('contractor_readiness', 'جاهزية المقاولين'),
    ('core', 'هيكل الشركة'),
    ('hazards_risk', 'المخاطر والأخطار'),
    ('hse', 'الصحة والسلامة والبيئة'),
    ('hse_core', 'أساسيات السلامة'),
    ('incident_mgmt', 'إدارة الحوادث'),
    ('operations', 'العمليات')
  ) as v(module_key, label_ar)
 where m.module_key = v.module_key;

update core.features f set label_ar = v.label_ar
  from (values ('hse.copilot', 'مساعد السلامة')) as v(feature_key, label_ar)
 where f.feature_key = v.feature_key;

-- A key with no Arabic name would land on a screen as Latin text, so refuse to
-- finish rather than leave one behind.
do $$
declare v_missing text;
begin
  select string_agg(permission_key, ', ' order by permission_key) into v_missing
    from iam.permission_catalog where label_ar is null or btrim(label_ar) = '';
  if v_missing is not null then
    raise exception 'permission_catalog keys without an Arabic label: %', v_missing;
  end if;
  select string_agg(module_key, ', ' order by module_key) into v_missing
    from core.modules where label_ar is null or btrim(label_ar) = '';
  if v_missing is not null then
    raise exception 'modules without an Arabic label: %', v_missing;
  end if;
  select string_agg(feature_key, ', ' order by feature_key) into v_missing
    from core.features where label_ar is null or btrim(label_ar) = '';
  if v_missing is not null then
    raise exception 'features without an Arabic label: %', v_missing;
  end if;
end $$;

alter table iam.permission_catalog alter column label_ar set not null;
alter table core.modules alter column label_ar set not null;
alter table core.features alter column label_ar set not null;

-- The views stop handing the English label to the Arabic side.
create or replace view api.v_company_access_rules with (security_invoker = true) as
select r.id, r.tenant_id as "workspaceId", r.person_id, r.capability_key,
       c.label as capability_label, c.label_ar as capability_label_ar,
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
select e.id, e.tenant_id, e.module_key, m.label as name, m.label_ar as name_ar,
       e.state, e.duration_days, e.granted_date, e.expires_date
  from core.tenant_entitlements e
  left join core.modules m on m.module_key = e.module_key;

-- Exceptions already granted were written with a null Arabic name and
-- audit-shaped rows are not rewritten; the view resolves the name from the
-- catalogue at read time instead.
create or replace view api.v_superadmin_exceptions
with (security_invoker = true) as
select e.id, e.tenant_id, e.target_person_id, e.target_person_name,
       e.capability_name, coalesce(e.capability_name_ar, c.label_ar) as capability_name_ar,
       e.rationale, e.expires_date, e.configured_by, e.active
  from iam.superadmin_exceptions e
  left join iam.permission_catalog c on c.permission_key = e.capability_name;

-- A new exception records the catalogue's Arabic name with the grant.
create or replace function api.platform_exception_create(
  p_tenant uuid, p_target_person uuid, p_capability_name text, p_rationale text,
  p_expires_date date, p_target_email text default null
) returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v iam.superadmin_exceptions%rowtype; v_person uuid; v_n integer;
begin
  if not private.is_platform_operator() then raise exception 'capability_denied' using errcode='42501'; end if;
  if p_rationale is null or length(btrim(p_rationale)) = 0 then
    raise exception 'rationale_required' using errcode='22023';
  end if;
  if p_expires_date is null or p_expires_date < current_date then
    raise exception 'expiry_in_past' using errcode='22023';
  end if;
  if (p_target_person is null) = (p_target_email is null or length(btrim(p_target_email)) = 0) then
    raise exception 'validation_failed' using errcode='22023',
      detail='give exactly one of p_target_person or p_target_email';
  end if;
  if p_target_person is not null then
    if not exists (select 1 from iam.memberships where id = p_target_person and tenant_id = p_tenant) then
      raise exception 'person_not_found' using errcode='P0002';
    end if;
    v_person := p_target_person;
  else
    -- An ended row for the same address does not make the person ambiguous.
    select count(*), (array_agg(id))[1] into v_n, v_person from iam.memberships
     where tenant_id = p_tenant and lower(email) = lower(btrim(p_target_email)) and status = 'active';
    if v_n = 0 then
      select count(*), (array_agg(id))[1] into v_n, v_person from iam.memberships
       where tenant_id = p_tenant and lower(email) = lower(btrim(p_target_email));
    end if;
    if v_n = 0 then raise exception 'person_not_found' using errcode='P0002'; end if;
    if v_n > 1 then raise exception 'ambiguous_person' using errcode='22023'; end if;
  end if;
  insert into iam.superadmin_exceptions(tenant_id, target_person_id, target_person_name,
                                        capability_name, capability_name_ar, rationale, expires_date, configured_by)
  values (p_tenant, v_person,
          (select display_name from iam.memberships where id = v_person),
          btrim(p_capability_name),
          (select label_ar from iam.permission_catalog where permission_key = btrim(p_capability_name)),
          btrim(p_rationale), p_expires_date, auth.uid())
  returning * into v;
  return jsonb_build_object('id', v.id, 'targetPersonId', v.target_person_id,
                            'targetPersonName', v.target_person_name,
                            'capabilityName', v.capability_name,
                            'capabilityNameAr', v.capability_name_ar,
                            'rationale', v.rationale,
                            'expiresDate', v.expires_date, 'configuredBy', v.configured_by,
                            'active', v.active);
end $$;

revoke all on function api.platform_exception_create(uuid,uuid,text,text,date,text) from public;
grant execute on function api.platform_exception_create(uuid,uuid,text,text,date,text) to authenticated;

commit;

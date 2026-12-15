-- Catalogue snapshot: the checked-in artifact must match the catalogue tables.
--
-- Everything between the GENERATED markers is written by
-- scripts/export_catalog_snapshot.sh from api.catalog_snapshot(); it is not
-- edited by hand. Change a key or a label in a migration without regenerating and
-- T5 fails here, while the CI step that runs the exporter with --check fails on
-- supabase/catalog/catalog_snapshot.json itself. That file carries the same
-- snapshot, for the backend's acceptance test.
begin;
-- BEGIN GENERATED CATALOG SNAPSHOT
create temporary table catalog_expected on commit drop as
select $snapshot$
{
    "modules": [
        {
            "key": "analytics_export",
            "labelAr": "تصدير التحليلات",
            "labelEn": "Analytics export"
        },
        {
            "key": "contractor_readiness",
            "labelAr": "جاهزية المقاولين",
            "labelEn": "Contractor readiness"
        },
        {
            "key": "core",
            "labelAr": "هيكل الشركة",
            "labelEn": "Company structure"
        },
        {
            "key": "hazards_risk",
            "labelAr": "المخاطر والأخطار",
            "labelEn": "Hazards and risk"
        },
        {
            "key": "hse",
            "labelAr": "الصحة والسلامة والبيئة",
            "labelEn": "Health, Safety and Environment"
        },
        {
            "key": "hse_core",
            "labelAr": "أساسيات السلامة",
            "labelEn": "HSE core"
        },
        {
            "key": "incident_mgmt",
            "labelAr": "إدارة الحوادث",
            "labelEn": "Incident management"
        },
        {
            "key": "operations",
            "labelAr": "العمليات",
            "labelEn": "Operations"
        }
    ],
    "features": [
        {
            "key": "hse.copilot",
            "labelAr": "مساعد السلامة",
            "labelEn": "HSE Copilot",
            "moduleKey": "hse"
        }
    ],
    "capabilities": [
        {
            "key": "contractors",
            "labelAr": "إدارة شركات المقاولين",
            "labelEn": "Manage contractor organizations",
            "moduleKey": "hse"
        },
        {
            "key": "core.entitlements.read",
            "labelAr": "عرض اشتراكات الوحدات",
            "labelEn": "Read company entitlements",
            "moduleKey": "core"
        },
        {
            "key": "core.structure.manage",
            "labelAr": "إدارة المواقع والهياكل",
            "labelEn": "Manage company sites and organization units",
            "moduleKey": "core"
        },
        {
            "key": "core.workspace.access",
            "labelAr": "الدخول إلى مساحة الشركة",
            "labelEn": "Company workspace",
            "moduleKey": "core"
        },
        {
            "key": "create_edit",
            "labelAr": "إنشاء سجلات الأفراد وتعديلها",
            "labelEn": "Create and edit People records",
            "moduleKey": "hse"
        },
        {
            "key": "engagements",
            "labelAr": "إدارة ارتباطات الأفراد",
            "labelEn": "Manage person engagements",
            "moduleKey": "hse"
        },
        {
            "key": "export",
            "labelAr": "تصدير سجلات الأفراد",
            "labelEn": "Export People records",
            "moduleKey": "hse"
        },
        {
            "key": "hse.actions.close_review",
            "labelAr": "مراجعة إغلاق الإجراءات",
            "labelEn": "Review action closure",
            "moduleKey": "hse"
        },
        {
            "key": "hse.actions.close_review.critical",
            "labelAr": "اعتماد إغلاق الإجراءات الحرجة",
            "labelEn": "Verify critical closure",
            "moduleKey": "hse"
        },
        {
            "key": "hse.actions.manage",
            "labelAr": "إدارة الإجراءات التصحيحية",
            "labelEn": "Manage corrective actions",
            "moduleKey": "hse"
        },
        {
            "key": "hse.actions.read",
            "labelAr": "عرض الإجراءات التصحيحية",
            "labelEn": "View corrective actions",
            "moduleKey": "hse"
        },
        {
            "key": "hse.actions.update_assigned",
            "labelAr": "تحديث الإجراءات المسندة",
            "labelEn": "Update assigned actions",
            "moduleKey": "hse"
        },
        {
            "key": "hse.audit.read",
            "labelAr": "عرض سجل التدقيق",
            "labelEn": "View audit events",
            "moduleKey": "hse"
        },
        {
            "key": "hse.copilot.use",
            "labelAr": "استخدام مساعد السلامة",
            "labelEn": "Use HSE Copilot",
            "moduleKey": "hse"
        },
        {
            "key": "hse.dashboard.read",
            "labelAr": "عرض لوحة السلامة",
            "labelEn": "View HSE dashboard",
            "moduleKey": "hse"
        },
        {
            "key": "hse.evidence.read",
            "labelAr": "عرض الأدلة",
            "labelEn": "View evidence",
            "moduleKey": "hse"
        },
        {
            "key": "hse.evidence.upload",
            "labelAr": "رفع الأدلة",
            "labelEn": "Upload evidence",
            "moduleKey": "hse"
        },
        {
            "key": "hse.findings.manage",
            "labelAr": "إدارة الملاحظات",
            "labelEn": "Manage findings",
            "moduleKey": "hse"
        },
        {
            "key": "hse.findings.read",
            "labelAr": "عرض الملاحظات",
            "labelEn": "View findings",
            "moduleKey": "hse"
        },
        {
            "key": "hse.forms.approve",
            "labelAr": "اعتماد النماذج",
            "labelEn": "Approve forms",
            "moduleKey": "hse"
        },
        {
            "key": "hse.forms.manage",
            "labelAr": "إنشاء النماذج ونشرها",
            "labelEn": "Create and publish forms",
            "moduleKey": "hse"
        },
        {
            "key": "hse.forms.read",
            "labelAr": "عرض النماذج",
            "labelEn": "View forms",
            "moduleKey": "hse"
        },
        {
            "key": "hse.forms.retire",
            "labelAr": "سحب النماذج",
            "labelEn": "Retire forms",
            "moduleKey": "hse"
        },
        {
            "key": "hse.inspections.create",
            "labelAr": "إنشاء التفتيشات وتحديثها",
            "labelEn": "Create and update inspections",
            "moduleKey": "hse"
        },
        {
            "key": "hse.inspections.read",
            "labelAr": "عرض التفتيشات",
            "labelEn": "View inspections",
            "moduleKey": "hse"
        },
        {
            "key": "hse.inspections.review",
            "labelAr": "مراجعة التفتيشات المسندة",
            "labelEn": "Review assigned inspections",
            "moduleKey": "hse"
        },
        {
            "key": "hse.inspections.review.final_reviewer",
            "labelAr": "المراجعة النهائية للتفتيش",
            "labelEn": "Perform final inspection review",
            "moduleKey": "hse"
        },
        {
            "key": "hse.inspections.review.reviewer_1",
            "labelAr": "المراجعة الأولى للتفتيش",
            "labelEn": "Perform first-stage inspection review",
            "moduleKey": "hse"
        },
        {
            "key": "hse.inspections.review.reviewer_2",
            "labelAr": "المراجعة الثانية للتفتيش",
            "labelEn": "Perform second-stage inspection review",
            "moduleKey": "hse"
        },
        {
            "key": "hse.people.assigned",
            "labelAr": "مشرف الارتباطات المسندة",
            "labelEn": "Assigned engagement supervisor",
            "moduleKey": "hse"
        },
        {
            "key": "hse.reports.read",
            "labelAr": "عرض التقارير",
            "labelEn": "Reports",
            "moduleKey": "hse"
        },
        {
            "key": "iam.access_rules.manage",
            "labelAr": "إدارة قواعد الوصول",
            "labelEn": "Manage company access",
            "moduleKey": "core"
        },
        {
            "key": "iam.decisions.manage",
            "labelAr": "إدارة قرارات الصلاحيات",
            "labelEn": "Manage permission decisions",
            "moduleKey": "core"
        },
        {
            "key": "iam.members.lifecycle",
            "labelAr": "إدارة دورة حياة الأعضاء",
            "labelEn": "Member lifecycle",
            "moduleKey": "core"
        },
        {
            "key": "iam.profiles.manage",
            "labelAr": "إدارة الملفات الأساسية",
            "labelEn": "Manage company baseline profiles",
            "moduleKey": "core"
        },
        {
            "key": "iam.roles.manage",
            "labelAr": "إدارة أدوار الشركة",
            "labelEn": "Manage company roles",
            "moduleKey": "core"
        },
        {
            "key": "membership_link",
            "labelAr": "ربط الأفراد بحسابات الدخول",
            "labelEn": "Link People to memberships",
            "moduleKey": "hse"
        },
        {
            "key": "permissions.specific_override",
            "labelAr": "تجاوز منع الشركة",
            "labelEn": "Override tenant deny",
            "moduleKey": "core"
        },
        {
            "key": "platform.invitations.manage",
            "labelAr": "إدارة دعوات المنصة",
            "labelEn": "Manage platform invitations",
            "moduleKey": "core"
        },
        {
            "key": "platform.operators.manage",
            "labelAr": "إدارة مشغلي المنصة",
            "labelEn": "Manage platform operators",
            "moduleKey": "core"
        },
        {
            "key": "platform.tenants.manage",
            "labelAr": "إدارة الشركات",
            "labelEn": "Manage tenants",
            "moduleKey": "core"
        },
        {
            "key": "platform.workspace.access",
            "labelAr": "الدخول إلى مساحة المنصة",
            "labelEn": "Platform workspace",
            "moduleKey": "core"
        },
        {
            "key": "scope_assign",
            "labelAr": "إدارة النطاقات التشغيلية",
            "labelEn": "Manage operational scopes",
            "moduleKey": "hse"
        },
        {
            "key": "view_all",
            "labelAr": "عرض سجلات الأفراد والقوى العاملة",
            "labelEn": "View People and workforce records",
            "moduleKey": "hse"
        }
    ]
}
$snapshot$::jsonb as snap;
-- END GENERATED CATALOG SNAPSHOT

select extensions.plan(9);

select extensions.is(jsonb_array_length((select snap -> 'capabilities' from catalog_expected)),
  (select count(*)::int from iam.permission_catalog),
  'T1 the snapshot carries exactly one entry per capability key in the catalogue');

select extensions.is(jsonb_array_length((select snap -> 'modules' from catalog_expected)),
  (select count(*)::int from core.modules),
  'T2 the snapshot carries exactly one entry per module key');

select extensions.is(jsonb_array_length((select snap -> 'features' from catalog_expected)),
  (select count(*)::int from core.features),
  'T3 the snapshot carries exactly one entry per feature key');

select extensions.is((select array_agg(e ->> 'key' order by e ->> 'key')
                        from catalog_expected, jsonb_array_elements(snap -> 'capabilities') e),
  (select array_agg(permission_key order by permission_key) from iam.permission_catalog),
  'T4 the snapshot key set is exactly the catalogue key set, so a new key cannot slip past the backend acceptance test');

select extensions.is(api.catalog_snapshot(), (select snap from catalog_expected),
  'T5 the checked-in snapshot matches the tables: every capability, module and feature key with its English and Arabic label');

select extensions.is((select count(*)::int from catalog_expected,
                        jsonb_array_elements(snap -> 'capabilities') e
                       where coalesce(btrim(e ->> 'labelAr'), '') = ''),
  0, 'T6 every capability entry in the snapshot carries a non-blank Arabic label');

select extensions.is((select count(*)::int from catalog_expected,
                        jsonb_array_elements(snap -> 'modules') e
                       where coalesce(btrim(e ->> 'labelAr'), '') = ''),
  0, 'T7 every module entry in the snapshot carries a non-blank Arabic label');

select extensions.is((select count(*)::int from catalog_expected,
                        jsonb_array_elements(snap -> 'features') e
                       where coalesce(btrim(e ->> 'labelAr'), '') = ''),
  0, 'T8 every feature entry in the snapshot carries a non-blank Arabic label');

select extensions.is((select count(*)::int from (select e ->> 'key' k from catalog_expected,
                        jsonb_array_elements(snap -> 'capabilities') e group by 1 having count(*) > 1) d),
  0, 'T9 no capability key appears twice in the snapshot');

select * from extensions.finish();
rollback;

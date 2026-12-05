begin;

select extensions.plan(8);

select extensions.is(
  (select count(*)::integer from pg_catalog.pg_class c
   join pg_catalog.pg_namespace n on n.oid = c.relnamespace
   where n.nspname = 'private'
     and c.relname in ('inspection_review_ok', 'inspection_reassign_ok', 'schedule_timezones')
     and c.relrowsecurity),
  3,
  'all three private helper tables have RLS enabled'
);

select extensions.is(
  (select count(*)::integer from pg_catalog.pg_class c
   join pg_catalog.pg_namespace n on n.oid = c.relnamespace
   where n.nspname = 'private'
     and c.relname in ('inspection_review_ok', 'inspection_reassign_ok', 'schedule_timezones')
     and c.relforcerowsecurity),
  3,
  'all three private helper tables force RLS'
);

select extensions.is(
  (select count(*)::integer from pg_catalog.pg_policy p
   where p.polrelid in ('private.inspection_review_ok'::regclass,
                        'private.inspection_reassign_ok'::regclass,
                        'private.schedule_timezones'::regclass)),
  0,
  'private helper tables have no permissive or restrictive policies'
);

select extensions.ok(
  not exists (
    select 1
    from pg_catalog.pg_class c
    cross join lateral pg_catalog.aclexplode(
      coalesce(c.relacl, pg_catalog.acldefault('r', c.relowner))
    ) a
    where c.oid in ('private.inspection_review_ok'::regclass,
                    'private.inspection_reassign_ok'::regclass,
                    'private.schedule_timezones'::regclass)
      and a.grantee = 0
      and a.privilege_type in ('SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER')
  ),
  'PUBLIC has no direct privilege on private helper tables'
);

select extensions.ok(
  not exists (
    select 1
    from pg_catalog.pg_class c
    cross join (values ('anon'),('authenticated'),('service_role'),('sentriq_evidence_worker')) r(role_name)
    where c.oid in ('private.inspection_review_ok'::regclass,
                    'private.inspection_reassign_ok'::regclass,
                    'private.schedule_timezones'::regclass)
      and (
        has_table_privilege(r.role_name, c.oid, 'SELECT') or
        has_table_privilege(r.role_name, c.oid, 'INSERT') or
        has_table_privilege(r.role_name, c.oid, 'UPDATE') or
        has_table_privilege(r.role_name, c.oid, 'DELETE') or
        has_table_privilege(r.role_name, c.oid, 'TRUNCATE') or
        has_table_privilege(r.role_name, c.oid, 'REFERENCES') or
        has_table_privilege(r.role_name, c.oid, 'TRIGGER') or
        has_any_column_privilege(r.role_name, c.oid, 'SELECT') or
        has_any_column_privilege(r.role_name, c.oid, 'INSERT') or
        has_any_column_privilege(r.role_name, c.oid, 'UPDATE') or
        has_any_column_privilege(r.role_name, c.oid, 'REFERENCES')
      )
  ),
  'API roles and evidence worker have no table or column privileges'
);

select extensions.is(
  (select count(*)::integer from pg_catalog.pg_class c
   join pg_catalog.pg_namespace n on n.oid = c.relnamespace
   join pg_catalog.pg_roles owner_role on owner_role.oid = c.relowner
   where n.nspname = 'private'
     and c.relname in ('inspection_review_ok', 'inspection_reassign_ok', 'schedule_timezones')
     and owner_role.rolname = 'postgres' and owner_role.rolbypassrls),
  3,
  'helper tables remain owned by postgres with BYPASSRLS'
);

select extensions.ok(
  has_schema_privilege('authenticated', 'private', 'USAGE')
  and not has_schema_privilege('anon', 'private', 'USAGE')
  and not has_schema_privilege('service_role', 'private', 'USAGE')
  and not has_schema_privilege('sentriq_evidence_worker', 'private', 'USAGE'),
  'private schema usage stays available only where helper execution needs it'
);

select extensions.is(
  (select count(*)::integer
   from pg_catalog.pg_proc p
   join pg_catalog.pg_namespace n on n.oid = p.pronamespace
   join pg_catalog.pg_roles owner_role on owner_role.oid = p.proowner
   where (n.nspname, p.proname) in (
     ('api','inspection_reassign'),
     ('api','schedule_create'),
     ('api','schedule_reassign'),
     ('private','apply_inspection_review'),
     ('private','guard_inspection_update'),
     ('private','schedule_generate'),
     ('private','schedule_draft_untouched')
   )
     and p.prosecdef and owner_role.rolname = 'postgres' and owner_role.rolbypassrls
     and p.proconfig @> array['search_path=""']),
  7,
  'dependent privileged workflows keep postgres ownership, BYPASSRLS, and fixed empty search_path'
);

select * from extensions.finish();
rollback;


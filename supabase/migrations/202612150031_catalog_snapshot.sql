-- The catalogue as a machine-readable snapshot.
--
-- The acceptance test compares every capability key and module key the backend
-- provides against the catalogue and fails any key without an Arabic name. The
-- backend's tests cannot read a live database, so the catalogue is exported to a
-- checked-in artifact (supabase/catalog/catalog_snapshot.json) by
-- scripts/export_catalog_snapshot.sh, and a pgTAP test fails when the artifact
-- and these tables disagree.
--
-- One function builds the snapshot so the exporter and the test read the same
-- thing: every capability key with its module and both labels, every module key
-- with both labels, every feature key with its module and both labels, all in key
-- order so the artifact only changes when the catalogue changes.
begin;

create or replace function api.catalog_snapshot()
returns jsonb language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'capabilities', coalesce((
      select jsonb_agg(jsonb_build_object('key', c.permission_key,
                                          'moduleKey', c.module_key,
                                          'labelEn', c.label,
                                          'labelAr', c.label_ar)
                       order by c.permission_key)
        from iam.permission_catalog c), '[]'::jsonb),
    'modules', coalesce((
      select jsonb_agg(jsonb_build_object('key', m.module_key,
                                          'labelEn', m.label,
                                          'labelAr', m.label_ar)
                       order by m.module_key)
        from core.modules m), '[]'::jsonb),
    'features', coalesce((
      select jsonb_agg(jsonb_build_object('key', f.feature_key,
                                          'moduleKey', f.module_key,
                                          'labelEn', f.label,
                                          'labelAr', f.label_ar)
                       order by f.feature_key)
        from core.features f), '[]'::jsonb));
$$;

revoke all on function api.catalog_snapshot() from public, anon;
grant execute on function api.catalog_snapshot() to authenticated;

commit;

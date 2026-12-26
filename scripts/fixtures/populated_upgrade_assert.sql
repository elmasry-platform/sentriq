-- What the seeded run has to prove once the whole chain has applied over those rows:
-- the legacy values are still there, unchanged, and the new constraints admit them.
do $$
declare v text;
begin
  select string_agg(status, ',' order by status) into v from hse.form_templates
   where tenant_id = 'f1100001-0000-0000-0000-00000000b001';
  if v is distinct from 'archived,draft,in_approval,published,retired' then
    raise exception 'form_templates statuses came out as %, expected the five legacy values unchanged', v;
  end if;

  select string_agg(status, ',' order by status) into v from hse.inspections
   where tenant_id = 'f1100001-0000-0000-0000-00000000b001';
  if v is distinct from 'approved,draft,in_review,returned,submitted' then
    raise exception 'inspections statuses came out as %, expected the five legacy values unchanged', v;
  end if;

  select string_agg(status, ',' order by status) into v from hse.findings
   where tenant_id = 'f1100001-0000-0000-0000-00000000b001';
  if v is distinct from 'action_created,open,resolved' then
    raise exception 'findings statuses came out as %, expected the legacy values unchanged', v;
  end if;

  select string_agg(status, ',' order by status) into v from hse.corrective_actions
   where tenant_id = 'f1100001-0000-0000-0000-00000000b001';
  if v is distinct from 'closed,closure_requested,in_progress,open' then
    raise exception 'corrective_actions statuses came out as %, expected the legacy values unchanged', v;
  end if;

  select string_agg(status, ',' order by status) into v from core.tenants
   where id in ('f1100001-0000-0000-0000-00000000b001','f1200002-0000-0000-0000-00000000b002','f1300003-0000-0000-0000-00000000b003');
  if v is distinct from 'active,closed,suspended' then
    raise exception 'tenant statuses came out as %, expected the legacy values unchanged', v;
  end if;

  -- The branch's own columns are populated on rows that predate them, rather than
  -- the migration failing on a null it could not fill.
  select count(*)::text into v from hse.form_templates
   where tenant_id = 'f1100001-0000-0000-0000-00000000b001' and code is not null;
  if v <> '5' then
    raise exception 'only % of the five legacy templates got a code', v;
  end if;

  -- The two tenants must be carrying the same codes, or the run proves nothing about
  -- the per-tenant indexes.
  select count(*)::text into v from (
    select code from hse.inspections where tenant_id = 'f1100001-0000-0000-0000-00000000b001'
    intersect
    select code from hse.inspections where tenant_id = 'f1200002-0000-0000-0000-00000000b002') x;
  if v = '0' then
    raise exception 'the two tenants share no inspection code, so the per-tenant index was never exercised';
  end if;

  -- A tenant past 999 rows: the codes must be distinct and none may have lost a digit.
  select count(*)::text || '/' || count(distinct code)::text into v
    from hse.inspections where tenant_id = 'f1300003-0000-0000-0000-00000000b003';
  if v <> '1023/1023' then
    raise exception 'the 1023-row tenant holds % rows/distinct codes, so a code collided or truncated', v;
  end if;

  select count(*)::text into v from hse.inspections
   where tenant_id = 'f1300003-0000-0000-0000-00000000b003' and code !~ '^INS-[0-9]{4}-[0-9]+$';
  if v <> '0' then
    raise exception '% codes in the 1023-row tenant are not in the INS-YYYY-NNN shape', v;
  end if;

  -- The next code a new row would get is one past the highest, and collides with nothing.
  select private.next_code('inspection', 'f1300003-0000-0000-0000-00000000b003') into v;
  if exists (select 1 from hse.inspections
              where tenant_id = 'f1300003-0000-0000-0000-00000000b003' and code = v) then
    raise exception 'the generator hands out % , which a backfilled row already holds', v;
  end if;
  if v !~ '^INS-[0-9]{4}-[0-9]+$' then
    raise exception 'the generator returned % , which is not in the INS-YYYY-NNN shape', v;
  end if;

  raise notice 'populated upgrade: the chain applied over % form templates, % inspections, % findings, % actions, % tenants, and no row changed state',
    (select count(*) from hse.form_templates where tenant_id = 'f1100001-0000-0000-0000-00000000b001'),
    (select count(*) from hse.inspections where tenant_id = 'f1100001-0000-0000-0000-00000000b001'),
    (select count(*) from hse.findings where tenant_id = 'f1100001-0000-0000-0000-00000000b001'),
    (select count(*) from hse.corrective_actions where tenant_id = 'f1100001-0000-0000-0000-00000000b001'),
    (select count(*) from core.tenants where id in ('f1100001-0000-0000-0000-00000000b001','f1200002-0000-0000-0000-00000000b002','f1300003-0000-0000-0000-00000000b003'));
end $$;

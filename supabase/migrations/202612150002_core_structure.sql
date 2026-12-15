-- Structure the company workspace edits: bilingual site and org-unit labels,
-- the site lead the derived-finding owner falls back from, and the real
-- site<->org-unit many-to-many. The single core.sites.org_unit_id link stays
-- for backward compatibility, is backfilled into the join table once, and is
-- no longer read afterwards.
begin;

alter table core.sites add column if not exists name_ar text;
alter table core.sites add column if not exists location text;
alter table core.sites add column if not exists location_ar text;
alter table core.sites add column if not exists site_lead_name text;
alter table core.sites add column if not exists updated_at timestamptz not null default now();

-- 'inactive' is what the base migration allows today; 'commissioning' is the
-- new journey's second state. Extend, never narrow.
alter table core.sites drop constraint if exists sites_status_check;
alter table core.sites add constraint sites_status_check
  check (status in ('active','inactive','commissioning'));

create unique index if not exists sites_tenant_code_key
  on core.sites (tenant_id, code);

alter table core.org_units add column if not exists code text;
alter table core.org_units add column if not exists name_ar text;
alter table core.org_units add column if not exists description text;
alter table core.org_units add column if not exists description_ar text;
alter table core.org_units add column if not exists updated_at timestamptz not null default now();

update core.org_units
   set code = 'OU-' || upper(substr(replace(id::text, '-', ''), 1, 6))
 where code is null;

create unique index if not exists org_units_tenant_code_key
  on core.org_units (tenant_id, code);

create table if not exists core.site_org_units (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references core.tenants(id) on delete restrict,
  site_id uuid not null references core.sites(id) on delete cascade,
  org_unit_id uuid not null references core.org_units(id) on delete cascade,
  created_at timestamptz not null default now(),
  unique (site_id, org_unit_id)
);

insert into core.site_org_units (tenant_id, site_id, org_unit_id)
select s.tenant_id, s.id, s.org_unit_id
  from core.sites s
 where s.org_unit_id is not null
   and not exists (
     select 1 from core.site_org_units l
      where l.site_id = s.id and l.org_unit_id = s.org_unit_id);

create index if not exists site_org_units_tenant_idx on core.site_org_units (tenant_id);
create index if not exists site_org_units_org_unit_idx on core.site_org_units (org_unit_id);

alter table core.site_org_units enable row level security;

commit;

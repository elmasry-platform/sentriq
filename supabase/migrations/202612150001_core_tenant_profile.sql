-- Tenant identity for the company workspace: a human code the UI shows
-- (NSM-01 shape), the bilingual profile the company home renders, and the
-- timezone that owns every date label. Existing tenants are backfilled so the
-- new not-null columns never reject a live row; the status vocabulary is
-- extended, never narrowed, because 'closed' rows already exist.
begin;

alter table core.tenants add column if not exists code text;
alter table core.tenants add column if not exists name_ar text;
alter table core.tenants add column if not exists legal_name text;
alter table core.tenants add column if not exists registration_number text;
alter table core.tenants add column if not exists industry_ar text;
alter table core.tenants add column if not exists region text;
alter table core.tenants add column if not exists region_ar text;
alter table core.tenants add column if not exists timezone text;
alter table core.tenants add column if not exists active_since text;
alter table core.tenants add column if not exists primary_superadmin_email text;
alter table core.tenants add column if not exists profile_complete boolean not null default false;

update core.tenants
   set code = 'TEN-' || upper(substr(replace(id::text, '-', ''), 1, 8))
 where code is null;

update core.tenants set timezone = 'Asia/Riyadh' where timezone is null;

alter table core.tenants alter column code set not null;
alter table core.tenants alter column timezone set not null;
alter table core.tenants alter column timezone set default 'Asia/Riyadh';

alter table core.tenants drop constraint if exists tenants_code_shape_check;
alter table core.tenants add constraint tenants_code_shape_check
  check (code ~ '^[A-Z0-9][A-Z0-9-]{1,39}$');

alter table core.tenants drop constraint if exists tenants_active_since_check;
alter table core.tenants add constraint tenants_active_since_check
  check (active_since is null or active_since ~ '^[0-9]{4}-(0[1-9]|1[0-2])$');

create unique index if not exists tenants_code_key on core.tenants (code);
create unique index if not exists tenants_superadmin_email_key
  on core.tenants (lower(primary_superadmin_email))
  where primary_superadmin_email is not null;

-- 'closed' stays: the base migration allows it and narrowing a check would
-- reject rows that exist today.
alter table core.tenants drop constraint if exists tenants_status_check;
alter table core.tenants add constraint tenants_status_check
  check (status in ('active','suspended','closed'));

commit;

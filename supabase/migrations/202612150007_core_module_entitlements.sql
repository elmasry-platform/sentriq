-- Module availability for the company workspace and the platform company
-- detail screen. The existing row model keeps status('active','suspended') and
-- valid_to; the journey speaks enabled/disabled/planned with a duration and a
-- grant/expiry date pair. Both vocabularies stay valid and the old columns stay
-- in place, backfilled, no longer read.
begin;

alter table core.tenant_entitlements add column if not exists state text;
alter table core.tenant_entitlements add column if not exists duration_days integer;
alter table core.tenant_entitlements add column if not exists granted_date date;
alter table core.tenant_entitlements add column if not exists expires_date date;

update core.tenant_entitlements
   set state = case status when 'active' then 'enabled' else 'disabled' end
 where state is null;

update core.tenant_entitlements
   set granted_date = (created_at at time zone 'UTC')::date
 where granted_date is null;

update core.tenant_entitlements
   set expires_date = (valid_to at time zone 'UTC')::date
 where expires_date is null and valid_to is not null;

update core.tenant_entitlements
   set duration_days = case
         when expires_date is null then 365
         else greatest(1, least(3650, expires_date - granted_date))
       end
 where duration_days is null;

alter table core.tenant_entitlements alter column state set not null;
alter table core.tenant_entitlements alter column duration_days set not null;
alter table core.tenant_entitlements alter column duration_days set default 365;
alter table core.tenant_entitlements alter column granted_date set default current_date;

alter table core.tenant_entitlements drop constraint if exists tenant_entitlements_state_check;
alter table core.tenant_entitlements add constraint tenant_entitlements_state_check
  check (state in ('enabled','disabled','planned','active','suspended'));

alter table core.tenant_entitlements drop constraint if exists tenant_entitlements_duration_check;
alter table core.tenant_entitlements add constraint tenant_entitlements_duration_check
  check (duration_days between 1 and 3650);

-- module_key already has a foreign key to core.modules, so the five journey
-- modules have to exist there before any entitlement can reference them. The
-- check below widens that list rather than replacing it: core, hse and
-- operations are what live rows carry today.
insert into core.modules(module_key, label, enabled)
values ('hse_core','HSE core',true),
       ('contractor_readiness','Contractor readiness',true),
       ('analytics_export','Analytics export',true),
       ('hazards_risk','Hazards and risk',false),
       ('incident_mgmt','Incident management',false)
on conflict (module_key) do nothing;

alter table core.tenant_entitlements drop constraint if exists tenant_entitlements_module_key_check;
alter table core.tenant_entitlements add constraint tenant_entitlements_module_key_check
  check (module_key in ('hse_core','contractor_readiness','analytics_export','hazards_risk','incident_mgmt',
                        'core','hse','operations'));

create index if not exists tenant_entitlements_state_idx
  on core.tenant_entitlements (tenant_id, state);

-- The roadmap screens need a source row for the two planned modules, so every
-- tenant that has an hse_core row gets one for each planned module.
insert into core.tenant_entitlements
  (tenant_id, module_key, status, state, duration_days, granted_date, expires_date, changed_by)
select e.tenant_id, m.module_key, 'suspended', 'planned', 365, current_date, null, e.changed_by
  from (select distinct tenant_id, changed_by from core.tenant_entitlements where module_key = 'hse_core') e
  cross join (values ('hazards_risk'), ('incident_mgmt')) as m(module_key)
 where not exists (
   select 1 from core.tenant_entitlements t
    where t.tenant_id = e.tenant_id and t.module_key = m.module_key);

commit;

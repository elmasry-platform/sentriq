-- 118: the platform-plane audit read surface, proved both ways.
-- An operator sees platform.company.enter through api.v_platform_audit_events and still reads zero tenant audit rows
-- through api.v_audit_events. A tenant admin sees no platform rows and still reads their own tenant row.
begin;
select extensions.plan(7);

grant usage on schema extensions to anon, authenticated, service_role;
insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at)
select ('f0000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','a-'||i||'@example.test',now(),now(),now()
from generate_series(1,2) i;
select private.bootstrap_platform_owner('f0000000-0000-0000-0000-000000000001');
insert into core.tenants(id,name,created_by) values ('f1000000-0000-0000-0000-00000000000a','Audit Read Co','f0000000-0000-0000-0000-000000000001');
insert into iam.memberships(id,tenant_id,user_id,member_role,email,status) values
  ('f2000000-0000-0000-0000-000000000002','f1000000-0000-0000-0000-00000000000a','f0000000-0000-0000-0000-000000000002','company_superadmin','a-2@example.test','active');
-- The tenant needs the hse module before any of its audit rows are readable: audit_read asks
-- private.phase1_permission_allowed(tenant_id,'hse.audit.read'), and its actor is empty without a module entitlement.
-- This fixture used to leave that out, which is why the tenant-admin assertion below failed while the operator
-- assertions passed.
insert into core.tenant_entitlements(tenant_id,module_key,status,changed_by)
 values ('f1000000-0000-0000-0000-00000000000a','hse','active','f0000000-0000-0000-0000-000000000001');
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment,source_kind,legacy_entitlement_id)
 select e.tenant_id,e.module_key,e.created_at,'infinity'::timestamptz,e.changed_by,'Synthetic audit-read fixture','complimentary','legacy_backfill',e.id
 from core.tenant_entitlements e where e.tenant_id='f1000000-0000-0000-0000-00000000000a' and e.module_key='hse';
insert into audit.events(tenant_id,actor_user_id,action_key,record_type,record_id,summary,scope_kind) values
  ('f1000000-0000-0000-0000-00000000000a','f0000000-0000-0000-0000-000000000001','platform.company.enter','tenant','f1000000-0000-0000-0000-00000000000a','{"access":"platform_owner_read_only","operator_role":"platform_owner"}','tenant'),
  ('f1000000-0000-0000-0000-00000000000a','f0000000-0000-0000-0000-000000000002','inspection.created','inspection',gen_random_uuid(),'{}','tenant');

reset role; select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000001',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select count(*) from api.v_platform_audit_events), 1::bigint, 'an operator reads the platform.company.enter row through api.v_platform_audit_events');
select extensions.is((select count(*) from api.v_platform_audit_events where action like 'inspection%'), 0::bigint, 'and no tenant HSE row comes through that surface');
select extensions.is((select count(*) from api.v_audit_events), 0::bigint, 'and the tenant audit surface still returns the operator nothing');

reset role; select set_config('request.jwt.claim.sub','f0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((select count(*) from api.v_platform_audit_events), 0::bigint, 'a tenant admin reads no platform row');
-- The audit screen has two audiences by design. An operator sees every platform action; a tenant sees the platform
-- actions that touched them. So the company's own log carries the owner's entry event, and that is deliberate: it
-- tells the company it was accessed and by which role, and reveals nothing about any other company.
select extensions.is((select count(*) from api.v_audit_events where action='inspection.created'), 1::bigint, 'and still reads their own tenant audit row');
select extensions.is((select count(*) from api.v_audit_events where action='platform.company.enter'), 1::bigint, 'and sees the owner''s entry event in that same log, because it is a tenant-scoped row of their own company - the platform surface is what is narrow, not their tenant one');
select extensions.is((select count(*) from api.v_platform_audit_events where action = 'platform.company.enter'), 0::bigint, 'not even by naming the action');

select * from extensions.finish();
rollback;

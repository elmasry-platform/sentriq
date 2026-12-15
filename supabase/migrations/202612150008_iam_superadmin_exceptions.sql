-- Targeted superadmin exceptions: one named capability granted to one named
-- person with a rationale and an expiry. This is a grant, which is why it is
-- not modelled on iam.superadmin_capability_limits (that table caps).
-- Platform invitations get their own table here too: they are not
-- tenant-scoped and never join the company invitation lifecycle.
begin;

create table if not exists iam.superadmin_exceptions (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references core.tenants(id) on delete restrict,
  target_person_id uuid references iam.memberships(id) on delete cascade,
  target_person_name text,
  capability_name text not null,
  capability_name_ar text,
  rationale text not null,
  expires_date date not null,
  configured_by uuid references auth.users(id) on delete restrict,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (length(btrim(rationale)) between 1 and 1000),
  check (target_person_id is not null or target_person_name is not null)
);

create index if not exists superadmin_exceptions_tenant_idx
  on iam.superadmin_exceptions (tenant_id, active, expires_date);

alter table iam.superadmin_exceptions enable row level security;

create table if not exists iam.platform_invitations (
  id uuid primary key default gen_random_uuid(),
  recipient_name text not null,
  email text not null,
  tenant_id uuid references core.tenants(id) on delete restrict,
  role_scope text not null check (role_scope in ('company_superadmin','company_admin')),
  issued_at date not null default current_date,
  expires_at date not null,
  status text not null default 'pending' check (status in ('pending','accepted','expired','revoked')),
  created_by uuid references auth.users(id) on delete restrict,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (email = lower(btrim(email))),
  check (expires_at > issued_at)
);

create unique index if not exists platform_invitations_pending_unique
  on iam.platform_invitations (tenant_id, lower(email))
  where status = 'pending';

alter table iam.platform_invitations enable row level security;

drop trigger if exists superadmin_exceptions_touch on iam.superadmin_exceptions;
create trigger superadmin_exceptions_touch
  before update on iam.superadmin_exceptions
  for each row execute function private.touch_updated_at();

drop trigger if exists platform_invitations_touch on iam.platform_invitations;
create trigger platform_invitations_touch
  before update on iam.platform_invitations
  for each row execute function private.touch_updated_at();

create or replace view api.v_superadmin_exceptions
with (security_invoker = true) as
select e.id, e.tenant_id, e.target_person_id, e.target_person_name,
       e.capability_name, e.capability_name_ar, e.rationale, e.expires_date,
       e.configured_by, e.active
  from iam.superadmin_exceptions e;

create or replace view api.v_platform_invitations
with (security_invoker = true) as
select i.id, i.recipient_name, i.email, i.tenant_id, t.name as company_name,
       i.role_scope, i.issued_at, i.expires_at, i.status
  from iam.platform_invitations i
  left join core.tenants t on t.id = i.tenant_id;

revoke all on api.v_superadmin_exceptions from anon;
revoke all on api.v_platform_invitations from anon;
grant select on api.v_superadmin_exceptions to authenticated;
grant select on api.v_platform_invitations to authenticated;

commit;

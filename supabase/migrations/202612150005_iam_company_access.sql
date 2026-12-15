-- Per-person tri-state access rules for the Company Access screen.
--
-- The catalog vocabulary stays dotted, matching every existing key. CONTRACT
-- 0.1's flat names map onto these rows (mapping in the PR description); no
-- second vocabulary is introduced. Twelve slots reuse keys that already exist,
-- six are new.
begin;

insert into iam.permission_catalog(permission_key, module_key, label, description, enabled)
values
  ('platform.workspace.access','core','Platform workspace','Enter the platform administration workspace.',true),
  ('platform.operators.manage','core','Manage platform operators','Add or deactivate a platform subowner. Platform Owner only.',true),
  ('platform.tenants.manage','core','Manage tenants','Provision companies, change company status, module entitlements and superadmin exceptions.',true),
  ('platform.invitations.manage','core','Manage platform invitations','Issue and revoke platform invitations.',true),
  ('core.workspace.access','core','Company workspace','Enter a company workspace.',true),
  ('iam.members.lifecycle','core','Member lifecycle','Activate or suspend a company member.',true),
  ('iam.access_rules.manage','core','Manage company access','Edit per-person access rules and issue company invitations.',true),
  ('core.entitlements.read','core','Read company entitlements','Read module availability and superadmin exceptions.',true),
  ('hse.actions.close_review.critical','hse','Verify critical closure','Approve or return a critical or high priority closure request.',true)
on conflict (permission_key) do nothing;

create table if not exists iam.company_access_rules (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references core.tenants(id) on delete restrict,
  person_id uuid not null references iam.memberships(id) on delete cascade,
  capability_key text not null references iam.permission_catalog(permission_key) on delete restrict,
  scope_type text not null check (scope_type in ('company','site','task')),
  scope_id uuid,
  rule text not null check (rule in ('inherited','allowed','denied')),
  explicit_deny_reason text,
  explicit_deny_reason_ar text,
  expires_at date,
  created_by uuid references auth.users(id) on delete restrict,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (scope_type <> 'company' or scope_id is null),
  check (scope_type = 'company' or scope_id is not null),
  check (rule <> 'denied' or (explicit_deny_reason is not null and length(btrim(explicit_deny_reason)) > 0))
);

create unique index if not exists company_access_rules_key
  on iam.company_access_rules
     (tenant_id, person_id, capability_key, scope_type,
      coalesce(scope_id, '00000000-0000-0000-0000-000000000000'::uuid));

create index if not exists company_access_rules_person_idx
  on iam.company_access_rules (tenant_id, person_id);

alter table iam.company_access_rules enable row level security;

drop trigger if exists company_access_rules_touch on iam.company_access_rules;
create trigger company_access_rules_touch
  before update on iam.company_access_rules
  for each row execute function private.touch_updated_at();

-- Precedence, highest first: an expired rule denies; a task-scope deny beats
-- every broader allow; any explicit deny beats an allow; an explicit allow
-- beats an inherited allow; otherwise inherited deny. The rule table is read
-- first and the existing profile/permission tables supply the inherited
-- answer, so a new rule can narrow a delegation but never widen one.
create or replace function api.effective_permission(
  p_person uuid,
  p_tenant uuid,
  p_capability text,
  p_scope_type text default 'company',
  p_scope_id uuid default null
) returns table(allowed boolean, reason_key text)
language plpgsql stable security definer set search_path = public, pg_temp as $$
declare
  v_deny boolean := false;
  v_task_deny boolean := false;
  v_allow boolean := false;
  v_expired boolean := false;
  v_inherited boolean := false;
  v_membership uuid;
begin
  if not (private.can_access_tenant(p_tenant) or private.is_platform_operator()) then
    raise exception 'capability_denied' using errcode = '42501';
  end if;

  select r.membership_id into v_membership
    from iam.memberships r
   where r.tenant_id = p_tenant and r.id = p_person;

  if v_membership is null then
    return query select false, 'inherited_deny'::text;
    return;
  end if;

  select
    bool_or(coalesce(r.expires_at, 'infinity'::date) < current_date) filter (where true),
    bool_or(r.rule = 'denied' and r.scope_type = 'task'),
    bool_or(r.rule = 'denied' and r.scope_type <> 'task'),
    bool_or(r.rule = 'allowed')
  into v_expired, v_task_deny, v_deny, v_allow
    from iam.company_access_rules r
   where r.tenant_id = p_tenant
     and r.person_id = p_person
     and r.capability_key = p_capability
     and (r.scope_type = 'company'
          or (r.scope_type = p_scope_type and r.scope_id = p_scope_id)
          or (r.scope_type = 'task' and p_scope_type = 'task' and r.scope_id = p_scope_id));

  select private.has_hse_permission(p_tenant, p_person, p_capability, p_scope_id, true, null, null)
    into v_inherited;

  if coalesce(v_expired, false) then
    return query select false, 'expired'::text;
  elsif coalesce(v_task_deny, false) then
    return query select false, 'task_deny_overrides_broader_allow'::text;
  elsif coalesce(v_deny, false) then
    return query select false, 'explicit_deny'::text;
  elsif coalesce(v_allow, false) then
    return query select true, 'explicit_allow'::text;
  elsif coalesce(v_inherited, false) then
    return query select true, 'inherited_allow'::text;
  else
    return query select false, 'inherited_deny'::text;
  end if;
end $$;

revoke all on function api.effective_permission(uuid, uuid, text, text, uuid) from public;
grant execute on function api.effective_permission(uuid, uuid, text, text, uuid) to authenticated;

commit;

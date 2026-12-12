-- Minimal stand-in for the Supabase/SENTRIQ schema, ONLY for the standalone PGlite checks.
-- It is not the real schema: it defines just enough for the real migration files under test to run.
create role anon nologin; create role authenticated nologin; create role service_role nologin;
create schema auth; create schema iam; create schema core; create schema private; create schema api; create schema audit;
create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claim.sub',true),'')::uuid $$;
create function auth.role() returns text language sql stable as $$ select nullif(current_setting('request.jwt.claim.role',true),'') $$;
create function private.request_actor_id() returns uuid language sql stable set search_path='' as $$select auth.uid()$$;
create table auth.mfa_factors(id uuid primary key default gen_random_uuid(), user_id uuid not null, factor_type text not null default 'totp', status text not null default 'unverified');
create table iam.platform_operators(user_id uuid primary key, operator_role text not null check(operator_role in ('owner','subowner')), active boolean not null default true, created_by uuid);
create table iam.platform_permission_catalog(permission_key text primary key);
insert into iam.platform_permission_catalog values
('company.close'),('company.create'),('company.lifecycle'),('company.rename'),('delegation.review'),('delegation.revoke'),('entitlement.issue'),('entitlement.revoke'),('entitlement.status'),('feature.toggle'),('member.entitlements'),('member.permissions'),('membership.lifecycle'),('module.toggle'),('plan.publish'),('subscription.create'),('subscription.update'),('superadmin.capability'),('superadmin.invite');
create table iam.platform_permission_grants(user_id uuid not null references iam.platform_operators(user_id), permission_key text not null references iam.platform_permission_catalog(permission_key), granted boolean not null, updated_by uuid, reason text, updated_at timestamptz default now(), primary key(user_id,permission_key));
create table audit.events(tenant_id uuid, actor_user_id uuid, actor_membership_id uuid, scope_kind text, request_id text, action_key text, record_type text, record_id uuid, summary jsonb);
create table core.tenants(id uuid primary key, status text not null default 'active');
create table iam.memberships(id uuid primary key, tenant_id uuid, user_id uuid, member_role text, status text, updated_at timestamptz);
-- stubs for functions the 057 file replaces
create function private.is_platform_operator() returns boolean language sql as $$ select true $$;
create function private.is_platform_owner() returns boolean language sql as $$ select true $$;
create function private.platform_permission_allowed(p_key text,p_actor uuid default null) returns boolean language sql as $$ select true $$;
create function private.operator_decision_actor() returns uuid language sql as $$ select null::uuid $$;
create function api.my_platform_permissions() returns jsonb language sql as $$ select '{}'::jsonb $$;
-- operators: 1 owner, 2 subowner (14 grants), 3 subowner (seed only), 4 stranger
insert into iam.platform_operators(user_id,operator_role) values
 ('00000000-0000-0000-0000-000000000001','owner'),
 ('00000000-0000-0000-0000-000000000002','subowner'),
 ('00000000-0000-0000-0000-000000000003','subowner');

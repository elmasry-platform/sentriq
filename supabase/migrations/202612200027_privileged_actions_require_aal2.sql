-- 202612200027 (P0 MFA): privileged writes require a step-up (aal2) session, enforced in the database.
--
-- The owner's requirement: require AAL2 for Platform Owners and Sub-owners, require strong authentication
-- for Company Superadmins and other privileged actions, and enforce it in the API, not only in the frontend.
--
-- Where the previous work stopped: migration 057 put an aal2 test inside the operator predicates, but
--   (a) it only bites when iam.platform_security_settings.require_aal2 is on, and it is off;
--   (b) it covers operator authority only. A Company Superadmin at aal1 could still invite, set member
--       permission decisions, assign roles, change entitlements and set Superadmin capability limits;
--   (c) it is a check inside functions, so any future RPC that writes the same tables without going
--       through those functions would not be covered.
--
-- What this adds:
--   1. private.platform_require_aal2(p_action) - the single reusable gate. Raises mfa_required (42501)
--      when the requirement is on and the calling session's assurance is not aal2.
--   2. A trigger on the privileged tables, so the requirement holds for every write path: an existing
--      RPC, a new RPC added next month, or a direct PostgREST table write. Operators and Company
--      Superadmins are treated the same; service_role and DB-admin sessions are exempt because they are
--      the server itself, and a session with no JWT claims (migrations, seeds, psql) is not an API caller.
--   3. api.aal2_required() - read-only, granted to authenticated, so the backend can mirror the switch
--      at the edge instead of keeping its own copy of the policy.
--
-- Inert until the switch is on: require_aal2 is false today, so every branch below returns immediately
-- and behaviour is unchanged. Turning it on is the Owner's decision and needs enrolled operators first.

create or replace function private.platform_require_aal2(p_action text)
returns void language plpgsql stable security definer set search_path = '' as $f$
declare v_claims text;
begin
  if not private.platform_aal2_required() then return; end if;
  if coalesce(auth.role(), '') = 'service_role' then return; end if;
  v_claims := coalesce(nullif(current_setting('request.jwt.claims', true), ''), '');
  if v_claims = '' then return; end if;  -- no JWT at all: a migration, a seed or psql, not an API caller
  if coalesce(v_claims::jsonb ->> 'aal', '') = 'aal2' then return; end if;
  raise exception 'mfa_required' using errcode = '42501',
    detail = format('%s requires a step-up (aal2) session', coalesce(p_action, 'this action'));
end $f$;
revoke all on function private.platform_require_aal2(text) from public, anon, authenticated, service_role;

create or replace function private.privileged_write_requires_aal2()
returns trigger language plpgsql security definer set search_path = '' as $f$
begin
  perform private.platform_require_aal2(tg_table_schema || '.' || tg_table_name || ' ' || lower(tg_op));
  return case when tg_op = 'DELETE' then old else new end;
end $f$;
revoke all on function private.privileged_write_requires_aal2() from public, anon, authenticated;

do $do$
declare t text;
begin
  foreach t in array array[
    'iam.member_permission_decisions',
    'iam.membership_roles',
    'iam.superadmin_capability_limits',
    'iam.platform_permission_grants',
    'iam.platform_operators',
    'core.entitlement_grants'
  ] loop
    execute format('drop trigger if exists privileged_write_requires_aal2 on %s', t);
    execute format('create trigger privileged_write_requires_aal2 before insert or update or delete on %s
                    for each row execute function private.privileged_write_requires_aal2()', t);
  end loop;
end $do$;

-- Issuing an invitation is a privileged action; accepting one is not, so only INSERT is gated here.
drop trigger if exists privileged_invitation_insert_requires_aal2 on iam.invitations;
create trigger privileged_invitation_insert_requires_aal2 before insert on iam.invitations
  for each row execute function private.privileged_write_requires_aal2();

create or replace function api.aal2_required()
returns boolean language sql stable security definer set search_path = '' as $f$
  select private.platform_aal2_required()
$f$;
revoke all on function api.aal2_required() from public, anon;
grant execute on function api.aal2_required() to authenticated, service_role;

-- 117: a read-only page of platform audit events, for the operator who has to verify an entry.
--
-- The entry event exists and is written from trusted identity - api.platform_enter_company takes the actor from
-- auth.uid() inside a security definer function, never from the caller's body - but nothing in the product could read
-- it back, so "the entry was audited" could not be shown to anyone. api.v_audit_events exposes the raw row without the
-- actor's identity or role, and the platform console had no screen for it.
--
-- This function is the read side only. It answers a platform operator (private.is_platform_operator(), the same gate the
-- console's own reads use) with the event plus what a reviewer needs to judge it: who the authenticated actor was, that
-- actor's platform role and whether the actor was an operator, a company member or neither, the company by name and
-- code, the action, its outcome, the record it touched, the summary the writer stored, the correlation id, and when.
--
-- It reads; it cannot write. audit.events has no insert, update or delete policy for authenticated and no route writes
-- to it, so the screen built on this is append-only by construction.
--
-- outcome: a platform.company.enter row is only ever written after every refusal has been passed (the function raises
-- before the insert), so a persisted row is a success unless the writer stored an explicit outcome in the summary. The
-- column says exactly that rather than inventing a state machine.
begin;

create or replace function api.platform_audit_page(
  p_action_key text default null,
  p_tenant uuid default null,
  p_limit integer default 50
)
returns table (
  id bigint,
  tenant_id uuid,
  tenant_name text,
  tenant_code text,
  actor_user_id uuid,
  actor_email text,
  actor_platform_role text,
  actor_kind text,
  action_key text,
  outcome text,
  record_type text,
  record_id uuid,
  summary jsonb,
  request_id text,
  at timestamptz
)
language plpgsql
stable
security definer
set search_path = ''
as $fn$
begin
  if not private.is_platform_operator() then
    raise exception 'capability_denied' using errcode = '42501';
  end if;

  return query
  select e.id,
         e.tenant_id,
         t.name,
         t.code,
         e.actor_user_id,
         u.email::text,
         po.operator_role,
         case when po.user_id is not null then 'platform_operator'
              when e.actor_membership_id is not null then 'company_member'
              else 'system' end,
         e.action_key,
         coalesce(nullif(e.summary->>'outcome', ''), 'succeeded'),
         e.record_type,
         e.record_id,
         e.summary,
         e.request_id,
         e.created_at
    from audit.events e
    left join core.tenants t on t.id = e.tenant_id
    left join iam.platform_operators po on po.user_id = e.actor_user_id
    left join auth.users u on u.id = e.actor_user_id
   where (p_action_key is null or e.action_key = p_action_key)
     and (p_tenant is null or e.tenant_id = p_tenant)
   order by e.id desc
   limit greatest(1, least(coalesce(p_limit, 50), 200));
end
$fn$;

revoke all on function api.platform_audit_page(text, uuid, integer) from public;
revoke all on function api.platform_audit_page(text, uuid, integer) from anon;
revoke all on function api.platform_audit_page(text, uuid, integer) from service_role;
grant execute on function api.platform_audit_page(text, uuid, integer) to authenticated;

commit;

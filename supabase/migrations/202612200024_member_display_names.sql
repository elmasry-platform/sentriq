-- 124: a company screen can name its own people without reading the roster.
--
-- api.v_memberships is security_invoker over iam.memberships, and what a company_admin sees through it is a narrow
-- slice: measured on staging as the Nile Food admin, the view returns her own membership and one other, while the
-- corrective actions register points at a membership it cannot read. The backend now resolves assignee and reviewer
-- names from that view, finds nothing for those rows, and the register prints an em dash where a person's name goes.
--
-- The fix is a read surface, not a wider view: v_memberships is read by several screens and widening it would change
-- behaviour nobody has audited. This function answers one question - the display names of named memberships in the
-- caller's own company - and answers nothing else. Security definer so it can see the roster, gated on the caller
-- being an active member of the company they are asking about, read-only by construction, and limited to the ids
-- passed in so it cannot be used to enumerate a roster.
begin;

create or replace function api.member_display_names(p_tenant uuid, p_memberships uuid[])
returns table(membership_id uuid, display_name text)
language sql
stable
security definer
set search_path = ''
as $fn$
  select m.id, m.display_name
    from iam.memberships m
   where m.tenant_id = p_tenant
     and m.id = any (p_memberships)
     and exists (
       select 1
         from iam.memberships c
         join core.tenants t on t.id = c.tenant_id
        where c.tenant_id = p_tenant
          and c.user_id = auth.uid()
          and c.status = 'active'
          and t.status = 'active')
$fn$;

comment on function api.member_display_names(uuid, uuid[]) is
  'Display names for named memberships of one company, for a caller who is an active member of that company. Reads the roster as its owner so a company screen can name the people its own records point at, without widening api.v_memberships.';

revoke all on function api.member_display_names(uuid, uuid[]) from public;
revoke all on function api.member_display_names(uuid, uuid[]) from anon;
revoke all on function api.member_display_names(uuid, uuid[]) from service_role;
grant execute on function api.member_display_names(uuid, uuid[]) to authenticated;

commit;

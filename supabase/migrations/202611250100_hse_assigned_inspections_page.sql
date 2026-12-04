-- 202611250100 hse_assigned_inspections_page. Adds private.assigned_inspection_ids (definer helper, ids + updated_at of the caller own assignments) and api.list_assigned_inspections (invoker, cursor page of assigned inspections).
-- Creates functions only: no table, policy, iam.roles or role_permissions change, no INSERT/UPDATE/DELETE inside the functions.
-- Rollback: drop the function(s) (rollback file sha256 first 12: 47028d32f24c). Plain body below this header sha256 first 12: e1f436ee5ac1. Apply order 099, 100, 101; roll back 101, 100 first, then 099.
-- 098b DRAFT (scratch only, NOT applied, NOT in any branch). Loop contract from Reviewer 758.
-- Needs 099 (hse.inspections.template_version). verified on scratch PG16 superuser only.
-- Each round: limit+1 candidates after the cursor (definer helper, ids only), real RLS + cancelled filter in the invoker,
-- until limit visible rows, or candidates exhausted, or 2 rounds. Rows cut at limit. nextCursor = last candidate that produced
-- a returned row (limit reached) or last candidate examined (cap reached); null only when candidates are exhausted.
-- A page with no visible row but a cursor returns ONE cursor-only row: id is null, cursor columns set. Clients skip rows with null id.
drop function if exists api.list_assigned_inspections(uuid, integer, timestamptz, uuid, integer);
create or replace function private.assigned_inspection_ids(p_tenant_id uuid, p_limit integer, p_cursor_ts timestamptz, p_cursor_id uuid)
returns table(task_id uuid, updated_at timestamptz)
language sql stable security definer set search_path = ''
as $f$
  select c.id, c.updated_at
    from iam.task_assignments ta
    join iam.memberships m on m.id = ta.membership_id and m.tenant_id = ta.tenant_id and m.status = 'active' and m.user_id = auth.uid()
    join hse.inspections c on c.id = ta.task_id and c.tenant_id = ta.tenant_id
   where ta.tenant_id = p_tenant_id and ta.active
     and (p_cursor_ts is null or (c.updated_at, c.id) < (p_cursor_ts, p_cursor_id))
   order by c.updated_at desc, c.id desc
   limit p_limit
$f$;
revoke all on function private.assigned_inspection_ids(uuid, integer, timestamptz, uuid) from public, anon;
grant execute on function private.assigned_inspection_ids(uuid, integer, timestamptz, uuid) to authenticated;

create or replace function api.list_assigned_inspections(p_tenant_id uuid, p_limit integer default 50, p_cursor_ts timestamptz default null, p_cursor_id uuid default null)
returns table("id" uuid, "workspaceId" uuid, "siteId" uuid, "templateId" uuid, "templateVersion" integer, "title" text, "inspectorId" uuid, "inspectorMembershipId" uuid, "status" text, "currentStage" text, "revision" integer, "createdAt" timestamptz, "submittedAt" timestamptz, "updatedAt" timestamptz, "nextCursorTs" timestamptz, "nextCursorId" uuid)
language plpgsql stable security invoker set search_path = ''
as $f$
declare
  v_lim integer := least(greatest(coalesce(p_limit, 50), 1), 100);
  v_ts timestamptz := p_cursor_ts; v_id uuid := p_cursor_id;
  v_round integer := 0; v_n integer; v_have integer := 0; v_nvis integer; v_take integer; v_pos integer;
  v_ids uuid[] := '{}'; v_cids uuid[]; v_cts timestamptz[]; v_vis uuid[]; v_rj jsonb; v_rows jsonb := '[]'::jsonb;
  v_next_ts timestamptz; v_next_id uuid;
begin
  while v_round < 2 loop
    v_round := v_round + 1;
    select coalesce(array_agg(c.task_id order by c.updated_at desc, c.task_id desc), '{}'), coalesce(array_agg(c.updated_at order by c.updated_at desc, c.task_id desc), '{}')
      into v_cids, v_cts
      from private.assigned_inspection_ids(p_tenant_id, v_lim + 1, v_ts, v_id) c;
    v_n := coalesce(array_length(v_cids, 1), 0);
    if v_n = 0 then v_next_ts := null; v_next_id := null; exit; end if;
    select coalesce(array_agg(x.cid order by x.ord), '{}'), coalesce(jsonb_agg(x.j order by x.ord), '[]'::jsonb) into v_vis, v_rj from (
      select u.cid, u.ord, z.j from unnest(v_cids) with ordinality as u(cid, ord)
       cross join lateral (select jsonb_build_object('id', i.id, 'workspaceId', i.tenant_id, 'siteId', i.site_id, 'templateId', i.template_id, 'templateVersion', i.template_version, 'title', i.title, 'inspectorId', m.user_id, 'inspectorMembershipId', i.inspector_membership_id, 'status', i.status, 'currentStage', i.current_stage, 'revision', i.revision, 'createdAt', i.created_at, 'submittedAt', i.submitted_at, 'updatedAt', i.updated_at) as j
                             from hse.inspections i left join iam.memberships m on m.tenant_id = i.tenant_id and m.id = i.inspector_membership_id
                            where i.id = u.cid and i.tenant_id = p_tenant_id
                              and not private.inspection_occurrence_cancelled(i.tenant_id, i.id) limit 1) z) x;
    v_nvis := coalesce(array_length(v_vis, 1), 0);
    if v_have + v_nvis >= v_lim then
      v_take := v_lim - v_have;
      v_ids := v_ids || v_vis[1:v_take];
      v_rows := v_rows || (select coalesce(jsonb_agg(e.v order by e.o), '[]'::jsonb) from jsonb_array_elements(v_rj) with ordinality e(v, o) where e.o <= v_take);
      v_pos := array_position(v_cids, v_vis[v_take]);
      v_next_ts := v_cts[v_pos]; v_next_id := v_cids[v_pos];
      if v_pos = v_n and v_n <= v_lim then v_next_ts := null; v_next_id := null; end if;
      exit;
    end if;
    v_ids := v_ids || v_vis; v_rows := v_rows || v_rj; v_have := v_have + v_nvis;
    v_next_ts := v_cts[v_n]; v_next_id := v_cids[v_n];
    if v_n <= v_lim then v_next_ts := null; v_next_id := null; exit; end if;
    v_ts := v_next_ts; v_id := v_next_id;
  end loop;
  if coalesce(array_length(v_ids, 1), 0) = 0 then
    if v_next_ts is not null then
      return query select null::uuid, null::uuid, null::uuid, null::uuid, null::integer, null::text, null::uuid, null::uuid, null::text, null::text, null::integer, null::timestamptz, null::timestamptz, null::timestamptz, v_next_ts, v_next_id;
    end if;
    return;
  end if;
  return query
  select r."id", r."workspaceId", r."siteId", r."templateId", r."templateVersion", r."title", r."inspectorId", r."inspectorMembershipId", r."status", r."currentStage", r."revision", r."createdAt", r."submittedAt", r."updatedAt", v_next_ts, v_next_id
    from jsonb_to_recordset(v_rows) as r("id" uuid, "workspaceId" uuid, "siteId" uuid, "templateId" uuid, "templateVersion" integer, "title" text, "inspectorId" uuid, "inspectorMembershipId" uuid, "status" text, "currentStage" text, "revision" integer, "createdAt" timestamptz, "submittedAt" timestamptz, "updatedAt" timestamptz)
   order by array_position(v_ids, r."id");
end $f$;
revoke all on function api.list_assigned_inspections(uuid, integer, timestamptz, uuid) from public, anon;
grant execute on function api.list_assigned_inspections(uuid, integer, timestamptz, uuid) to authenticated;

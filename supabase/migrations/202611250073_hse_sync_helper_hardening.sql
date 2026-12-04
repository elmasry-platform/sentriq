-- 073 DRAFT (HSE M03/M04, hardening, outside the approved stack, needs its own approval). Nothing here changes a table or a role.
-- Four definer helpers were callable by any signed-in user with weak or no checks (found by the final-stack scan, measured on a local copy):
--  private.sync_finding_questions: no check at all (any user could read the question ids that have findings, for any tenant and inspection id).
--  private.template_title (070): no check (any user could read a template title for any tenant and template id).
--  private.sync_save_evaluation: the assigned inspector could rewrite their own evaluation and add audit events after submit.
--  private.sync_log: any member could write any log row (any result, any op type) and grow the table without limit.
-- Fixes keep every signature and every grant. Callers are unchanged (inspection_submit_apply, the 062 guard trigger, api.inspection_sync, api.v_review_queue).
-- Limit that stays: a member can still call sync_log directly for their own rows, but only with a well formed row and under the cap. The wrapper cannot be proven by a flag (any session can set a custom setting).

create or replace function private.sync_finding_questions(p_tenant uuid, p_inspection uuid) returns text[]
language sql stable security definer set search_path = '' as $f$
  select coalesce(array_agg(distinct f.question_id), '{}') from hse.findings f
   where f.tenant_id = p_tenant and f.inspection_id = p_inspection and f.question_id is not null
     and auth.uid() is not null and private.current_membership_id(p_tenant) is not null
$f$;

create or replace function private.template_title(p_tenant_id uuid, p_template_id uuid) returns jsonb
language sql stable security definer set search_path = '' as $f$
  select t.title from hse.form_templates t where t.tenant_id = p_tenant_id and t.id = p_template_id
     and auth.uid() is not null and private.current_membership_id(p_tenant_id) is not null
$f$;

-- The evaluation can be saved only by the assigned inspector, only for the revision the submit just wrote, and only in the same transaction as that submit.
create or replace function private.sync_save_evaluation(p_tenant uuid, p_inspection uuid, p_revision int, p_dropped jsonb, p_confirmed text[], p_score jsonb) returns void
language plpgsql security definer set search_path = '' as $f$
declare v_me uuid := private.current_membership_id(p_tenant);
begin
  if auth.uid() is null or v_me is null or not exists (
       select 1 from hse.inspections i
        where i.tenant_id = p_tenant and i.id = p_inspection and i.inspector_membership_id = v_me
          and i.status in ('submitted', 'approved') and i.revision = p_revision and i.submitted_at = now()) then
    raise exception 'evaluation_not_permitted' using errcode = '42501';
  end if;
  insert into hse.inspection_evaluations(tenant_id, inspection_id, revision, dropped, confirmed_hidden_findings, score)
  values (p_tenant, p_inspection, p_revision, p_dropped, p_confirmed, p_score)
  on conflict (tenant_id, inspection_id) do update set revision = excluded.revision, dropped = excluded.dropped,
    confirmed_hidden_findings = excluded.confirmed_hidden_findings, score = excluded.score, evaluated_at = now();
  insert into audit.events(tenant_id, actor_user_id, actor_membership_id, scope_kind, action_key, record_type, record_id, summary)
  values (p_tenant, auth.uid(), v_me, 'tenant', 'hse.inspection.submit', 'hse.inspections', p_inspection,
    jsonb_build_object('revision', p_revision, 'dropped', p_dropped, 'confirmed_hidden_findings', to_jsonb(p_confirmed)));
end $f$;

-- Well formed rows only (op type known, the result carries the same client op id) and at most 5000 rows per user and tenant per hour.
-- The cap is a number in this file; changing it needs a new migration. Value is a default, not a decision from Mohamed.
create or replace function private.sync_log(p_tenant uuid, p_op uuid, p_type text, p_inspection uuid, p_hash text, p_result jsonb, p_device timestamptz, p_skew integer) returns void
language plpgsql security definer set search_path = '' as $f$
begin
  if auth.uid() is null or private.current_membership_id(p_tenant) is null then return; end if;
  if p_type is null or p_type not in ('start', 'answers', 'findings', 'submit')
     or p_result is null or jsonb_typeof(p_result) <> 'object' or (p_result->>'clientOpId') is distinct from p_op::text
     or coalesce(p_result->>'status', '') not in ('applied', 'rejected') then
    raise exception 'sync_log_row_invalid' using errcode = '22023';
  end if;
  if (select count(*) from hse.sync_operations o where o.tenant_id = p_tenant and o.user_id = auth.uid() and o.received_at > now() - interval '1 hour') >= 5000 then
    raise exception 'sync_log_cap_reached' using errcode = 'SY001';
  end if;
  insert into hse.sync_operations(tenant_id, client_op_id, user_id, op_type, inspection_id, payload_hash, result, reason, device_now_at_send, device_clock_skew_seconds)
  values (p_tenant, p_op, auth.uid(), p_type, p_inspection, p_hash, p_result, p_result->>'reason', p_device, p_skew);
end $f$;

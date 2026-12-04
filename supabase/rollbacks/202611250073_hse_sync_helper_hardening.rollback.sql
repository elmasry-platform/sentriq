-- Rollback of 073 DRAFT: puts back the 061 texts of sync_finding_questions and sync_save_evaluation, the 070 text of template_title and the 067 text of sync_log. Data lost: none.
create or replace function private.sync_finding_questions(p_tenant uuid, p_inspection uuid) returns text[]
language sql stable security definer set search_path = '' as $f$
  select coalesce(array_agg(distinct f.question_id), '{}') from hse.findings f
   where f.tenant_id = p_tenant and f.inspection_id = p_inspection and f.question_id is not null
$f$;
create or replace function private.template_title(p_tenant_id uuid, p_template_id uuid) returns jsonb
language sql stable security definer set search_path = '' as $f$
  select t.title from hse.form_templates t where t.tenant_id = p_tenant_id and t.id = p_template_id
$f$;
create or replace function private.sync_save_evaluation(p_tenant uuid, p_inspection uuid, p_revision int, p_dropped jsonb, p_confirmed text[], p_score jsonb) returns void
language plpgsql security definer set search_path = '' as $f$
declare v_me uuid := private.current_membership_id(p_tenant);
begin
  if auth.uid() is null or v_me is null or not exists (select 1 from hse.inspections i where i.tenant_id = p_tenant and i.id = p_inspection and i.inspector_membership_id = v_me) then
    raise exception 'evaluation_not_permitted' using errcode = '42501';
  end if;
  insert into hse.inspection_evaluations(tenant_id, inspection_id, revision, dropped, confirmed_hidden_findings, score)
  values (p_tenant, p_inspection, p_revision, p_dropped, p_confirmed, p_score)
  on conflict (tenant_id, inspection_id) do update set revision = excluded.revision, dropped = excluded.dropped,
    confirmed_hidden_findings = excluded.confirmed_hidden_findings, score = excluded.score, evaluated_at = now();
  -- the submit audit: which questions were dropped, which rule hid each, which hidden findings were confirmed
  insert into audit.events(tenant_id, actor_user_id, actor_membership_id, scope_kind, action_key, record_type, record_id, summary)
  values (p_tenant, auth.uid(), v_me, 'tenant', 'hse.inspection.submit', 'hse.inspections', p_inspection,
    jsonb_build_object('revision', p_revision, 'dropped', p_dropped, 'confirmed_hidden_findings', to_jsonb(p_confirmed)));
end $f$;
create or replace function private.sync_log(p_tenant uuid, p_op uuid, p_type text, p_inspection uuid, p_hash text, p_result jsonb, p_device timestamptz, p_skew integer) returns void
language plpgsql security definer set search_path = '' as $f$
begin
  if auth.uid() is null or private.current_membership_id(p_tenant) is null then return; end if;
  insert into hse.sync_operations(tenant_id, client_op_id, user_id, op_type, inspection_id, payload_hash, result, reason, device_now_at_send, device_clock_skew_seconds)
  values (p_tenant, p_op, auth.uid(), p_type, p_inspection, p_hash, p_result, p_result->>'reason', p_device, p_skew);
end $f$;

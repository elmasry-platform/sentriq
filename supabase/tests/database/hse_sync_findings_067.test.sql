-- 067 (HSE M03 follow-up, 063b): findings op in api.inspection_sync, deviceNowAtSend outside the payload hash.
-- Embeds the rollback and the migration (checked by scripts/check_067_embed.sh). Needs 058 to 064 applied. Rolled back at the end.
begin;
drop trigger if exists inspection_update_reviewer_075 on hse.inspections; -- 075 is a later migration; this test embeds an older state
create or replace function private.has_default_reviewer(p_tenant_id uuid, p_site_id uuid, p_inspection_id uuid, p_exclude_users uuid[] default '{}') returns boolean language sql as $s$ select true $s$; -- 075/076 are later migrations; this test embeds an older state
select extensions.plan(42);
grant usage on schema extensions to anon, authenticated, service_role;
insert into auth.users(id,aud,role,email,email_confirmed_at,created_at,updated_at) select ('e0000000-0000-0000-0000-'||lpad(i::text,12,'0'))::uuid,'authenticated','authenticated','m-'||i||'@example.test',now(),now(),now() from generate_series(1,8) i;
select private.bootstrap_platform_owner('e0000000-0000-0000-0000-000000000001');
insert into core.tenants(id,name,created_by) values ('e1000000-0000-0000-0000-00000000000a','M58','e0000000-0000-0000-0000-000000000001'),('e1000000-0000-0000-0000-00000000000b','M58 other','e0000000-0000-0000-0000-000000000001');
insert into iam.memberships(id,tenant_id,user_id,member_role,email,status) values
('e2000000-0000-0000-0000-000000000002','e1000000-0000-0000-0000-00000000000a','e0000000-0000-0000-0000-000000000002','company_superadmin','m-2@example.test','active'),
('e2000000-0000-0000-0000-000000000003','e1000000-0000-0000-0000-00000000000a','e0000000-0000-0000-0000-000000000003','company_superadmin','m-3@example.test','active'),
('e2000000-0000-0000-0000-000000000004','e1000000-0000-0000-0000-00000000000a','e0000000-0000-0000-0000-000000000004','employee','m-4@example.test','active'),
('e2000000-0000-0000-0000-000000000005','e1000000-0000-0000-0000-00000000000a','e0000000-0000-0000-0000-000000000005','company_superadmin','m-5@example.test','active'),
('e2000000-0000-0000-0000-000000000008','e1000000-0000-0000-0000-00000000000a','e0000000-0000-0000-0000-000000000008','company_superadmin','m-8@example.test','active'),
('e2000000-0000-0000-0000-000000000006','e1000000-0000-0000-0000-00000000000b','e0000000-0000-0000-0000-000000000006','company_superadmin','m-6@example.test','active');
insert into core.entitlement_grants(tenant_id,module_key,starts_at,expires_at,granted_by,reason,billing_treatment) values ('e1000000-0000-0000-0000-00000000000a','hse',now()-interval '1 day',now()+interval '30 days','e0000000-0000-0000-0000-000000000001','M58 fixture','complimentary'),('e1000000-0000-0000-0000-00000000000b','hse',now()-interval '1 day',now()+interval '30 days','e0000000-0000-0000-0000-000000000001','M58 fixture','complimentary');
create function extensions.d62_3() returns jsonb language sql immutable as $f$ select $j${"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}], "reviewStages": 3}$j$::jsonb $f$;
create function extensions.d62_1() returns jsonb language sql immutable as $f$ select $j${"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}], "reviewStages": 1}$j$::jsonb $f$;
create function extensions.d62_0() returns jsonb language sql immutable as $f$ select $j${"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}], "reviewStages": 0}$j$::jsonb $f$;
create function extensions.d62_2() returns jsonb language sql immutable as $f$ select $j${"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}], "reviewStages": 2}$j$::jsonb $f$;
create function extensions.d62_L() returns jsonb language sql immutable as $f$ select $j${"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}]}$j$::jsonb $f$;
grant execute on all functions in schema extensions to anon, authenticated, service_role;
-- BEGIN 070 UNDO (only when 070 is applied: its views depend on the columns this test drops and re-creates; the whole test is rolled back at the end)
do $u70$ begin if to_regclass('api.v_review_queue') is not null then execute $r70$
-- Rollback of 070. Restores the 067 findings read policy and the previous views. No data is lost.
drop policy if exists findings_read on hse.findings;
create policy findings_read on hse.findings for select to authenticated using (
  private.can_access_hse(tenant_id, 'hse.findings.read', site_id)
  or private.can_access_hse(tenant_id, 'hse.findings.manage', site_id));
drop view if exists api.v_review_queue;
drop function if exists private.template_title(uuid, uuid);
drop view if exists api.v_findings;
create view api.v_findings with (security_invoker = true) as
select id, tenant_id as "workspaceId", site_id as "siteId", inspection_id as "inspectionId", question_id as "questionId",
       title, description, priority, status, created_at as "createdAt"
  from hse.findings;
drop view if exists api.v_inspection_reviews;
create view api.v_inspection_reviews with (security_invoker = true) as
select id, tenant_id as "workspaceId", inspection_id as "inspectionId", stage, decision, actor_user_id as "actorId",
       reason, revision, created_at as at
  from hse.inspection_reviews;
grant select on api.v_findings, api.v_inspection_reviews to authenticated;
$r70$; end if; end $u70$;
-- END 070 UNDO
-- BEGIN EMBEDDED 067 ROLLBACK
-- Rollback of 067. Restores the 061 sync functions. Findings sync log rows are deleted and photo_refs is dropped (that data is lost).
-- After this rollback deviceNowAtSend is hashed again with the op (a retry with a new value gets payload_mismatch, the old conflict returns),
-- and a findings op that was retried around the rollback may have moved the revision twice.
delete from hse.sync_operations where op_type = 'findings';
create or replace function private.sync_apply_op(p_op jsonb) returns jsonb
language plpgsql security invoker set search_path = '' as $f$
declare
  v_tenant uuid := (p_op->>'tenantId')::uuid; v_type text := p_op->>'op'; v_ins uuid := (p_op->>'inspectionId')::uuid;
  i hse.inspections; t hse.form_templates; v hse.form_versions; v_def jsonb; v_ev jsonb; v_merged jsonb; v_a jsonb;
  v_conf text[]; v_fq text[]; v_block jsonb := '[]'::jsonb; d jsonb; v_rev int; v_me uuid;
begin
  v_me := private.current_membership_id(v_tenant);
  if v_me is null then raise exception 'assignment_revoked' using errcode = 'SY001'; end if;
  if v_type = 'start' then
    if exists (select 1 from hse.inspections where tenant_id = v_tenant and id = v_ins) then
      raise exception 'inspection_already_exists' using errcode = 'SY001'; end if;
    if not private.can_access_hse(v_tenant, 'hse.inspections.create', (p_op->>'siteId')::uuid, true) then
      raise exception 'site_access_lost' using errcode = 'SY001'; end if;
    select * into t from hse.form_templates where tenant_id = v_tenant and id = (p_op->>'templateId')::uuid;
    if t.id is null or t.status <> 'published' then raise exception 'template_version_retired_or_missing' using errcode = 'SY001'; end if;
    select * into v from hse.form_versions where tenant_id = v_tenant and template_id = t.id order by version desc limit 1;
    if v.id is null then raise exception 'template_version_retired_or_missing' using errcode = 'SY001'; end if;
    insert into hse.inspections(id, tenant_id, site_id, template_id, form_version_id, title, inspector_membership_id)
    values (v_ins, v_tenant, (p_op->>'siteId')::uuid, t.id, v.id, coalesce(nullif(btrim(p_op->>'title'), ''), t.title->>'en', 'Inspection'), v_me);
    return jsonb_build_object('inspectionId', v_ins, 'revision', 1, 'formVersionId', v.id, 'version', v.version);
  end if;
  -- the row is locked until the op ends, so two devices cannot overwrite each other (expectedRevision is then checked on the locked row)
  select * into i from hse.inspections where tenant_id = v_tenant and id = v_ins for update;
  if i.id is null then raise exception 'assignment_revoked' using errcode = 'SY001'; end if;
  -- only the assigned inspector uses sync; a tenant manager does not (decision pending Mohamed)
  if i.inspector_membership_id <> v_me then raise exception 'assignment_revoked' using errcode = 'SY001'; end if;
  if not private.can_access_hse(v_tenant, 'hse.inspections.create', i.site_id, true) then raise exception 'site_access_lost' using errcode = 'SY001'; end if;
  if i.status <> 'draft' then
    raise exception '%', case when i.status = 'returned' then 'inspection_returned' else 'inspection_already_submitted' end using errcode = 'SY001'; end if;
  if jsonb_typeof(p_op->'expectedRevision') is distinct from 'number' then
    raise exception 'validation_failed' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('expected_revision_required'))::text; end if;
  if (p_op->>'expectedRevision')::int <> i.revision then raise exception 'revision_conflict' using errcode = 'SY001'; end if;
  select * into v from hse.form_versions where tenant_id = v_tenant and template_id = i.template_id and id = i.form_version_id;
  v_def := v.snapshot->'definition';
  if v_type = 'answers' then
    if jsonb_typeof(p_op->'answers') is distinct from 'array' then raise exception 'validation_failed' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('answers_not_an_array'))::text; end if;
    if jsonb_array_length(p_op->'answers') > 500 then raise exception 'validation_failed' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('too_many_answers'))::text; end if;
    select coalesce(jsonb_agg(m), '[]'::jsonb) into v_merged from (
      select o as m from jsonb_array_elements(i.answers) o where not exists (select 1 from jsonb_array_elements(p_op->'answers') n where n->>'questionId' = o->>'questionId')
      union all select n from jsonb_array_elements(p_op->'answers') n where jsonb_typeof(n) = 'object' and n->'value' is not null and n->'value' <> 'null'::jsonb) s;
    v_ev := private.inspection_evaluate(v_def, v_merged, false);
    if jsonb_array_length(v_ev->'errors') > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = (v_ev->'errors')::text; end if;
    update hse.inspections set answers = v_merged, revision = revision + 1 where tenant_id = v_tenant and id = v_ins returning revision into v_rev;
    return jsonb_build_object('inspectionId', v_ins, 'revision', v_rev, 'hidden', v_ev->'dropped');
  elsif v_type = 'submit' then
    select * into t from hse.form_templates where tenant_id = v_tenant and id = i.template_id;
    if t.status in ('retired', 'archived') and not private.inspection_finish_on_retired_allowed() then raise exception 'template_version_retired_or_missing' using errcode = 'SY001'; end if;
    v_ev := private.inspection_evaluate(v_def, i.answers, true);
    if jsonb_array_length(v_ev->'errors') > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = (v_ev->'errors')::text; end if;
    select coalesce(array_agg(x), '{}') into v_conf from jsonb_array_elements_text(coalesce(p_op->'confirmHiddenQuestionIds', '[]'::jsonb)) x;
    v_fq := private.sync_finding_questions(v_tenant, v_ins);
    for d in select * from jsonb_array_elements(v_ev->'dropped') loop
      if d->>'questionId' = any (v_fq) and not (d->>'questionId' = any (v_conf)) then
        v_block := v_block || private.form_err('finding_on_hidden_question', d->>'questionId');
      end if;
    end loop;
    if jsonb_array_length(v_block) > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = v_block::text; end if;
    update hse.inspections set answers = v_ev->'kept', status = 'submitted', current_stage = 'reviewer_1', submitted_at = now(), revision = revision + 1 where tenant_id = v_tenant and id = v_ins returning revision into v_rev;
    perform private.sync_save_evaluation(v_tenant, v_ins, v_rev, v_ev->'dropped',
      coalesce((select array_agg(x->>'questionId') from jsonb_array_elements(v_ev->'dropped') x where x->>'questionId' = any (v_fq)), '{}'), v_ev->'score');
    return jsonb_build_object('inspectionId', v_ins, 'revision', v_rev, 'dropped', v_ev->'dropped');
  end if;
  raise exception 'op_not_supported' using errcode = 'SY001';
end $f$;
revoke all on function private.sync_apply_op(jsonb) from public, anon, authenticated;
grant execute on function private.sync_apply_op(jsonb) to authenticated;
create or replace function api.inspection_sync(p_ops jsonb) returns jsonb
language plpgsql security invoker set search_path = '' as $f$
declare
  v_op jsonb; v_out jsonb := '[]'::jsonb; v_res jsonb; v_tenant uuid; v_cid uuid; v_ins uuid; v_hash text; v_prev hse.sync_operations;
  v_failed uuid[] := '{}'; v_reason text; v_detail text; v_type text;
begin
  if auth.uid() is null then raise exception 'not_authenticated' using errcode = '42501'; end if;
  if p_ops is null or jsonb_typeof(p_ops) <> 'array' then raise exception 'ops_not_an_array' using errcode = '22023'; end if;
  if jsonb_array_length(p_ops) > 200 then raise exception 'too_many_ops' using errcode = '22023'; end if;
  if octet_length(p_ops::text) > 1048576 then raise exception 'payload_too_large' using errcode = '22023'; end if;
  for v_op in select * from jsonb_array_elements(p_ops) loop
    begin
      v_tenant := (v_op->>'tenantId')::uuid; v_cid := (v_op->>'clientOpId')::uuid; v_ins := (v_op->>'inspectionId')::uuid; v_type := v_op->>'op';
    exception when others then
      v_out := v_out || jsonb_build_object('status', 'rejected', 'reason', 'validation_failed', 'errors', jsonb_build_array(private.form_err('op_malformed')));
      continue;
    end;
    if v_tenant is null or v_cid is null or v_ins is null or v_type not in ('start', 'answers', 'submit') then
      v_out := v_out || jsonb_build_object('clientOpId', v_cid, 'status', 'rejected', 'reason', case when v_type = 'attach_evidence' then 'op_not_supported' else 'validation_failed' end,
        'errors', jsonb_build_array(private.form_err('op_malformed')));
      continue;
    end if;
    v_hash := encode(sha256(convert_to(v_op::text, 'UTF8')), 'hex');
    select * into v_prev from hse.sync_operations where tenant_id = v_tenant and client_op_id = v_cid and user_id = auth.uid();
    if v_prev.client_op_id is not null then
      if v_prev.payload_hash <> v_hash then
        v_out := v_out || jsonb_build_object('clientOpId', v_cid, 'inspectionId', v_ins, 'status', 'rejected', 'reason', 'payload_mismatch');
      else
        if v_prev.result->>'status' = 'rejected' then v_failed := v_failed || v_ins; end if;
        v_out := v_out || (v_prev.result || jsonb_build_object('status', case when v_prev.result->>'status' = 'applied' then 'duplicate' else v_prev.result->>'status' end,
          'duplicate', true, 'originalStatus', v_prev.result->>'status'));
      end if;
      continue;
    end if;
    if exists (select 1 from hse.sync_operations where tenant_id = v_tenant and client_op_id = v_cid) then
      v_out := v_out || jsonb_build_object('clientOpId', v_cid, 'status', 'rejected', 'reason', 'payload_mismatch');
      continue;
    end if;
    if v_ins = any (v_failed) then
      v_out := v_out || jsonb_build_object('clientOpId', v_cid, 'inspectionId', v_ins, 'status', 'rejected', 'reason', 'previous_op_rejected');
      continue;
    end if;
    begin
      v_res := private.sync_apply_op(v_op) || jsonb_build_object('clientOpId', v_cid, 'status', 'applied');
    exception when others then
      get stacked diagnostics v_detail = pg_exception_detail;
      v_reason := case when sqlstate = 'SY001' then sqlerrm when sqlstate = '42501' then 'not_permitted' else 'validation_failed' end;
      v_res := jsonb_build_object('clientOpId', v_cid, 'inspectionId', v_ins, 'status', 'rejected', 'reason', v_reason);
      if sqlstate = 'SY001' and v_detail is not null and v_detail ~ '^\[' then v_res := v_res || jsonb_build_object('errors', v_detail::jsonb);
      elsif sqlstate <> 'SY001' then v_res := v_res || jsonb_build_object('errors', jsonb_build_array(private.form_err('op_failed', null, sqlstate))); end if;
      v_failed := v_failed || v_ins;
    end;
    if v_res->>'reason' is distinct from 'op_not_supported' then
      perform private.sync_log(v_tenant, v_cid, v_type, v_ins, v_hash, v_res);
    end if;
    v_out := v_out || v_res;
  end loop;
  return jsonb_build_object('results', v_out);
end $f$;
revoke all on function api.inspection_sync(jsonb) from public, anon;
grant execute on function api.inspection_sync(jsonb) to authenticated;
drop function if exists private.sync_apply_findings(uuid, uuid, jsonb, jsonb, text[], jsonb);
drop function if exists private.sync_log(uuid, uuid, text, uuid, text, jsonb, timestamptz, integer);
create or replace function private.sync_log(p_tenant uuid, p_op uuid, p_type text, p_inspection uuid, p_hash text, p_result jsonb) returns void
language plpgsql security definer set search_path = '' as $f$
begin
  if auth.uid() is null or private.current_membership_id(p_tenant) is null then return; end if;
  insert into hse.sync_operations(tenant_id, client_op_id, user_id, op_type, inspection_id, payload_hash, result, reason)
  values (p_tenant, p_op, auth.uid(), p_type, p_inspection, p_hash, p_result, p_result->>'reason');
end $f$;
revoke all on function private.sync_log(uuid, uuid, text, uuid, text, jsonb) from public, anon, authenticated;
grant execute on function private.sync_log(uuid, uuid, text, uuid, text, jsonb) to authenticated;
alter table hse.sync_operations drop constraint if exists sync_operations_op_type_check;
alter table hse.sync_operations add constraint sync_operations_op_type_check check (op_type in ('start', 'answers', 'submit'));
alter table hse.sync_operations drop column if exists device_now_at_send;
alter table hse.sync_operations drop column if exists device_clock_skew_seconds;
alter table hse.findings drop constraint if exists findings_photo_refs_check;
alter table hse.findings drop column if exists photo_refs;
-- END EMBEDDED 067 ROLLBACK
reset role;
-- BEGIN EMBEDDED 067
-- 067 (HSE M03 follow-up, "063b"): findings in sync, and deviceNowAtSend.
-- 1. api.inspection_sync gets a findings op: {clientOpId, op:"findings", tenantId, inspectionId, expectedRevision, findings:[{id (uuid made by the device),
--    questionId, title, description, priority (low, medium, high, critical), photoRefs (text, up to 10)}], removeFindingIds:[uuid], confirmHiddenQuestionIds:[text]}.
--    It upserts by id, removes open findings that have no action, checks every field, and moves the inspection revision by one (like the answers op).
--    A finding on a question that a rule hides (answered or not) needs that question in confirmHiddenQuestionIds. The submit op still checks answered
--    hidden questions only (unchanged, 061). Known gap: a rule change after the finding was saved can hide an unanswered question; submit does not recheck that.
--    photoRefs are text references only (device file names or ids). Real evidence links come with the evidence migration (M05).
-- 2. deviceNowAtSend (ISO time from the device clock, optional, on any op): removed from the op BEFORE the payload hash, so a retry of the same
--    clientOpId with a new value is the same payload (no payload_mismatch). It is stored in hse.sync_operations beside received_at, with the
--    clock difference in seconds. A bad or missing value is ignored. It never blocks an op.
-- hse.findings gets photo_refs. hse.sync_operations gets device_now_at_send, device_clock_skew_seconds and allows op_type findings.
-- Not changed: iam.roles, role_permissions, the guard, RLS. Roll back with supabase/rollbacks/202611250067_hse_sync_findings.rollback.sql
-- (the rollback deletes findings sync log rows and drops photo_refs: that data is lost).
-- After a rollback deviceNowAtSend is part of the hash again (a retry with a new value gets payload_mismatch, the old 061 conflict returns),
-- and a retried findings op may move the revision twice (the 061 sync has no findings op, so the op type is unsupported).

alter table hse.findings add column if not exists photo_refs text[] not null default '{}';
alter table hse.findings drop constraint if exists findings_photo_refs_check;
alter table hse.findings add constraint findings_photo_refs_check check (cardinality(photo_refs) <= 10);

alter table hse.sync_operations add column if not exists device_now_at_send timestamptz;
alter table hse.sync_operations add column if not exists device_clock_skew_seconds integer;
alter table hse.sync_operations drop constraint if exists sync_operations_op_type_check;
alter table hse.sync_operations add constraint sync_operations_op_type_check check (op_type in ('start', 'answers', 'findings', 'submit'));

drop function if exists private.sync_log(uuid, uuid, text, uuid, text, jsonb);
create or replace function private.sync_log(p_tenant uuid, p_op uuid, p_type text, p_inspection uuid, p_hash text, p_result jsonb, p_device timestamptz, p_skew integer) returns void
language plpgsql security definer set search_path = '' as $f$
begin
  if auth.uid() is null or private.current_membership_id(p_tenant) is null then return; end if;
  insert into hse.sync_operations(tenant_id, client_op_id, user_id, op_type, inspection_id, payload_hash, result, reason, device_now_at_send, device_clock_skew_seconds)
  values (p_tenant, p_op, auth.uid(), p_type, p_inspection, p_hash, p_result, p_result->>'reason', p_device, p_skew);
end $f$;
revoke all on function private.sync_log(uuid, uuid, text, uuid, text, jsonb, timestamptz, integer) from public, anon, authenticated;
grant execute on function private.sync_log(uuid, uuid, text, uuid, text, jsonb, timestamptz, integer) to authenticated;

-- Findings writer (definer, like sync_save_evaluation). Only the assigned inspector, only on a draft. Returns {errors, saved, removed}.
create or replace function private.sync_apply_findings(p_tenant uuid, p_inspection uuid, p_findings jsonb, p_remove jsonb, p_confirmed text[], p_def jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare
  v_me uuid := private.current_membership_id(p_tenant); i hse.inspections; f jsonb; v_errs jsonb := '[]'::jsonb; v_saved jsonb := '[]'::jsonb; v_removed jsonb := '[]'::jsonb;
  v_id uuid; v_q text; v_title text; v_desc text; v_pri text; v_photos text[]; v_n int; r text; v_hidden text[];
begin
  select * into i from hse.inspections where tenant_id = p_tenant and id = p_inspection;
  if auth.uid() is null or v_me is null or i.id is null or i.inspector_membership_id <> v_me or i.status <> 'draft' then
    raise exception 'evaluation_not_permitted' using errcode = '42501'; end if;
  if jsonb_typeof(p_findings) is distinct from 'array' then return jsonb_build_object('errors', jsonb_build_array(private.form_err('findings_not_an_array'))); end if;
  if jsonb_typeof(p_remove) is distinct from 'array' then return jsonb_build_object('errors', jsonb_build_array(private.form_err('remove_not_an_array'))); end if;
  if jsonb_array_length(p_findings) > 100 or jsonb_array_length(p_remove) > 100 then
    return jsonb_build_object('errors', jsonb_build_array(private.form_err('too_many_findings'))); end if;
  -- hidden state comes from the rules over the saved answers, so a hidden question with no answer is covered too
  select coalesce(array_agg(e.qid), '{}') into v_hidden from jsonb_each(private.form_visibility(p_def, i.answers)) e(qid, st) where (e.st->>'visible')::boolean is false;
  for f in select * from jsonb_array_elements(p_findings) loop
    if jsonb_typeof(f) is distinct from 'object' then v_errs := v_errs || private.form_err('finding_malformed'); continue; end if;
    begin v_id := (f->>'id')::uuid; exception when others then v_id := null; end;
    if v_id is null then v_errs := v_errs || private.form_err('finding_id_required'); continue; end if;
    v_q := nullif(f->>'questionId', '');
    v_title := btrim(coalesce(f->>'title', ''));
    v_desc := f->>'description';
    v_pri := coalesce(f->>'priority', 'medium');
    if jsonb_typeof(f->'title') is distinct from 'string' or private.form_reason_len(v_title) < 1 or char_length(v_title) > 200 then v_errs := v_errs || private.form_err('finding_title_invalid', v_q, v_id::text); end if;
    if v_desc is not null and (jsonb_typeof(f->'description') is distinct from 'string' or char_length(v_desc) > 4000) then v_errs := v_errs || private.form_err('finding_description_invalid', v_q, v_id::text); end if;
    if v_pri not in ('low', 'medium', 'high', 'critical') then v_errs := v_errs || private.form_err('finding_priority_invalid', v_q, v_id::text); end if;
    if v_q is not null and not exists (select 1 from jsonb_array_elements(p_def->'questions') q where q->>'id' = v_q) then
      v_errs := v_errs || private.form_err('finding_unknown_question', v_q, v_id::text); end if;
    if v_q is not null and v_q = any (v_hidden) and not (v_q = any (p_confirmed)) then v_errs := v_errs || private.form_err('finding_on_hidden_question', v_q, v_id::text); end if;
    v_photos := '{}';
    if f->'photoRefs' is not null and f->'photoRefs' <> 'null'::jsonb then
      if jsonb_typeof(f->'photoRefs') is distinct from 'array' or jsonb_array_length(f->'photoRefs') > 10
         or exists (select 1 from jsonb_array_elements(f->'photoRefs') p where jsonb_typeof(p) <> 'string' or char_length(p #>> '{}') not between 1 and 200) then
        v_errs := v_errs || private.form_err('finding_photo_refs_invalid', v_q, v_id::text);
      else select coalesce(array_agg(p #>> '{}'), '{}') into v_photos from jsonb_array_elements(f->'photoRefs') p; end if;
    end if;
    if jsonb_array_length(v_errs) > 0 and exists (select 1 from jsonb_array_elements(v_errs) e where e->>'detail' = v_id::text) then continue; end if;
    insert into hse.findings(id, tenant_id, site_id, inspection_id, question_id, title, description, priority, created_by, photo_refs)
    values (v_id, p_tenant, i.site_id, p_inspection, v_q, v_title, v_desc, v_pri, auth.uid(), v_photos)
    on conflict (id) do update set question_id = excluded.question_id, title = excluded.title, description = excluded.description,
      priority = excluded.priority, photo_refs = excluded.photo_refs, updated_at = now()
      where hse.findings.tenant_id = p_tenant and hse.findings.inspection_id = p_inspection and hse.findings.status = 'open' and hse.findings.created_by = auth.uid();
    get diagnostics v_n = row_count;
    if v_n <> 1 then v_errs := v_errs || private.form_err('finding_id_conflict', v_q, v_id::text); else v_saved := v_saved || to_jsonb(v_id); end if;
  end loop;
  for r in select x from jsonb_array_elements_text(p_remove) x loop
    begin v_id := r::uuid; exception when others then v_errs := v_errs || private.form_err('finding_id_required'); continue; end;
    delete from hse.findings f2 where f2.id = v_id and f2.tenant_id = p_tenant and f2.inspection_id = p_inspection and f2.status = 'open' and f2.created_by = auth.uid()
      and not exists (select 1 from hse.corrective_actions ca where ca.tenant_id = p_tenant and ca.finding_id = f2.id);
    get diagnostics v_n = row_count;
    if v_n <> 1 then v_errs := v_errs || private.form_err('finding_not_removable', null, v_id::text); else v_removed := v_removed || to_jsonb(v_id); end if;
  end loop;
  return jsonb_build_object('errors', v_errs, 'saved', v_saved, 'removed', v_removed);
end $f$;
revoke all on function private.sync_apply_findings(uuid, uuid, jsonb, jsonb, text[], jsonb) from public, anon, authenticated;
grant execute on function private.sync_apply_findings(uuid, uuid, jsonb, jsonb, text[], jsonb) to authenticated;

create or replace function private.sync_apply_op(p_op jsonb) returns jsonb
language plpgsql security invoker set search_path = '' as $f$
declare
  v_tenant uuid := (p_op->>'tenantId')::uuid; v_type text := p_op->>'op'; v_ins uuid := (p_op->>'inspectionId')::uuid;
  i hse.inspections; t hse.form_templates; v hse.form_versions; v_def jsonb; v_ev jsonb; v_merged jsonb; v_a jsonb;
  v_conf text[]; v_fq text[]; v_block jsonb := '[]'::jsonb; d jsonb; v_rev int; v_me uuid;
begin
  v_me := private.current_membership_id(v_tenant);
  if v_me is null then raise exception 'assignment_revoked' using errcode = 'SY001'; end if;
  if v_type = 'start' then
    if exists (select 1 from hse.inspections where tenant_id = v_tenant and id = v_ins) then
      raise exception 'inspection_already_exists' using errcode = 'SY001'; end if;
    if not private.can_access_hse(v_tenant, 'hse.inspections.create', (p_op->>'siteId')::uuid, true) then
      raise exception 'site_access_lost' using errcode = 'SY001'; end if;
    select * into t from hse.form_templates where tenant_id = v_tenant and id = (p_op->>'templateId')::uuid;
    if t.id is null or t.status <> 'published' then raise exception 'template_version_retired_or_missing' using errcode = 'SY001'; end if;
    select * into v from hse.form_versions where tenant_id = v_tenant and template_id = t.id order by version desc limit 1;
    if v.id is null then raise exception 'template_version_retired_or_missing' using errcode = 'SY001'; end if;
    insert into hse.inspections(id, tenant_id, site_id, template_id, form_version_id, title, inspector_membership_id)
    values (v_ins, v_tenant, (p_op->>'siteId')::uuid, t.id, v.id, coalesce(nullif(btrim(p_op->>'title'), ''), t.title->>'en', 'Inspection'), v_me);
    return jsonb_build_object('inspectionId', v_ins, 'revision', 1, 'formVersionId', v.id, 'version', v.version);
  end if;
  -- the row is locked until the op ends, so two devices cannot overwrite each other (expectedRevision is then checked on the locked row)
  select * into i from hse.inspections where tenant_id = v_tenant and id = v_ins for update;
  if i.id is null then raise exception 'assignment_revoked' using errcode = 'SY001'; end if;
  -- only the assigned inspector uses sync; a tenant manager does not (decision pending Mohamed)
  if i.inspector_membership_id <> v_me then raise exception 'assignment_revoked' using errcode = 'SY001'; end if;
  if not private.can_access_hse(v_tenant, 'hse.inspections.create', i.site_id, true) then raise exception 'site_access_lost' using errcode = 'SY001'; end if;
  if i.status <> 'draft' then
    raise exception '%', case when i.status = 'returned' then 'inspection_returned' else 'inspection_already_submitted' end using errcode = 'SY001'; end if;
  if jsonb_typeof(p_op->'expectedRevision') is distinct from 'number' then
    raise exception 'validation_failed' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('expected_revision_required'))::text; end if;
  if (p_op->>'expectedRevision')::int <> i.revision then raise exception 'revision_conflict' using errcode = 'SY001'; end if;
  select * into v from hse.form_versions where tenant_id = v_tenant and template_id = i.template_id and id = i.form_version_id;
  v_def := v.snapshot->'definition';
  if v_type = 'answers' then
    if jsonb_typeof(p_op->'answers') is distinct from 'array' then raise exception 'validation_failed' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('answers_not_an_array'))::text; end if;
    if jsonb_array_length(p_op->'answers') > 500 then raise exception 'validation_failed' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('too_many_answers'))::text; end if;
    select coalesce(jsonb_agg(m), '[]'::jsonb) into v_merged from (
      select o as m from jsonb_array_elements(i.answers) o where not exists (select 1 from jsonb_array_elements(p_op->'answers') n where n->>'questionId' = o->>'questionId')
      union all select n from jsonb_array_elements(p_op->'answers') n where jsonb_typeof(n) = 'object' and n->'value' is not null and n->'value' <> 'null'::jsonb) s;
    v_ev := private.inspection_evaluate(v_def, v_merged, false);
    if jsonb_array_length(v_ev->'errors') > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = (v_ev->'errors')::text; end if;
    update hse.inspections set answers = v_merged, revision = revision + 1 where tenant_id = v_tenant and id = v_ins returning revision into v_rev;
    return jsonb_build_object('inspectionId', v_ins, 'revision', v_rev, 'hidden', v_ev->'dropped');
  elsif v_type = 'findings' then
    -- findings: upsert by client id (a uuid the device made), remove open findings, one revision step. Validated and written by the definer helper.
    select coalesce(array_agg(x), '{}') into v_conf from jsonb_array_elements_text(case when jsonb_typeof(p_op->'confirmHiddenQuestionIds') = 'array' then p_op->'confirmHiddenQuestionIds' else '[]'::jsonb end) x;
    v_block := private.sync_apply_findings(v_tenant, v_ins, coalesce(p_op->'findings', '[]'::jsonb), coalesce(p_op->'removeFindingIds', '[]'::jsonb), v_conf, v_def);
    if jsonb_array_length(v_block->'errors') > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = (v_block->'errors')::text; end if;
    update hse.inspections set revision = revision + 1 where tenant_id = v_tenant and id = v_ins returning revision into v_rev;
    return jsonb_build_object('inspectionId', v_ins, 'revision', v_rev, 'findingIds', v_block->'saved', 'removedFindingIds', v_block->'removed');
  elsif v_type = 'submit' then
    select * into t from hse.form_templates where tenant_id = v_tenant and id = i.template_id;
    if t.status in ('retired', 'archived') and not private.inspection_finish_on_retired_allowed() then raise exception 'template_version_retired_or_missing' using errcode = 'SY001'; end if;
    v_ev := private.inspection_evaluate(v_def, i.answers, true);
    if jsonb_array_length(v_ev->'errors') > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = (v_ev->'errors')::text; end if;
    select coalesce(array_agg(x), '{}') into v_conf from jsonb_array_elements_text(coalesce(p_op->'confirmHiddenQuestionIds', '[]'::jsonb)) x;
    v_fq := private.sync_finding_questions(v_tenant, v_ins);
    for d in select * from jsonb_array_elements(v_ev->'dropped') loop
      if d->>'questionId' = any (v_fq) and not (d->>'questionId' = any (v_conf)) then
        v_block := v_block || private.form_err('finding_on_hidden_question', d->>'questionId');
      end if;
    end loop;
    if jsonb_array_length(v_block) > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = v_block::text; end if;
    update hse.inspections set answers = v_ev->'kept', status = 'submitted', current_stage = 'reviewer_1', submitted_at = now(), revision = revision + 1 where tenant_id = v_tenant and id = v_ins returning revision into v_rev;
    perform private.sync_save_evaluation(v_tenant, v_ins, v_rev, v_ev->'dropped',
      coalesce((select array_agg(x->>'questionId') from jsonb_array_elements(v_ev->'dropped') x where x->>'questionId' = any (v_fq)), '{}'), v_ev->'score');
    return jsonb_build_object('inspectionId', v_ins, 'revision', v_rev, 'dropped', v_ev->'dropped');
  end if;
  raise exception 'op_not_supported' using errcode = 'SY001';
end $f$;
revoke all on function private.sync_apply_op(jsonb) from public, anon, authenticated;
grant execute on function private.sync_apply_op(jsonb) to authenticated;

create or replace function api.inspection_sync(p_ops jsonb) returns jsonb
language plpgsql security invoker set search_path = '' as $f$
declare
  v_op jsonb; v_out jsonb := '[]'::jsonb; v_res jsonb; v_tenant uuid; v_cid uuid; v_ins uuid; v_hash text; v_prev hse.sync_operations;
  v_failed uuid[] := '{}'; v_reason text; v_detail text; v_type text; v_dev text; v_dev_ts timestamptz; v_skew int;
begin
  if auth.uid() is null then raise exception 'not_authenticated' using errcode = '42501'; end if;
  if p_ops is null or jsonb_typeof(p_ops) <> 'array' then raise exception 'ops_not_an_array' using errcode = '22023'; end if;
  if jsonb_array_length(p_ops) > 200 then raise exception 'too_many_ops' using errcode = '22023'; end if;
  if octet_length(p_ops::text) > 1048576 then raise exception 'payload_too_large' using errcode = '22023'; end if;
  for v_op in select * from jsonb_array_elements(p_ops) loop
    -- deviceNowAtSend changes on every send, so it is taken out before the payload hash and stored beside the server receive time (a note, never a block)
    v_dev := v_op->>'deviceNowAtSend'; v_op := v_op - 'deviceNowAtSend'; v_dev_ts := null; v_skew := null;
    if v_dev is not null and length(v_dev) between 10 and 40 then
      begin v_dev_ts := v_dev::timestamptz; v_skew := round(extract(epoch from (now() - v_dev_ts)))::int;
      exception when others then v_dev_ts := null; v_skew := null; end;
    end if;
    begin
      v_tenant := (v_op->>'tenantId')::uuid; v_cid := (v_op->>'clientOpId')::uuid; v_ins := (v_op->>'inspectionId')::uuid; v_type := v_op->>'op';
    exception when others then
      v_out := v_out || jsonb_build_object('status', 'rejected', 'reason', 'validation_failed', 'errors', jsonb_build_array(private.form_err('op_malformed')));
      continue;
    end;
    if v_tenant is null or v_cid is null or v_ins is null or v_type not in ('start', 'answers', 'findings', 'submit') then
      v_out := v_out || jsonb_build_object('clientOpId', v_cid, 'status', 'rejected', 'reason', case when v_type = 'attach_evidence' then 'op_not_supported' else 'validation_failed' end,
        'errors', jsonb_build_array(private.form_err('op_malformed')));
      continue;
    end if;
    v_hash := encode(sha256(convert_to(v_op::text, 'UTF8')), 'hex');
    select * into v_prev from hse.sync_operations where tenant_id = v_tenant and client_op_id = v_cid and user_id = auth.uid();
    if v_prev.client_op_id is not null then
      if v_prev.payload_hash <> v_hash then
        v_out := v_out || jsonb_build_object('clientOpId', v_cid, 'inspectionId', v_ins, 'status', 'rejected', 'reason', 'payload_mismatch');
      else
        if v_prev.result->>'status' = 'rejected' then v_failed := v_failed || v_ins; end if;
        v_out := v_out || (v_prev.result || jsonb_build_object('status', case when v_prev.result->>'status' = 'applied' then 'duplicate' else v_prev.result->>'status' end,
          'duplicate', true, 'originalStatus', v_prev.result->>'status'));
      end if;
      continue;
    end if;
    if exists (select 1 from hse.sync_operations where tenant_id = v_tenant and client_op_id = v_cid) then
      v_out := v_out || jsonb_build_object('clientOpId', v_cid, 'status', 'rejected', 'reason', 'payload_mismatch');
      continue;
    end if;
    if v_ins = any (v_failed) then
      v_out := v_out || jsonb_build_object('clientOpId', v_cid, 'inspectionId', v_ins, 'status', 'rejected', 'reason', 'previous_op_rejected');
      continue;
    end if;
    begin
      v_res := private.sync_apply_op(v_op) || jsonb_build_object('clientOpId', v_cid, 'status', 'applied');
    exception when others then
      get stacked diagnostics v_detail = pg_exception_detail;
      v_reason := case when sqlstate = 'SY001' then sqlerrm when sqlstate = '42501' then 'not_permitted' else 'validation_failed' end;
      v_res := jsonb_build_object('clientOpId', v_cid, 'inspectionId', v_ins, 'status', 'rejected', 'reason', v_reason);
      if sqlstate = 'SY001' and v_detail is not null and v_detail ~ '^\[' then v_res := v_res || jsonb_build_object('errors', v_detail::jsonb);
      elsif sqlstate <> 'SY001' then v_res := v_res || jsonb_build_object('errors', jsonb_build_array(private.form_err('op_failed', null, sqlstate))); end if;
      v_failed := v_failed || v_ins;
    end;
    if v_res->>'reason' is distinct from 'op_not_supported' then
      perform private.sync_log(v_tenant, v_cid, v_type, v_ins, v_hash, v_res, v_dev_ts, v_skew);
    end if;
    v_out := v_out || v_res;
  end loop;
  return jsonb_build_object('results', v_out);
end $f$;
revoke all on function api.inspection_sync(jsonb) from public, anon;
grant execute on function api.inspection_sync(jsonb) to authenticated;
-- END EMBEDDED 067
reset role;
insert into core.sites(id,tenant_id,name,code) values ('e3000000-0000-0000-0000-0000000000a1','e1000000-0000-0000-0000-00000000000a','Site A','SA1');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t64.t3', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"T3","ar":"س"}','Safety',extensions.d62_3())::text, true);
select api.form_submit_for_approval(current_setting('t64.t3')::uuid,1,'first version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_approve_publish(current_setting('t64.t3')::uuid,1);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t64.t0', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"T0","ar":"س"}','Safety',extensions.d62_0())::text, true);
select api.form_submit_for_approval(current_setting('t64.t0')::uuid,1,'first version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_approve_publish(current_setting('t64.t0')::uuid,1);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000101", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "templateId": "$j$||(current_setting('t64.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000102", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000103", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 2, "findings": [{"id": "e6000000-0000-0000-0000-000000000001", "questionId": "q3", "title": "Wet floor", "description": "near door", "priority": "critical", "photoRefs": ["a.jpg"]}]}]$j$)::jsonb)->'results'->0->>'status')), 'applied', 'FN1 the findings op is applied for the inspector');
select extensions.is(((select priority||'/'||question_id||'/'||photo_refs[1]||'/'||created_by::text from hse.findings where id='e6000000-0000-0000-0000-000000000001')), 'critical/q3/a.jpg/e0000000-0000-0000-0000-000000000005', 'FN2 the finding is stored with severity, question, photo reference and creator');
select extensions.is(((select revision from hse.inspections where id='e4000000-0000-0000-0000-000000000050')), 3, 'FN3 the inspection revision moved by one (start, answers, findings)');
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000104", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 3, "findings": [{"id": "e6000000-0000-0000-0000-000000000001", "questionId": "q3", "title": "Wet floor, fixed note", "description": "near door", "priority": "high", "photoRefs": ["a.jpg"]}]}]$j$)::jsonb)->'results'->0->>'status')), 'applied', 'FN4 the same id again is an update');
select extensions.is(((select count(*)::int||'/'||min(title) from hse.findings where inspection_id='e4000000-0000-0000-0000-000000000050')), '1/Wet floor, fixed note', 'FN5 still one finding, with the new title');
select extensions.is((((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000105", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 4, "findings": [{"id": "e6000000-0000-0000-0000-000000000002", "questionId": "q3", "title": "Wet floor", "description": "near door", "priority": "urgent", "photoRefs": ["a.jpg"]}]}]$j$)::jsonb)->'results'->0->'errors')::text like '%finding_priority_invalid%')), true, 'FN6 an unknown severity is refused');
select extensions.is((((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000106", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 4, "findings": [{"id": "e6000000-0000-0000-0000-000000000002", "questionId": "q3", "title": "   ", "description": "near door", "priority": "high", "photoRefs": ["a.jpg"]}]}]$j$)::jsonb)->'results'->0->'errors')::text like '%finding_title_invalid%')), true, 'FN7 a blank title is refused');
select extensions.is((((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000107", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 4, "findings": [{"id": "e6000000-0000-0000-0000-000000000002", "questionId": "nope", "title": "Wet floor", "description": "near door", "priority": "high", "photoRefs": ["a.jpg"]}]}]$j$)::jsonb)->'results'->0->'errors')::text like '%finding_unknown_question%')), true, 'FN8 an unknown question is refused');
select extensions.is((((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000108", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 4, "findings": [{"id": "e6000000-0000-0000-0000-000000000002", "questionId": "q3", "title": "Wet floor", "description": "near door", "priority": "high", "photoRefs": ["p0.jpg", "p1.jpg", "p2.jpg", "p3.jpg", "p4.jpg", "p5.jpg", "p6.jpg", "p7.jpg", "p8.jpg", "p9.jpg", "p10.jpg"]}]}]$j$)::jsonb)->'results'->0->'errors')::text like '%finding_photo_refs_invalid%')), true, 'FN9 more than 10 photo references are refused');
select extensions.is((((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000109", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 4, "findings": [{"id": null, "questionId": "q3", "title": "Wet floor", "description": "near door", "priority": "high", "photoRefs": ["a.jpg"]}]}]$j$)::jsonb)->'results'->0->'errors')::text like '%finding_id_required%')), true, 'FN10 a finding without an id is refused');
select extensions.is(((select count(*)::int from hse.findings where inspection_id='e4000000-0000-0000-0000-000000000050')), 1, 'FN11 refused findings wrote nothing');
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000110", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 4, "answers": [{"questionId": "q3", "value": 9}]}]$j$)::jsonb);
select extensions.is((((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000111", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 5, "findings": [{"id": "e6000000-0000-0000-0000-000000000003", "questionId": "q8", "title": "Wet floor", "description": "near door", "priority": "high", "photoRefs": ["a.jpg"]}]}]$j$)::jsonb)->'results'->0->'errors')::text like '%finding_on_hidden_question%')), true, 'FN12 a finding on a question hidden by a rule needs confirmation');
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000112", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 5, "findings": [{"id": "e6000000-0000-0000-0000-000000000003", "questionId": "q8", "title": "Wet floor", "description": "near door", "priority": "high", "photoRefs": ["a.jpg"]}], "confirmHiddenQuestionIds": ["q8"]}]$j$)::jsonb)->'results'->0->>'status')), 'applied', 'FN13 with confirmHiddenQuestionIds it is accepted');
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000113", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 6, "answers": [{"questionId": "q3", "value": 5}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000114", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000051", "templateId": "$j$||(current_setting('t64.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000115", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000051", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
select extensions.is((((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000116", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000051", "expectedRevision": 2, "findings": [{"id": "e6000000-0000-0000-0000-000000000001", "questionId": "q3", "title": "Wet floor", "description": "near door", "priority": "high", "photoRefs": ["a.jpg"]}]}]$j$)::jsonb)->'results'->0->'errors')::text like '%finding_id_conflict%')), true, 'FN14 an id that belongs to another inspection is refused, same message as any taken id');
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000117", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 7, "removeFindingIds": ["e6000000-0000-0000-0000-000000000003"]}]$j$)::jsonb)->'results'->0->>'status')), 'applied', 'FN15 an open finding can be removed');
select extensions.is(((select count(*)::int from hse.findings where id='e6000000-0000-0000-0000-000000000003')), 0, 'FN16 it is gone');
select extensions.is((((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000118", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 8, "removeFindingIds": ["e6000000-0000-0000-0000-000000000077"]}]$j$)::jsonb)->'results'->0->'errors')::text like '%finding_not_removable%')), true, 'FN17 removing an unknown id is refused');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
insert into hse.findings(id,tenant_id,site_id,inspection_id,title,created_by,status) values ('e6000000-0000-0000-0000-000000000008','e1000000-0000-0000-0000-00000000000a','e3000000-0000-0000-0000-0000000000a1','e4000000-0000-0000-0000-000000000050','Done','e0000000-0000-0000-0000-000000000005','resolved');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000119", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 8, "removeFindingIds": ["e6000000-0000-0000-0000-000000000008"]}]$j$)::jsonb)->'results'->0->'errors')::text like '%finding_not_removable%')), true, 'FN22 a resolved finding cannot be removed by sync');
select extensions.is((((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000120", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 8, "findings": [{"id": "e6000000-0000-0000-0000-000000000008", "questionId": "q3", "title": "edit", "description": "near door", "priority": "high", "photoRefs": ["a.jpg"]}]}]$j$)::jsonb)->'results'->0->'errors')::text like '%finding_id_conflict%')), true, 'FN23 a resolved finding cannot be edited by sync');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000121", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 8, "findings": [{"id": "e6000000-0000-0000-0000-000000000004", "questionId": "q3", "title": "Wet floor", "description": "near door", "priority": "high", "photoRefs": ["a.jpg"]}]}]$j$)::jsonb)->'results'->0->>'reason')), 'assignment_revoked', 'FN18 a manager who is not the inspector cannot use the findings op');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000122", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 8}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000123", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000050", "expectedRevision": 9, "findings": [{"id": "e6000000-0000-0000-0000-000000000005", "questionId": "q3", "title": "Wet floor", "description": "near door", "priority": "high", "photoRefs": ["a.jpg"]}]}]$j$)::jsonb)->'results'->0->>'reason')), 'inspection_already_submitted', 'FN19 no findings op after submit');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||current_stage from hse.inspections where id='e4000000-0000-0000-0000-000000000050')), 'submitted/reviewer_1', 'FN20 the critical finding on a 3 stage chain: normal entry, stages not skipped');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000124", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000052", "templateId": "$j$||(current_setting('t64.t0'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000125", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000052", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000126", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000052", "expectedRevision": 2, "findings": [{"id": "e6000000-0000-0000-0000-000000000009", "questionId": "q3", "title": "Wet floor", "description": "near door", "priority": "critical", "photoRefs": ["a.jpg"]}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000127", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000052", "expectedRevision": 3}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||current_stage from hse.inspections where id='e4000000-0000-0000-0000-000000000052')), 'submitted/final_reviewer', 'FN21 a critical finding made through sync forces the final reviewer on a 0 stage template');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000128", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000054", "templateId": "$j$||(current_setting('t64.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000129", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000054", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "yes"}, {"questionId": "q3", "value": 5}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is((((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000130", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000054", "expectedRevision": 2, "findings": [{"id": "e6000000-0000-0000-0000-000000000010", "questionId": "q2", "title": "Wet floor", "description": "near door", "priority": "high", "photoRefs": ["a.jpg"]}]}]$j$)::jsonb)->'results'->0->'errors')::text like '%finding_on_hidden_question%')), true, 'FN24 a finding on a hidden question that has no answer needs confirmation');
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000131", "op": "findings", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000054", "expectedRevision": 2, "findings": [{"id": "e6000000-0000-0000-0000-000000000010", "questionId": "q2", "title": "Wet floor", "description": "near door", "priority": "high", "photoRefs": ["a.jpg"]}], "confirmHiddenQuestionIds": ["q2"]}]$j$)::jsonb)->'results'->0->>'status')), 'applied', 'FN25 with confirmHiddenQuestionIds it is accepted');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000004',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000132", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000060", "templateId": "$j$||(current_setting('t64.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "E"}]$j$)::jsonb)->'results'->0->>'reason')), 'site_access_lost', 'RL1 an employee without an inspector role cannot start an inspection by sync, so the findings op is out of reach');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000133", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000053", "templateId": "$j$||(current_setting('t64.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000134", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000053", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000135", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000053", "expectedRevision": 2, "answers": [{"questionId": "q3", "value": 4}], "deviceNowAtSend": "2026-11-28T00:00:00Z"}]$j$)::jsonb)->'results'->0->>'status')), 'applied', 'DV1 an op with deviceNowAtSend is applied');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select (device_now_at_send is not null)::text||'/'||(device_clock_skew_seconds is not null)::text from hse.sync_operations where client_op_id='e5000000-0000-0000-0000-000000000135')), 'true/true', 'DV2 the device time and the clock difference are stored');
select extensions.is(((select to_char(device_now_at_send at time zone 'UTC','YYYY-MM-DD"T"HH24:MI:SS') from hse.sync_operations where client_op_id='e5000000-0000-0000-0000-000000000135')), '2026-11-28T00:00:00', 'DV3 the stored time is the device time');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000135", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000053", "expectedRevision": 2, "answers": [{"questionId": "q3", "value": 4}], "deviceNowAtSend": "2026-11-28T00:07:31Z"}]$j$)::jsonb)->'results'->0->>'status')), 'duplicate', 'DV4 a retry of the same clientOpId with another deviceNowAtSend is a duplicate, not payload_mismatch');
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000135", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000053", "expectedRevision": 2, "answers": [{"questionId": "q3", "value": 4}]}]$j$)::jsonb)->'results'->0->>'status')), 'duplicate', 'DV5 a retry without the field is also a duplicate');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select to_char(device_now_at_send at time zone 'UTC','HH24:MI:SS') from hse.sync_operations where client_op_id='e5000000-0000-0000-0000-000000000135')), '00:00:00', 'DV6 the first stored device time stays');
select extensions.is(((select count(*)::int from hse.sync_operations where client_op_id='e5000000-0000-0000-0000-000000000135')), 1, 'DV7 one log row for the operation');
select extensions.is(((select payload_hash = encode(sha256(convert_to((($j${"clientOpId": "e5000000-0000-0000-0000-000000000135", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000053", "expectedRevision": 2, "answers": [{"questionId": "q3", "value": 4}], "deviceNowAtSend": "2026-11-28T00:00:00Z"}$j$::jsonb) - 'deviceNowAtSend')::text,'UTF8')),'hex') from hse.sync_operations where client_op_id='e5000000-0000-0000-0000-000000000135')), true, 'DV8 the stored hash is the hash of the op without deviceNowAtSend');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000135", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000053", "expectedRevision": 2, "answers": [{"questionId": "q3", "value": 2}], "deviceNowAtSend": "2026-11-28T00:00:00Z"}]$j$)::jsonb)->'results'->0->>'reason')), 'payload_mismatch', 'DV9 negative control: a different payload with the same clientOpId is still payload_mismatch');
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000136", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000053", "expectedRevision": 3, "answers": [{"questionId": "q3", "value": 3}], "deviceNowAtSend": "not a time"}]$j$)::jsonb)->'results'->0->>'status')), 'applied', 'DV10 a bad deviceNowAtSend never blocks the op');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select (device_now_at_send is null and device_clock_skew_seconds is null)::text from hse.sync_operations where client_op_id='e5000000-0000-0000-0000-000000000136')), 'true', 'DV11 a bad value is stored as null');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000137", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000053", "expectedRevision": 4, "answers": [{"questionId": "q3", "value": 3}], "deviceNowAtSend": 12345}]$j$)::jsonb)->'results'->0->>'status')), 'applied', 'DV12 a non text deviceNowAtSend never blocks the op');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
-- BEGIN EMBEDDED 067 ROLLBACK
-- Rollback of 067. Restores the 061 sync functions. Findings sync log rows are deleted and photo_refs is dropped (that data is lost).
-- After this rollback deviceNowAtSend is hashed again with the op (a retry with a new value gets payload_mismatch, the old conflict returns),
-- and a findings op that was retried around the rollback may have moved the revision twice.
delete from hse.sync_operations where op_type = 'findings';
create or replace function private.sync_apply_op(p_op jsonb) returns jsonb
language plpgsql security invoker set search_path = '' as $f$
declare
  v_tenant uuid := (p_op->>'tenantId')::uuid; v_type text := p_op->>'op'; v_ins uuid := (p_op->>'inspectionId')::uuid;
  i hse.inspections; t hse.form_templates; v hse.form_versions; v_def jsonb; v_ev jsonb; v_merged jsonb; v_a jsonb;
  v_conf text[]; v_fq text[]; v_block jsonb := '[]'::jsonb; d jsonb; v_rev int; v_me uuid;
begin
  v_me := private.current_membership_id(v_tenant);
  if v_me is null then raise exception 'assignment_revoked' using errcode = 'SY001'; end if;
  if v_type = 'start' then
    if exists (select 1 from hse.inspections where tenant_id = v_tenant and id = v_ins) then
      raise exception 'inspection_already_exists' using errcode = 'SY001'; end if;
    if not private.can_access_hse(v_tenant, 'hse.inspections.create', (p_op->>'siteId')::uuid, true) then
      raise exception 'site_access_lost' using errcode = 'SY001'; end if;
    select * into t from hse.form_templates where tenant_id = v_tenant and id = (p_op->>'templateId')::uuid;
    if t.id is null or t.status <> 'published' then raise exception 'template_version_retired_or_missing' using errcode = 'SY001'; end if;
    select * into v from hse.form_versions where tenant_id = v_tenant and template_id = t.id order by version desc limit 1;
    if v.id is null then raise exception 'template_version_retired_or_missing' using errcode = 'SY001'; end if;
    insert into hse.inspections(id, tenant_id, site_id, template_id, form_version_id, title, inspector_membership_id)
    values (v_ins, v_tenant, (p_op->>'siteId')::uuid, t.id, v.id, coalesce(nullif(btrim(p_op->>'title'), ''), t.title->>'en', 'Inspection'), v_me);
    return jsonb_build_object('inspectionId', v_ins, 'revision', 1, 'formVersionId', v.id, 'version', v.version);
  end if;
  -- the row is locked until the op ends, so two devices cannot overwrite each other (expectedRevision is then checked on the locked row)
  select * into i from hse.inspections where tenant_id = v_tenant and id = v_ins for update;
  if i.id is null then raise exception 'assignment_revoked' using errcode = 'SY001'; end if;
  -- only the assigned inspector uses sync; a tenant manager does not (decision pending Mohamed)
  if i.inspector_membership_id <> v_me then raise exception 'assignment_revoked' using errcode = 'SY001'; end if;
  if not private.can_access_hse(v_tenant, 'hse.inspections.create', i.site_id, true) then raise exception 'site_access_lost' using errcode = 'SY001'; end if;
  if i.status <> 'draft' then
    raise exception '%', case when i.status = 'returned' then 'inspection_returned' else 'inspection_already_submitted' end using errcode = 'SY001'; end if;
  if jsonb_typeof(p_op->'expectedRevision') is distinct from 'number' then
    raise exception 'validation_failed' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('expected_revision_required'))::text; end if;
  if (p_op->>'expectedRevision')::int <> i.revision then raise exception 'revision_conflict' using errcode = 'SY001'; end if;
  select * into v from hse.form_versions where tenant_id = v_tenant and template_id = i.template_id and id = i.form_version_id;
  v_def := v.snapshot->'definition';
  if v_type = 'answers' then
    if jsonb_typeof(p_op->'answers') is distinct from 'array' then raise exception 'validation_failed' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('answers_not_an_array'))::text; end if;
    if jsonb_array_length(p_op->'answers') > 500 then raise exception 'validation_failed' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('too_many_answers'))::text; end if;
    select coalesce(jsonb_agg(m), '[]'::jsonb) into v_merged from (
      select o as m from jsonb_array_elements(i.answers) o where not exists (select 1 from jsonb_array_elements(p_op->'answers') n where n->>'questionId' = o->>'questionId')
      union all select n from jsonb_array_elements(p_op->'answers') n where jsonb_typeof(n) = 'object' and n->'value' is not null and n->'value' <> 'null'::jsonb) s;
    v_ev := private.inspection_evaluate(v_def, v_merged, false);
    if jsonb_array_length(v_ev->'errors') > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = (v_ev->'errors')::text; end if;
    update hse.inspections set answers = v_merged, revision = revision + 1 where tenant_id = v_tenant and id = v_ins returning revision into v_rev;
    return jsonb_build_object('inspectionId', v_ins, 'revision', v_rev, 'hidden', v_ev->'dropped');
  elsif v_type = 'submit' then
    select * into t from hse.form_templates where tenant_id = v_tenant and id = i.template_id;
    if t.status in ('retired', 'archived') and not private.inspection_finish_on_retired_allowed() then raise exception 'template_version_retired_or_missing' using errcode = 'SY001'; end if;
    v_ev := private.inspection_evaluate(v_def, i.answers, true);
    if jsonb_array_length(v_ev->'errors') > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = (v_ev->'errors')::text; end if;
    select coalesce(array_agg(x), '{}') into v_conf from jsonb_array_elements_text(coalesce(p_op->'confirmHiddenQuestionIds', '[]'::jsonb)) x;
    v_fq := private.sync_finding_questions(v_tenant, v_ins);
    for d in select * from jsonb_array_elements(v_ev->'dropped') loop
      if d->>'questionId' = any (v_fq) and not (d->>'questionId' = any (v_conf)) then
        v_block := v_block || private.form_err('finding_on_hidden_question', d->>'questionId');
      end if;
    end loop;
    if jsonb_array_length(v_block) > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = v_block::text; end if;
    update hse.inspections set answers = v_ev->'kept', status = 'submitted', current_stage = 'reviewer_1', submitted_at = now(), revision = revision + 1 where tenant_id = v_tenant and id = v_ins returning revision into v_rev;
    perform private.sync_save_evaluation(v_tenant, v_ins, v_rev, v_ev->'dropped',
      coalesce((select array_agg(x->>'questionId') from jsonb_array_elements(v_ev->'dropped') x where x->>'questionId' = any (v_fq)), '{}'), v_ev->'score');
    return jsonb_build_object('inspectionId', v_ins, 'revision', v_rev, 'dropped', v_ev->'dropped');
  end if;
  raise exception 'op_not_supported' using errcode = 'SY001';
end $f$;
revoke all on function private.sync_apply_op(jsonb) from public, anon, authenticated;
grant execute on function private.sync_apply_op(jsonb) to authenticated;
create or replace function api.inspection_sync(p_ops jsonb) returns jsonb
language plpgsql security invoker set search_path = '' as $f$
declare
  v_op jsonb; v_out jsonb := '[]'::jsonb; v_res jsonb; v_tenant uuid; v_cid uuid; v_ins uuid; v_hash text; v_prev hse.sync_operations;
  v_failed uuid[] := '{}'; v_reason text; v_detail text; v_type text;
begin
  if auth.uid() is null then raise exception 'not_authenticated' using errcode = '42501'; end if;
  if p_ops is null or jsonb_typeof(p_ops) <> 'array' then raise exception 'ops_not_an_array' using errcode = '22023'; end if;
  if jsonb_array_length(p_ops) > 200 then raise exception 'too_many_ops' using errcode = '22023'; end if;
  if octet_length(p_ops::text) > 1048576 then raise exception 'payload_too_large' using errcode = '22023'; end if;
  for v_op in select * from jsonb_array_elements(p_ops) loop
    begin
      v_tenant := (v_op->>'tenantId')::uuid; v_cid := (v_op->>'clientOpId')::uuid; v_ins := (v_op->>'inspectionId')::uuid; v_type := v_op->>'op';
    exception when others then
      v_out := v_out || jsonb_build_object('status', 'rejected', 'reason', 'validation_failed', 'errors', jsonb_build_array(private.form_err('op_malformed')));
      continue;
    end;
    if v_tenant is null or v_cid is null or v_ins is null or v_type not in ('start', 'answers', 'submit') then
      v_out := v_out || jsonb_build_object('clientOpId', v_cid, 'status', 'rejected', 'reason', case when v_type = 'attach_evidence' then 'op_not_supported' else 'validation_failed' end,
        'errors', jsonb_build_array(private.form_err('op_malformed')));
      continue;
    end if;
    v_hash := encode(sha256(convert_to(v_op::text, 'UTF8')), 'hex');
    select * into v_prev from hse.sync_operations where tenant_id = v_tenant and client_op_id = v_cid and user_id = auth.uid();
    if v_prev.client_op_id is not null then
      if v_prev.payload_hash <> v_hash then
        v_out := v_out || jsonb_build_object('clientOpId', v_cid, 'inspectionId', v_ins, 'status', 'rejected', 'reason', 'payload_mismatch');
      else
        if v_prev.result->>'status' = 'rejected' then v_failed := v_failed || v_ins; end if;
        v_out := v_out || (v_prev.result || jsonb_build_object('status', case when v_prev.result->>'status' = 'applied' then 'duplicate' else v_prev.result->>'status' end,
          'duplicate', true, 'originalStatus', v_prev.result->>'status'));
      end if;
      continue;
    end if;
    if exists (select 1 from hse.sync_operations where tenant_id = v_tenant and client_op_id = v_cid) then
      v_out := v_out || jsonb_build_object('clientOpId', v_cid, 'status', 'rejected', 'reason', 'payload_mismatch');
      continue;
    end if;
    if v_ins = any (v_failed) then
      v_out := v_out || jsonb_build_object('clientOpId', v_cid, 'inspectionId', v_ins, 'status', 'rejected', 'reason', 'previous_op_rejected');
      continue;
    end if;
    begin
      v_res := private.sync_apply_op(v_op) || jsonb_build_object('clientOpId', v_cid, 'status', 'applied');
    exception when others then
      get stacked diagnostics v_detail = pg_exception_detail;
      v_reason := case when sqlstate = 'SY001' then sqlerrm when sqlstate = '42501' then 'not_permitted' else 'validation_failed' end;
      v_res := jsonb_build_object('clientOpId', v_cid, 'inspectionId', v_ins, 'status', 'rejected', 'reason', v_reason);
      if sqlstate = 'SY001' and v_detail is not null and v_detail ~ '^\[' then v_res := v_res || jsonb_build_object('errors', v_detail::jsonb);
      elsif sqlstate <> 'SY001' then v_res := v_res || jsonb_build_object('errors', jsonb_build_array(private.form_err('op_failed', null, sqlstate))); end if;
      v_failed := v_failed || v_ins;
    end;
    if v_res->>'reason' is distinct from 'op_not_supported' then
      perform private.sync_log(v_tenant, v_cid, v_type, v_ins, v_hash, v_res);
    end if;
    v_out := v_out || v_res;
  end loop;
  return jsonb_build_object('results', v_out);
end $f$;
revoke all on function api.inspection_sync(jsonb) from public, anon;
grant execute on function api.inspection_sync(jsonb) to authenticated;
drop function if exists private.sync_apply_findings(uuid, uuid, jsonb, jsonb, text[], jsonb);
drop function if exists private.sync_log(uuid, uuid, text, uuid, text, jsonb, timestamptz, integer);
create or replace function private.sync_log(p_tenant uuid, p_op uuid, p_type text, p_inspection uuid, p_hash text, p_result jsonb) returns void
language plpgsql security definer set search_path = '' as $f$
begin
  if auth.uid() is null or private.current_membership_id(p_tenant) is null then return; end if;
  insert into hse.sync_operations(tenant_id, client_op_id, user_id, op_type, inspection_id, payload_hash, result, reason)
  values (p_tenant, p_op, auth.uid(), p_type, p_inspection, p_hash, p_result, p_result->>'reason');
end $f$;
revoke all on function private.sync_log(uuid, uuid, text, uuid, text, jsonb) from public, anon, authenticated;
grant execute on function private.sync_log(uuid, uuid, text, uuid, text, jsonb) to authenticated;
alter table hse.sync_operations drop constraint if exists sync_operations_op_type_check;
alter table hse.sync_operations add constraint sync_operations_op_type_check check (op_type in ('start', 'answers', 'submit'));
alter table hse.sync_operations drop column if exists device_now_at_send;
alter table hse.sync_operations drop column if exists device_clock_skew_seconds;
alter table hse.findings drop constraint if exists findings_photo_refs_check;
alter table hse.findings drop column if exists photo_refs;
-- END EMBEDDED 067 ROLLBACK
select extensions.is(((select count(*)::int from information_schema.columns where table_schema='hse' and table_name='findings' and column_name='photo_refs')), 0, 'R1 rollback drops photo_refs');
select extensions.is((to_regprocedure('private.sync_apply_findings(uuid,uuid,jsonb,jsonb,text[],jsonb)') is null), true, 'R2 rollback drops the findings writer');
select extensions.is(((select count(*)::int from information_schema.columns where table_schema='hse' and table_name='sync_operations' and column_name like 'device%')), 0, 'R3 rollback drops the device columns');
select extensions.is((to_regprocedure('private.sync_log(uuid,uuid,text,uuid,text,jsonb)') is not null), true, 'R4 rollback restores the 061 sync_log');
select * from extensions.finish();
rollback;

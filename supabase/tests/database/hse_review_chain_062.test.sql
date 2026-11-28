-- 062 (HSE M04): review chain 0 to 3, return with flags, hybrid resubmission rule, history, review RPCs.
-- Embeds the rollback and the migration (checked by scripts/check_062_embed.sh). Needs 058 to 061 applied. Rolled back at the end.
begin;
drop trigger if exists inspection_update_reviewer_075 on hse.inspections; -- 075 is a later migration; this test embeds an older state
select extensions.plan(141);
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
-- BEGIN EMBEDDED 062 ROLLBACK
-- Rollback of 062. Drops the inspection history and the review flags (their data is lost) and restores the 061 functions.
drop trigger if exists a_inspection_review_rules on hse.inspection_reviews;
drop function if exists private.guard_inspection_review_rules();
drop function if exists api.inspection_reassign(uuid, integer, uuid);
drop view if exists api.v_inspection_history;
drop function if exists api.inspection_review_decide(uuid, integer, text, text, text[]);
drop function if exists api.inspection_resubmit(uuid, integer, text);
drop trigger if exists z_inspection_history on hse.inspections;
drop function if exists private.inspection_history_write();
CREATE OR REPLACE FUNCTION private.guard_inspection_update()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_is_inspector boolean; v_is_reviewer boolean; v_is_manager boolean;
begin
 v_is_manager:=exists(select 1 from iam.memberships m where m.tenant_id=old.tenant_id
   and m.user_id=auth.uid() and m.member_role='company_superadmin' and m.status='active')
   and private.can_access_hse(old.tenant_id,'hse.inspections.create',old.site_id,true);
 if v_is_manager then return new; end if;
 v_is_inspector:=old.inspector_membership_id=private.current_membership_id(old.tenant_id)
   and private.can_access_hse(old.tenant_id,'hse.inspections.create',old.site_id,true);
 v_is_reviewer:=old.current_stage is not null
   and (private.can_access_hse(old.tenant_id,'hse.inspections.review',old.site_id,true,'review',old.id)
     or private.can_access_hse(old.tenant_id,'hse.inspections.review.'||old.current_stage,old.site_id,true,'review',old.id));
 if v_is_inspector then
  if (to_jsonb(new)-array['answers','title','status','revision','updated_at']) is distinct from (to_jsonb(old)-array['answers','title','status','revision','updated_at'])
   or not ((old.status in ('draft','returned') and new.status='submitted') or new.status=old.status)
   or (old.status not in ('draft','returned') and (new.answers is distinct from old.answers or new.title is distinct from old.title))
   or (new.current_stage is distinct from old.current_stage and not(old.status in ('draft','returned') and new.status='submitted' and new.current_stage='reviewer_1'))
   or new.revision<>old.revision+1 then raise exception 'inspection fields or transition are restricted' using errcode='42501'; end if;
  if old.status in ('draft','returned') and new.status='submitted' then new.current_stage:='reviewer_1'; new.submitted_at:=now(); end if;
 elsif v_is_reviewer then
  if (to_jsonb(new)-array['status','current_stage','revision','updated_at']) is distinct from (to_jsonb(old)-array['status','current_stage','revision','updated_at']) then
    raise exception 'reviewers can only change workflow state' using errcode='42501'; end if;
  if new.revision<>old.revision+1 or not (
   (old.status='submitted' and old.current_stage='reviewer_1' and new.status='in_review' and new.current_stage='reviewer_2')
   or (old.status in ('submitted','in_review') and new.status='returned' and new.current_stage=old.current_stage)
   or (old.status='in_review' and ((old.current_stage='reviewer_2' and new.status='in_review' and new.current_stage='final_reviewer')
      or (old.current_stage='final_reviewer' and new.status='approved' and new.current_stage=old.current_stage)))) then
   raise exception 'invalid inspection workflow transition' using errcode='23514'; end if;
 else raise exception 'insufficient_privilege' using errcode='42501'; end if;
 return new;
end $function$
;
CREATE OR REPLACE FUNCTION private.apply_inspection_review()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_rows integer;
begin
  update hse.inspections set
    status=case when new.decision='returned' then 'returned'
      when new.stage='final_reviewer' then 'approved' else 'in_review' end,
    current_stage=case when new.decision='returned' or new.stage='final_reviewer' then new.stage
      when new.stage='reviewer_1' then 'reviewer_2' else 'final_reviewer' end,
    revision=revision+1, updated_at=now()
  where tenant_id=new.tenant_id and id=new.inspection_id
    and current_stage=new.stage and status in ('submitted','in_review') and revision=new.revision;
  get diagnostics v_rows = row_count;
  if v_rows<>1 then raise exception 'inspection review is stale' using errcode='40001'; end if;
  return new;
end $function$
;
CREATE OR REPLACE FUNCTION private.guard_inspection_insert()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
begin
 if new.status='draft' and (new.current_stage is not null or new.submitted_at is not null) then
   raise exception 'draft inspection has invalid workflow fields' using errcode='23514';
 elsif new.status='submitted' and (new.current_stage is distinct from 'reviewer_1' or new.submitted_at is null) then
   raise exception 'submitted inspection must enter reviewer_1' using errcode='23514';
 elsif new.status not in ('draft','submitted') then
   raise exception 'inspection must start as draft or submitted' using errcode='23514';
 end if;
 if new.revision<>1 then raise exception 'new inspection revision must be 1' using errcode='23514'; end if;
 if not private.can_access_hse(new.tenant_id,'hse.inspections.create',new.site_id,true)
   or (new.inspector_membership_id is distinct from private.current_membership_id(new.tenant_id)
       and not private.can_manage_tenant(new.tenant_id)) then
   raise exception 'inspection_create_not_allowed' using errcode='42501';
 end if;
 return new;
end $function$
;
CREATE OR REPLACE FUNCTION private.sync_apply_op(p_op jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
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
end $function$
;
drop function if exists private.inspection_submit_apply(uuid, uuid, text, text[]);
drop function if exists private.inspection_plan_for(uuid, uuid);
drop function if exists private.inspection_plan(hse.inspections, jsonb);
drop function if exists private.inspection_norm(jsonb);
drop table if exists hse.inspection_history;
alter table hse.inspection_reviews drop column if exists flagged_question_ids;
drop function if exists private.validate_form_definition(jsonb, text[], jsonb);
alter function private.validate_form_definition_base(jsonb, text[], jsonb) rename to validate_form_definition;
drop function if exists private.inspection_chain(jsonb);
drop table if exists private.inspection_reassign_ok;
drop table if exists private.inspection_review_ok;
-- END EMBEDDED 062 ROLLBACK
reset role;
-- BEGIN EMBEDDED 062
-- 062 (HSE M04): review chain 0 to 3 stages per template (frozen in the published snapshot), return with flagged
-- questions, the hybrid resume-or-restart rule on resubmission, an append-only inspection history and
-- api.inspection_review_decide / api.inspection_resubmit.
-- Chain: definition.reviewStages = 0..3 (absent = 3, the old behaviour). 3 = reviewer_1, reviewer_2, final_reviewer;
-- 2 = reviewer_1, final_reviewer; 1 = final_reviewer; 0 = no review, submit approves. The stage names stay the
-- permission keys hse.inspections.review.<stage>.
-- A critical-severity finding on an inspection whose chain is empty forces one review stage (final_reviewer; the
-- fallback reviewer is whoever holds that key, by default the company superadmin; Mohamed's confirmation is pending).
-- Return rule (Mohamed, hybrid): resume at the returning stage only when nothing changed or every changed answer was
-- flagged by the reviewer; otherwise restart at the first stage. The server computes the changed list from stored answers.
-- An approved inspection can no longer be updated by anyone (reopen is a later, separate migration).
-- Not changed: iam.roles, role_permissions. Roll back with supabase/rollbacks/202611250062_hse_review_chain.rollback.sql.

-- 1. chain helper and validator check
create or replace function private.inspection_chain(p_snapshot jsonb) returns text[] language sql immutable set search_path = '' as $f$
  select case coalesce(nullif(p_snapshot->'definition'->>'reviewStages', '')::int, 3)
    when 0 then '{}'::text[] when 1 then array['final_reviewer'] when 2 then array['reviewer_1', 'final_reviewer']
    else array['reviewer_1', 'reviewer_2', 'final_reviewer'] end
$f$;

alter function private.validate_form_definition(jsonb, text[], jsonb) rename to validate_form_definition_base;
create or replace function private.validate_form_definition(p_title jsonb, p_languages text[], p_definition jsonb) returns jsonb
language plpgsql security invoker set search_path = '' as $f$
declare v_errs jsonb := private.validate_form_definition_base(p_title, p_languages, p_definition); v jsonb := p_definition->'reviewStages';
begin
  if v is not null and v <> 'null'::jsonb and not (jsonb_typeof(v) = 'number' and (v #>> '{}') in ('0', '1', '2', '3')) then
    v_errs := v_errs || jsonb_build_array(private.form_err('review_stages_invalid'));
  end if;
  return v_errs;
end $f$;
grant execute on function private.form_reason_len(text) to authenticated;
revoke all on function private.validate_form_definition_base(jsonb, text[], jsonb) from public, anon;
grant execute on function private.validate_form_definition_base(jsonb, text[], jsonb) to authenticated;
revoke all on function private.validate_form_definition(jsonb, text[], jsonb) from public, anon;
grant execute on function private.validate_form_definition(jsonb, text[], jsonb) to authenticated;

-- 2. flags on a return, and the append-only history
-- Retention: answers_snapshot holds a copy of the submitted answers per submit and resubmit (needed to compute what changed). It is
-- append-only like the audit log, so an erasure request needs a reviewed procedure (a platform-owner migration), not a delete. Open question for Mohamed.
alter table hse.inspection_reviews add column if not exists flagged_question_ids text[] not null default '{}';

create table if not exists hse.inspection_history (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references core.tenants(id) on delete restrict,
  inspection_id uuid not null,
  event text not null check (event in ('submitted', 'stage_approved', 'approved', 'returned', 'resubmitted', 'reassigned')),
  revision integer not null,
  actor_user_id uuid,
  previous_stage text,
  next_stage text,
  reason text,
  changed_question_ids text[] not null default '{}',
  flagged_question_ids text[] not null default '{}',
  no_change boolean not null default false,
  resumed boolean not null default false,
  forced_review boolean not null default false,
  answers_snapshot jsonb,
  from_membership_id uuid,
  to_membership_id uuid,
  created_at timestamptz not null default now(),
  foreign key (tenant_id, inspection_id) references hse.inspections(tenant_id, id) on delete restrict
);
create index if not exists inspection_history_inspection_idx on hse.inspection_history (tenant_id, inspection_id, created_at);
alter table hse.inspection_history enable row level security;
alter table hse.inspection_history force row level security;
drop policy if exists inspection_history_read on hse.inspection_history;
create policy inspection_history_read on hse.inspection_history for select to authenticated
  using (not (select private.is_platform_operator()) and exists (select 1 from hse.inspections i where i.tenant_id = inspection_history.tenant_id and i.id = inspection_history.inspection_id));
revoke all on hse.inspection_history from public, anon, authenticated;
grant select on hse.inspection_history to authenticated;
drop trigger if exists history_immutable on hse.inspection_history;
create trigger history_immutable before update or delete on hse.inspection_history for each row execute function private.guard_audit_immutable();
drop trigger if exists audit_row_change on hse.inspection_history;
create trigger audit_row_change after insert on hse.inspection_history for each row execute function private.audit_row_change();

-- 3. answers normalised for comparison: empty values removed, arrays sorted (same content in another order is no change)
create or replace function private.inspection_norm(p_answers jsonb) returns jsonb language sql immutable set search_path = '' as $f$
  select coalesce(jsonb_object_agg(a->>'questionId', case when jsonb_typeof(a->'value') = 'array'
           then (select coalesce(jsonb_agg(e order by e::text), '[]'::jsonb) from jsonb_array_elements(a->'value') e) else a->'value' end), '{}'::jsonb)
    from jsonb_array_elements(coalesce(p_answers, '[]'::jsonb)) a
   where not private.form_is_empty(a->'value')
$f$;

-- 4. entry plan for a submit or a resubmit: which stage, which answers changed, which flags applied
create or replace function private.inspection_plan(p_old hse.inspections, p_new_answers jsonb) returns jsonb
language plpgsql stable security definer set search_path = '' as $f$
declare
  v_snap jsonb; v_chain text[]; v_kept jsonb; v_prev jsonb; v_changed text[]; v_flags text[]; v_entry text; v_crit boolean;
  v_resume boolean; v_none boolean; n1 jsonb; n2 jsonb;
begin
  select snapshot into v_snap from hse.form_versions where tenant_id = p_old.tenant_id and id = p_old.form_version_id;
  v_chain := private.inspection_chain(v_snap);
  v_crit := exists (select 1 from hse.findings f where f.tenant_id = p_old.tenant_id and f.inspection_id = p_old.id and f.priority = 'critical');
  v_entry := coalesce(v_chain[1], case when v_crit then 'final_reviewer' end);
  v_kept := private.inspection_evaluate(v_snap->'definition', p_new_answers, true)->'kept';
  if p_old.status = 'draft' then
    return jsonb_build_object('event', 'submitted', 'stage', v_entry, 'changed', '[]'::jsonb, 'flags', '[]'::jsonb, 'resumed', false, 'noChange', false,
      'previousStage', null, 'forced', coalesce(array_length(v_chain, 1), 0) = 0 and v_crit, 'kept', v_kept);
  end if;
  select (h.answers_snapshot) into v_prev from hse.inspection_history h
   where h.tenant_id = p_old.tenant_id and h.inspection_id = p_old.id and h.event in ('submitted', 'resubmitted') order by h.revision desc, h.created_at desc, h.id desc limit 1;
  n1 := private.inspection_norm(coalesce(v_prev, '[]'::jsonb)); n2 := private.inspection_norm(v_kept);
  select coalesce(array_agg(k order by k), '{}') into v_changed from (select k from jsonb_object_keys(n1) k union select k from jsonb_object_keys(n2) k) s
   where n1->k is distinct from n2->k;
  select coalesce(r.flagged_question_ids, '{}') into v_flags from hse.inspection_reviews r
   where r.tenant_id = p_old.tenant_id and r.inspection_id = p_old.id and r.decision = 'returned' order by r.revision desc, r.created_at desc, r.id desc limit 1;
  v_flags := coalesce(v_flags, '{}');
  v_none := coalesce(array_length(v_changed, 1), 0) = 0;
  v_resume := v_none or (coalesce(array_length(v_flags, 1), 0) > 0 and v_changed <@ v_flags);
  return jsonb_build_object('event', 'resubmitted', 'stage', case when v_resume then p_old.current_stage else v_entry end,
    'changed', to_jsonb(v_changed), 'flags', to_jsonb(v_flags), 'resumed', v_resume, 'noChange', v_none, 'previousStage', p_old.current_stage,
    'forced', false, 'kept', v_kept);
end $f$;
revoke all on function private.inspection_plan(hse.inspections, jsonb) from public, anon, authenticated;

-- inspector reassign: the guard accepts an inspector change only when api.inspection_reassign registered it in this transaction
create table if not exists private.inspection_review_ok (inspection_id uuid not null, txid bigint not null);
revoke all on private.inspection_review_ok from public, anon, authenticated;
create table if not exists private.inspection_reassign_ok (inspection_id uuid not null, txid bigint not null, new_membership uuid not null);
revoke all on private.inspection_reassign_ok from public, anon, authenticated;

-- 5. the update guard, rewritten for the chain. Managers (company superadmin with write access) keep their old freedom,
-- except that an approved inspection is immutable for everybody.
create or replace function private.guard_inspection_update() returns trigger
language plpgsql security definer set search_path = '' as $f$
declare v_is_inspector boolean; v_is_reviewer boolean; v_is_manager boolean; v_snap jsonb; v_chain text[]; v_pos int; v_plan jsonb; v_next text;
  v_ev jsonb; v_fq text[]; v_conf text[]; v_block jsonb := '[]'::jsonb; d jsonb;
begin
  if old.status = 'approved' then raise exception 'approved inspection is immutable' using errcode = '23514'; end if;
  v_is_manager := exists (select 1 from iam.memberships m where m.tenant_id = old.tenant_id
      and m.user_id = auth.uid() and m.member_role = 'company_superadmin' and m.status = 'active')
    and private.can_access_hse(old.tenant_id, 'hse.inspections.create', old.site_id, true);
  v_is_inspector := old.inspector_membership_id = private.current_membership_id(old.tenant_id)
    and private.can_access_hse(old.tenant_id, 'hse.inspections.create', old.site_id, true);
  -- a manager has no direct update right on workflow, answers or assignment. Reassign goes through api.inspection_reassign.
  if v_is_inspector and new.inspector_membership_id is distinct from old.inspector_membership_id then
    raise exception 'inspection fields or transition are restricted' using errcode = '42501'; end if;
  if not v_is_inspector and new.inspector_membership_id is distinct from old.inspector_membership_id
     and not exists (select 1 from private.inspection_reassign_ok r where r.inspection_id = old.id and r.txid = txid_current() and r.new_membership = new.inspector_membership_id) then
    raise exception 'inspection fields or transition are restricted' using errcode = '42501'; end if;
  if not v_is_inspector and new.inspector_membership_id is distinct from old.inspector_membership_id then
    delete from private.inspection_reassign_ok where inspection_id = old.id; return new; end if;
  if not v_is_inspector and old.status in ('draft', 'returned') and new.status = 'submitted' then
    raise exception 'inspection fields or transition are restricted' using errcode = '42501'; end if;
  if v_is_inspector then
    if ((to_jsonb(new) - array['answers', 'title', 'status', 'revision', 'updated_at', 'current_stage', 'submitted_at'])
        is distinct from (to_jsonb(old) - array['answers', 'title', 'status', 'revision', 'updated_at', 'current_stage', 'submitted_at'])
      or not ((old.status in ('draft', 'returned') and new.status = 'submitted') or new.status = old.status)
      or (old.status not in ('draft', 'returned') and (new.answers is distinct from old.answers or new.title is distinct from old.title))
      or new.revision <> old.revision + 1) then
      raise exception 'inspection fields or transition are restricted' using errcode = '42501';
    end if;
    if old.status in ('draft', 'returned') and new.status = 'submitted' then
      -- only the assigned inspector submits: refused above for anyone else
      -- the same checks as the RPC, for a direct table update: validation, hidden answers dropped, findings on hidden questions
      select snapshot into v_snap from hse.form_versions where tenant_id = old.tenant_id and id = old.form_version_id;
      v_ev := private.inspection_evaluate(v_snap->'definition', new.answers, true);
      if jsonb_array_length(v_ev->'errors') > 0 then raise exception 'validation_failed' using errcode = '22023', detail = (v_ev->'errors')::text; end if;
      v_fq := private.sync_finding_questions(old.tenant_id, old.id);
      v_conf := coalesce((select e.confirmed_hidden_findings from hse.inspection_evaluations e where e.tenant_id = old.tenant_id and e.inspection_id = old.id), '{}');
      for d in select * from jsonb_array_elements(v_ev->'dropped') loop
        if d->>'questionId' = any (v_fq) and not (d->>'questionId' = any (v_conf)) then
          v_block := v_block || private.form_err('finding_on_hidden_question', d->>'questionId'); end if;
      end loop;
      if jsonb_array_length(v_block) > 0 then raise exception 'validation_failed' using errcode = '22023', detail = v_block::text; end if;
      new.answers := v_ev->'kept';
      v_plan := private.inspection_plan(old, new.answers);
      if old.status = 'returned' and (v_plan->>'noChange')::boolean and private.form_reason_len(current_setting('sentriq.inspection_reply', true)) < 10 then
        raise exception 'reply_required_when_unchanged' using errcode = '23514'; end if;
      new.current_stage := v_plan->>'stage'; new.submitted_at := now();
      new.status := case when v_plan->>'stage' is null then 'approved' else 'submitted' end;
      perform set_config('sentriq.inspection_plan', v_plan::text, true);
    elsif new.current_stage is distinct from old.current_stage then
      raise exception 'inspection fields or transition are restricted' using errcode = '42501';
    end if;
    return new;
  end if;
  v_is_reviewer := old.current_stage is not null
    and (private.can_access_hse(old.tenant_id, 'hse.inspections.review', old.site_id, true, 'review', old.id)
      or private.can_access_hse(old.tenant_id, 'hse.inspections.review.' || old.current_stage, old.site_id, true, 'review', old.id));
  if not v_is_reviewer then raise exception 'insufficient_privilege' using errcode = '42501'; end if;
  -- a stage move needs a review decision made in this transaction (api.inspection_review_decide inserts the review row, whose trigger registers it)
  if not exists (select 1 from private.inspection_review_ok r where r.inspection_id = old.id and r.txid = txid_current()) then
    raise exception 'review decision required' using errcode = '42501'; end if;
  delete from private.inspection_review_ok where inspection_id = old.id;
  if (to_jsonb(new) - array['status', 'current_stage', 'revision', 'updated_at']) is distinct from (to_jsonb(old) - array['status', 'current_stage', 'revision', 'updated_at']) then
    raise exception 'reviewers can only change workflow state' using errcode = '42501'; end if;
  select snapshot into v_snap from hse.form_versions where tenant_id = old.tenant_id and id = old.form_version_id;
  v_chain := private.inspection_chain(v_snap);
  v_pos := array_position(v_chain, old.current_stage);
  -- a forced review on an empty chain is a one-stage chain
  if v_pos is null and old.current_stage = 'final_reviewer' then v_chain := array['final_reviewer']; v_pos := 1; end if;
  if v_pos is null or new.revision <> old.revision + 1 or old.status not in ('submitted', 'in_review') then
    raise exception 'invalid inspection workflow transition' using errcode = '23514'; end if;
  if new.status = 'returned' and new.current_stage = old.current_stage then return new; end if;
  v_next := v_chain[v_pos + 1];
  if v_next is not null and new.status = 'in_review' and new.current_stage = v_next then return new; end if;
  if v_next is null and new.status = 'approved' and new.current_stage = old.current_stage then return new; end if;
  raise exception 'invalid inspection workflow transition' using errcode = '23514';
end $f$;

-- the review row moves the inspection along the chain
create or replace function private.apply_inspection_review() returns trigger
language plpgsql security definer set search_path = '' as $f$
declare v_rows integer; v_i hse.inspections; v_snap jsonb; v_chain text[]; v_pos int; v_next text;
begin
  select * into v_i from hse.inspections where tenant_id = new.tenant_id and id = new.inspection_id;
  select snapshot into v_snap from hse.form_versions where tenant_id = v_i.tenant_id and id = v_i.form_version_id;
  v_chain := private.inspection_chain(v_snap);
  v_pos := array_position(v_chain, new.stage);
  if v_pos is null and new.stage = 'final_reviewer' then v_chain := array['final_reviewer']; v_pos := 1; end if;
  v_next := v_chain[v_pos + 1];
  insert into private.inspection_review_ok values (new.inspection_id, txid_current());
  update hse.inspections set
    status = case when new.decision = 'returned' then 'returned' when v_next is null then 'approved' else 'in_review' end,
    current_stage = case when new.decision = 'returned' or v_next is null then new.stage else v_next end,
    revision = revision + 1, updated_at = now()
  where tenant_id = new.tenant_id and id = new.inspection_id
    and current_stage = new.stage and status in ('submitted', 'in_review') and revision = new.revision;
  get diagnostics v_rows = row_count;
  if v_rows <> 1 then raise exception 'inspection_review_stale' using errcode = 'P0409'; end if;
  return new;
end $f$;

-- 6. history rows written by the status change
create or replace function private.inspection_history_write() returns trigger
language plpgsql security definer set search_path = '' as $f$
declare v_plan jsonb := nullif(current_setting('sentriq.inspection_plan', true), '')::jsonb; v_rev hse.inspection_reviews; v_reply text := nullif(btrim(current_setting('sentriq.inspection_reply', true)), '');
begin
  if old.status in ('draft', 'returned') and new.status in ('submitted', 'approved') and v_plan is not null then
    insert into hse.inspection_history(tenant_id, inspection_id, event, revision, actor_user_id, previous_stage, next_stage, reason, changed_question_ids,
        flagged_question_ids, no_change, resumed, forced_review, answers_snapshot)
    values (new.tenant_id, new.id, v_plan->>'event', new.revision, auth.uid(), v_plan->>'previousStage', new.current_stage,
        case when v_plan->>'event' = 'resubmitted' then v_reply end,
        coalesce(array(select jsonb_array_elements_text(v_plan->'changed')), '{}'), coalesce(array(select jsonb_array_elements_text(v_plan->'flags')), '{}'),
        (v_plan->>'noChange')::boolean, (v_plan->>'resumed')::boolean, (v_plan->>'forced')::boolean, v_plan->'kept');
    perform set_config('sentriq.inspection_plan', '', true);
    perform set_config('sentriq.inspection_reply', '', true);
    if new.status = 'approved' then
      insert into hse.inspection_history(tenant_id, inspection_id, event, revision, actor_user_id, previous_stage, next_stage) values (new.tenant_id, new.id, 'approved', new.revision, auth.uid(), null, null);
    end if;
  elsif old.status in ('submitted', 'in_review') and new.status in ('in_review', 'approved', 'returned') then
    select * into v_rev from hse.inspection_reviews r where r.tenant_id = new.tenant_id and r.inspection_id = new.id order by r.revision desc, r.created_at desc, r.id desc limit 1;
    insert into hse.inspection_history(tenant_id, inspection_id, event, revision, actor_user_id, previous_stage, next_stage, reason, flagged_question_ids)
    values (new.tenant_id, new.id, case new.status when 'returned' then 'returned' when 'approved' then 'approved' else 'stage_approved' end, new.revision, auth.uid(),
        old.current_stage, case when new.status = 'in_review' then new.current_stage end, v_rev.reason, coalesce(case when new.status = 'returned' then v_rev.flagged_question_ids end, '{}'));
  end if;
  return null;
end $f$;
drop trigger if exists z_inspection_history on hse.inspections;
create trigger z_inspection_history after update of status, current_stage on hse.inspections for each row when (old.status is distinct from new.status or old.current_stage is distinct from new.current_stage)
  execute function private.inspection_history_write();

-- the insert guard: as before, but a first-time submitted insert enters the chain through the same plan
create or replace function private.guard_inspection_insert() returns trigger
language plpgsql security definer set search_path = '' as $f$
declare v_i hse.inspections; v_plan jsonb;
begin
  if new.status = 'draft' and (new.current_stage is not null or new.submitted_at is not null) then
    raise exception 'draft inspection has invalid workflow fields' using errcode = '23514';
  elsif new.status = 'submitted' and new.submitted_at is null then
    raise exception 'submitted inspection must carry submitted_at' using errcode = '23514';
  elsif new.status not in ('draft', 'submitted') then
    raise exception 'inspection must start as draft or submitted' using errcode = '23514';
  end if;
  if new.revision <> 1 then raise exception 'new inspection revision must be 1' using errcode = '23514'; end if;
  if not private.can_access_hse(new.tenant_id, 'hse.inspections.create', new.site_id, true)
    or (new.inspector_membership_id is distinct from private.current_membership_id(new.tenant_id) and not private.can_manage_tenant(new.tenant_id)) then
    raise exception 'inspection_create_not_allowed' using errcode = '42501';
  end if;
  if new.status = 'submitted' then
    v_i := new; v_i.status := 'draft'; v_i.current_stage := null;
    v_plan := private.inspection_plan(v_i, new.answers);
    new.current_stage := v_plan->>'stage';
    if new.current_stage is null then new.status := 'approved'; end if;
  end if;
  return new;
end $f$;


-- Shared by the sync submit op and api.inspection_resubmit. Caller has locked the row and checked who may act.
create or replace function private.inspection_submit_apply(p_tenant uuid, p_id uuid, p_reply text, p_confirm text[]) returns jsonb
language plpgsql security invoker set search_path = '' as $f$
declare i hse.inspections; t hse.form_templates; v hse.form_versions; v_def jsonb; v_ev jsonb; v_conf text[]; v_fq text[]; v_block jsonb := '[]'::jsonb; d jsonb; v_rev int; v_plan jsonb; v_status text; v_stage text;
begin
  select * into i from hse.inspections where tenant_id = p_tenant and id = p_id;
  select * into v from hse.form_versions where tenant_id = p_tenant and template_id = i.template_id and id = i.form_version_id;
  v_def := v.snapshot->'definition';
  v_plan := private.inspection_plan_for(p_tenant, p_id);
  if i.status = 'returned' and (v_plan->>'noChange')::boolean and private.form_reason_len(p_reply) < 10 then
    raise exception 'reply_required_when_unchanged' using errcode = 'SY001', detail = jsonb_build_array(private.form_err('reply_required_when_unchanged'))::text;
  end if;
  select * into t from hse.form_templates where tenant_id = p_tenant and id = i.template_id;
  if t.status in ('retired', 'archived') and not private.inspection_finish_on_retired_allowed() then raise exception 'template_version_retired_or_missing' using errcode = 'SY001'; end if;
  v_ev := private.inspection_evaluate(v_def, i.answers, true);
  if jsonb_array_length(v_ev->'errors') > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = (v_ev->'errors')::text; end if;
  v_conf := coalesce(p_confirm, '{}') || coalesce((select e.confirmed_hidden_findings from hse.inspection_evaluations e where e.tenant_id = p_tenant and e.inspection_id = p_id), '{}');
  v_fq := private.sync_finding_questions(p_tenant, p_id);
  for d in select * from jsonb_array_elements(v_ev->'dropped') loop
    if d->>'questionId' = any (v_fq) and not (d->>'questionId' = any (v_conf)) then
      v_block := v_block || private.form_err('finding_on_hidden_question', d->>'questionId');
    end if;
  end loop;
  if jsonb_array_length(v_block) > 0 then raise exception 'validation_failed' using errcode = 'SY001', detail = v_block::text; end if;
  perform set_config('sentriq.inspection_reply', coalesce(p_reply, ''), true);
  update hse.inspections set answers = v_ev->'kept', status = 'submitted', current_stage = 'reviewer_1', submitted_at = now(), revision = revision + 1 where tenant_id = p_tenant and id = p_id returning revision into v_rev;
  perform private.sync_save_evaluation(p_tenant, p_id, v_rev, v_ev->'dropped',
    coalesce((select array_agg(x->>'questionId') from jsonb_array_elements(v_ev->'dropped') x where x->>'questionId' = any (v_fq)), '{}'), v_ev->'score');
  select status, current_stage into v_status, v_stage from hse.inspections where tenant_id = p_tenant and id = p_id;
  return jsonb_build_object('inspectionId', p_id, 'revision', v_rev, 'status', v_status, 'stage', v_stage, 'dropped', v_ev->'dropped',
    'resumed', (v_plan->>'resumed')::boolean, 'noChange', (v_plan->>'noChange')::boolean, 'changed', v_plan->'changed');
end $f$;
revoke all on function private.inspection_submit_apply(uuid, uuid, text, text[]) from public, anon, authenticated;
grant execute on function private.inspection_submit_apply(uuid, uuid, text, text[]) to authenticated;

-- The plan for the caller's own inspection (the inspector or a manager): used to know in advance whether a resubmission changed nothing.
create or replace function private.inspection_plan_for(p_tenant uuid, p_id uuid) returns jsonb
language plpgsql stable security definer set search_path = '' as $f$
declare i hse.inspections;
begin
  select * into i from hse.inspections where tenant_id = p_tenant and id = p_id;
  if i.id is null or auth.uid() is null or private.current_membership_id(p_tenant) is null
     or i.inspector_membership_id <> private.current_membership_id(p_tenant) then
    raise exception 'inspection_not_found' using errcode = '22023';
  end if;
  return private.inspection_plan(i, i.answers);
end $f$;
revoke all on function private.inspection_plan_for(uuid, uuid) from public, anon, authenticated;
grant execute on function private.inspection_plan_for(uuid, uuid) to authenticated;
revoke all on function private.inspection_chain(jsonb), private.inspection_norm(jsonb) from public, anon, authenticated;
grant execute on function private.inspection_chain(jsonb), private.inspection_norm(jsonb) to authenticated;

-- sync: answers and submit also work on a returned inspection (submit then goes through the return rule)
CREATE OR REPLACE FUNCTION private.sync_apply_op(p_op jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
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
  if i.status not in ('draft', 'returned') then raise exception 'inspection_already_submitted' using errcode = 'SY001'; end if;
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
    return private.inspection_submit_apply(v_tenant, v_ins, p_op->>'reply',
      coalesce((select array_agg(x) from jsonb_array_elements_text(coalesce(p_op->'confirmHiddenQuestionIds', '[]'::jsonb)) x), '{}'));
  end if;
  raise exception 'op_not_supported' using errcode = 'SY001';
end $function$;

-- api.inspection_resubmit: the inspector sends a returned inspection back. The server decides resume or restart.
create or replace function api.inspection_resubmit(p_id uuid, p_expected_revision integer, p_reply text default null) returns jsonb
language plpgsql security invoker set search_path = '' as $f$
declare i hse.inspections; v_det text; v_res jsonb;
begin
  select * into i from hse.inspections where id = p_id for update;
  if i.id is null then raise exception 'inspection_not_found' using errcode = '22023'; end if;
  if i.revision <> p_expected_revision then raise exception 'inspection_revision_conflict' using errcode = 'P0409'; end if;
  if i.status <> 'returned' then raise exception 'inspection_not_returned' using errcode = '23514'; end if;
  if i.inspector_membership_id <> private.current_membership_id(i.tenant_id) then
    raise exception 'inspection_not_permitted' using errcode = '42501'; end if;
  begin
    v_res := private.inspection_submit_apply(i.tenant_id, i.id, p_reply, null);
  exception when sqlstate 'SY001' then
    get stacked diagnostics v_det = pg_exception_detail;
    raise exception '%', sqlerrm using errcode = case sqlerrm when 'reply_required_when_unchanged' then '23514' else '22023' end, detail = v_det;
  end;
  return v_res;
end $f$;
revoke all on function api.inspection_resubmit(uuid, integer, text) from public, anon;
grant execute on function api.inspection_resubmit(uuid, integer, text) to authenticated;

-- This trigger is the single source of the review rules (reason 5+, flags, no self review). The RPC repeats the reason check only to fail early.
-- Review rules live on the review row itself, so a direct INSERT cannot skip them: no self review (D10), a return needs a reason of
-- 5+ code points, flags only on a return and only for known questions. Stage and status stay with the reviews_insert policy.
create or replace function private.guard_inspection_review_rules() returns trigger
language plpgsql security definer set search_path = '' as $f$
declare i hse.inspections; v_snap jsonb; v_q text;
begin
  select * into i from hse.inspections where tenant_id = new.tenant_id and id = new.inspection_id;
  -- A missing inspection, or a caller with no membership in this tenant, raises nothing here: the reviews_insert policy rejects the row.
  -- That keeps the error the same whether or not the id exists in another tenant.
  if i.id is null then return new; end if;
  if auth.uid() is not null and private.current_membership_id(new.tenant_id) is null then return new; end if;
  -- auth.uid() is null only on the service or migration path: the self review check is skipped there (no signed-in reviewer).
  if auth.uid() is not null and i.inspector_membership_id = private.current_membership_id(new.tenant_id) then
    raise exception 'self_review_not_allowed' using errcode = '42501'; end if;
  if new.decision = 'returned' then
    if private.form_reason_len(new.reason) < 5 then raise exception 'reason_too_short' using errcode = '23514'; end if;
    select snapshot into v_snap from hse.form_versions where tenant_id = i.tenant_id and id = i.form_version_id;
    foreach v_q in array coalesce(new.flagged_question_ids, '{}') loop
      if not exists (select 1 from jsonb_array_elements(v_snap->'definition'->'questions') q where q->>'id' = v_q) then
        raise exception 'flag_unknown_question' using errcode = '22023', detail = v_q; end if;
    end loop;
  elsif cardinality(coalesce(new.flagged_question_ids, '{}')) > 0 then
    raise exception 'flags_only_on_return' using errcode = '22023';
  end if;
  return new;
end $f$;
revoke all on function private.guard_inspection_review_rules() from public, anon, authenticated;
drop trigger if exists a_inspection_review_rules on hse.inspection_reviews;
create trigger a_inspection_review_rules before insert on hse.inspection_reviews for each row execute function private.guard_inspection_review_rules();

-- api.inspection_review_decide: approve or return the current stage. A return needs a reason (5+) and may flag questions.
create or replace function api.inspection_review_decide(p_id uuid, p_expected_revision integer, p_decision text, p_reason text, p_flagged_question_ids text[] default null) returns jsonb
language plpgsql security invoker set search_path = '' as $f$
declare i hse.inspections; v_snap jsonb; v_flags text[] := coalesce(p_flagged_question_ids, '{}'); v_q text; v_out hse.inspections;
begin
  if p_decision not in ('approved', 'returned') then raise exception 'invalid_decision' using errcode = '22023'; end if;
  select * into i from hse.inspections where id = p_id for update;
  if i.id is null then raise exception 'inspection_not_found' using errcode = '22023'; end if;
  if i.revision <> p_expected_revision then raise exception 'inspection_revision_conflict' using errcode = 'P0409'; end if;
  if i.status not in ('submitted', 'in_review') then raise exception 'inspection_not_reviewable' using errcode = '23514'; end if;
  -- never self-review (decision D10): the assigned inspector cannot decide on their own inspection
  if i.inspector_membership_id = private.current_membership_id(i.tenant_id) then raise exception 'self_review_not_allowed' using errcode = '42501'; end if;
  if p_decision = 'returned' then
    if private.form_reason_len(p_reason) < 5 then raise exception 'reason_too_short' using errcode = '23514'; end if;
    select snapshot into v_snap from hse.form_versions where tenant_id = i.tenant_id and id = i.form_version_id;
    foreach v_q in array v_flags loop
      if not exists (select 1 from jsonb_array_elements(v_snap->'definition'->'questions') q where q->>'id' = v_q) then
        raise exception 'flag_unknown_question' using errcode = '22023', detail = v_q; end if;
    end loop;
  elsif cardinality(v_flags) > 0 then raise exception 'flags_only_on_return' using errcode = '22023';
  end if;
  begin
    insert into hse.inspection_reviews(tenant_id, inspection_id, stage, decision, actor_membership_id, actor_user_id, reason, revision, flagged_question_ids)
    values (i.tenant_id, i.id, i.current_stage, p_decision, private.current_membership_id(i.tenant_id), auth.uid(), nullif(btrim(p_reason), ''), i.revision, coalesce((select array_agg(distinct x) from unnest(v_flags) x), '{}'));
  exception when insufficient_privilege then
    raise exception 'inspection_review_not_permitted' using errcode = '42501';
  end;
  select * into v_out from hse.inspections where id = p_id;
  return jsonb_build_object('inspectionId', v_out.id, 'status', v_out.status, 'stage', v_out.current_stage, 'revision', v_out.revision);
end $f$;
revoke all on function api.inspection_review_decide(uuid, integer, text, text, text[]) from public, anon;
grant execute on function api.inspection_review_decide(uuid, integer, text, text, text[]) to authenticated;

-- the history of one inspection, oldest first
create or replace view api.v_inspection_history with (security_invoker = true) as
  select h.id, h.tenant_id, h.inspection_id as "inspectionId", h.event, h.revision, h.actor_user_id as "actorUserId", h.previous_stage as "previousStage",
         h.next_stage as "nextStage", h.reason, h.changed_question_ids as "changedQuestionIds", h.flagged_question_ids as "flaggedQuestionIds",
         h.no_change as "noChange", h.resumed, h.forced_review as "forcedReview", h.from_membership_id as "fromMembershipId", h.to_membership_id as "toMembershipId", h.created_at as "createdAt"
    from hse.inspection_history h;
revoke all on api.v_inspection_history from public, anon;
grant select on api.v_inspection_history to authenticated;

-- api.inspection_reassign: a company manager changes the assigned inspector (not on approved inspections). Audit event, history kept.
create or replace function api.inspection_reassign(p_id uuid, p_expected_revision integer, p_membership_id uuid) returns jsonb
language plpgsql security definer set search_path = '' as $f$
declare i hse.inspections;
begin
  select * into i from hse.inspections where id = p_id for update;
  if i.id is null or auth.uid() is null or not private.can_manage_tenant(i.tenant_id) then raise exception 'inspection_not_found' using errcode = '22023'; end if;
  if i.revision <> p_expected_revision then raise exception 'inspection_revision_conflict' using errcode = 'P0409'; end if;
  if i.status = 'approved' then raise exception 'approved inspection is immutable' using errcode = '23514'; end if;
  if i.status not in ('draft', 'returned') then raise exception 'inspection_not_reassignable' using errcode = '23514'; end if;
  -- a manager who is the current inspector does not reassign their own inspection (another manager does)
  if i.inspector_membership_id = private.current_membership_id(i.tenant_id) then raise exception 'cannot_reassign_own_inspection' using errcode = '42501'; end if;
  if not exists (select 1 from iam.memberships m where m.id = p_membership_id and m.tenant_id = i.tenant_id and m.status = 'active') then
    raise exception 'inspector_not_in_tenant' using errcode = '22023'; end if;
  if p_membership_id = i.inspector_membership_id then raise exception 'inspector_unchanged' using errcode = '23514'; end if;
  -- the new inspector needs the create key at the inspection's site
  if not exists (select 1 from iam.memberships m where m.id = p_membership_id and (m.member_role = 'company_superadmin'
       or private.has_hse_permission(i.tenant_id, m.id, 'hse.inspections.create', i.site_id, true, null, null))) then
    raise exception 'inspector_no_site_access' using errcode = '22023'; end if;
  insert into private.inspection_reassign_ok values (i.id, txid_current(), p_membership_id);
  update hse.inspections set inspector_membership_id = p_membership_id, revision = revision + 1 where id = i.id;
  delete from private.inspection_reassign_ok where inspection_id = i.id;
  insert into hse.inspection_history(tenant_id, inspection_id, event, revision, actor_user_id, from_membership_id, to_membership_id)
  values (i.tenant_id, i.id, 'reassigned', i.revision + 1, auth.uid(), i.inspector_membership_id, p_membership_id);
  insert into audit.events(tenant_id, actor_user_id, actor_membership_id, scope_kind, action_key, record_type, record_id, summary)
  values (i.tenant_id, auth.uid(), private.current_membership_id(i.tenant_id), 'tenant', 'hse.inspection.reassign', 'hse.inspections', i.id,
    jsonb_build_object('from', i.inspector_membership_id, 'to', p_membership_id, 'revision', i.revision + 1));
  return jsonb_build_object('inspectionId', i.id, 'inspectorMembershipId', p_membership_id, 'revision', i.revision + 1);
end $f$;
revoke all on function api.inspection_reassign(uuid, integer, uuid) from public, anon;
grant execute on function api.inspection_reassign(uuid, integer, uuid) to authenticated;
-- END EMBEDDED 062
reset role;
insert into core.sites(id,tenant_id,name,code) values ('e3000000-0000-0000-0000-0000000000a1','e1000000-0000-0000-0000-00000000000a','Site A','SA1');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t62.t3', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"T3","ar":"س"}','Safety',extensions.d62_3())::text, true);
select api.form_submit_for_approval(current_setting('t62.t3')::uuid,1,'first version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_approve_publish(current_setting('t62.t3')::uuid,1);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t62.t1', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"T1","ar":"س"}','Safety',extensions.d62_1())::text, true);
select api.form_submit_for_approval(current_setting('t62.t1')::uuid,1,'first version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_approve_publish(current_setting('t62.t1')::uuid,1);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t62.t0', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"T0","ar":"س"}','Safety',extensions.d62_0())::text, true);
select api.form_submit_for_approval(current_setting('t62.t0')::uuid,1,'first version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_approve_publish(current_setting('t62.t0')::uuid,1);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t62.t2', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"T2","ar":"س"}','Safety',extensions.d62_2())::text, true);
select api.form_submit_for_approval(current_setting('t62.t2')::uuid,1,'first version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_approve_publish(current_setting('t62.t2')::uuid,1);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select set_config('t62.tl', api.form_create_draft('e1000000-0000-0000-0000-00000000000a','{"en":"TL","ar":"س"}','Safety',extensions.d62_L())::text, true);
select api.form_submit_for_approval(current_setting('t62.tl')::uuid,1,'first version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000003',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.form_approve_publish(current_setting('t62.tl')::uuid,1);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is((private.inspection_chain('{"definition":{"reviewStages":0}}'::jsonb)), array[]::text[], 'C01 chain with 0 stages is empty');
select extensions.is((private.inspection_chain('{"definition":{"reviewStages":1}}'::jsonb)), array['final_reviewer'], 'C02 chain with 1 stage is the final reviewer');
select extensions.is((private.inspection_chain('{"definition":{"reviewStages":2}}'::jsonb)), array['reviewer_1','final_reviewer'], 'C03 chain with 2 stages');
select extensions.is((private.inspection_chain('{"definition":{"reviewStages":3}}'::jsonb)), array['reviewer_1','reviewer_2','final_reviewer'], 'C04 chain with 3 stages');
select extensions.is((private.inspection_chain('{"definition":{}}'::jsonb)), array['reviewer_1','reviewer_2','final_reviewer'], 'C05 no setting keeps the old 3 stage chain');
select extensions.is((private.validate_form_definition('{"en":"B","ar":"س"}'::jsonb,array['en','ar'],'{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}],"reviewStages":4}'::jsonb)::text like '%review_stages_invalid%'), true, 'V01 reviewStages 4 is refused by the validator');
select extensions.is((private.validate_form_definition('{"en":"B","ar":"س"}'::jsonb,array['en','ar'],'{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}],"reviewStages":-1}'::jsonb)::text like '%review_stages_invalid%'), true, 'V01 reviewStages -1 is refused by the validator');
select extensions.is((private.validate_form_definition('{"en":"B","ar":"س"}'::jsonb,array['en','ar'],'{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}],"reviewStages":2.5}'::jsonb)::text like '%review_stages_invalid%'), true, 'V01 reviewStages 2.5 is refused by the validator');
select extensions.is((private.validate_form_definition('{"en":"B","ar":"س"}'::jsonb,array['en','ar'],'{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}],"reviewStages":"x"}'::jsonb)::text like '%review_stages_invalid%'), true, 'V01 reviewStages a string is refused by the validator');
select extensions.is((private.validate_form_definition('{"en":"B","ar":"س"}'::jsonb,array['en','ar'],'{"sections": [{"id": "s1", "title": {"en": "S", "ar": "\u0633"}, "description": {"en": "", "ar": ""}, "questionIds": ["q1", "q2", "q3", "q7", "q8"]}], "questions": [{"id": "q1", "sectionId": "s1", "type": "single_select", "title": {"en": "q1", "ar": "\u0633"}, "required": true, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q2", "sectionId": "s1", "type": "short_text", "title": {"en": "q2", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r1", "sourceQuestionId": "q1", "operator": "equals", "value": "no", "targetQuestionId": "q2", "effect": "show"}], "scoring": {"weight": 1, "included": false}}, {"id": "q3", "sectionId": "s1", "type": "integer", "title": {"en": "q3", "ar": "\u0633"}, "required": true, "config": {}, "conditions": [], "scoring": {"weight": 1, "included": false}, "validation": {"min": 0, "max": 10}}, {"id": "q7", "sectionId": "s1", "type": "multi_select", "title": {"en": "q7", "ar": "\u0633"}, "required": false, "config": {"choices": [{"id": "yes", "label": {"en": "Yes", "ar": "\u0633"}, "score": 1}, {"id": "no", "label": {"en": "No", "ar": "\u0633"}, "score": 0}]}, "conditions": [], "scoring": {"weight": 1, "included": false}}, {"id": "q8", "sectionId": "s1", "type": "short_text", "title": {"en": "q8", "ar": "\u0633"}, "required": false, "config": {"maxLength": 100, "minLength": 0}, "conditions": [{"id": "r5", "sourceQuestionId": "q3", "operator": "greater_than", "value": 8, "targetQuestionId": "q8", "effect": "hide"}], "scoring": {"weight": 1, "included": false}}], "reviewStages": 2}'::jsonb)::text like '%review_stages_invalid%'), false, 'V02 positive control: reviewStages 2 is accepted');
select extensions.is(((select count(*)::int from hse.form_versions v where v.snapshot->'definition'->>'reviewStages'='1')), 1, 'C06 the published snapshot carries reviewStages (frozen)');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000101", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000102", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000103", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000001')), 'submitted/reviewer_1', 'F01 a 3 stage inspection enters reviewer_1');
select extensions.is(((select event from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000001')), 'submitted', 'F02 the submit is in the history');
select extensions.is(((select jsonb_array_length(answers_snapshot) from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000001')), 5, 'F03 the history keeps the submitted answers');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000001',3,'approved',null,null);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000001')), 'in_review/reviewer_2', 'F04 approval moves to reviewer_2');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000001',4,'returned','needs a fix',array['q3']::text[]);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000001')), 'returned/reviewer_2', 'F05 a return keeps the returning stage');
select extensions.is(((select flagged_question_ids from hse.inspection_reviews where inspection_id='e4000000-0000-0000-0000-000000000001' and decision='returned')), array['q3'], 'F06 the flag list is stored on the return');
select extensions.is(((select reason from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000001' and event='returned')), 'needs a fix', 'F07 the return reason is in the history');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000104", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "expectedRevision": 5, "answers": [{"questionId": "q3", "value": 6}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000105", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "expectedRevision": 6}]$j$)::jsonb)->'results'->0->>'status')), 'applied', 'HY-a1 resubmit with only the flagged answer changed is applied');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000001')), 'submitted/reviewer_2', 'HY-a2 it resumes at the returning stage (reviewer_2)');
select extensions.is(((select changed_question_ids from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000001' and event='resubmitted')), array['q3'], 'HY-a3 the history stores the changed question');
select extensions.is(((select resumed and not no_change from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000001' and event='resubmitted')), true, 'HY-a4 resumed, not a no-change resubmission');
select extensions.is(((select count(*)::int from hse.inspection_reviews where inspection_id='e4000000-0000-0000-0000-000000000001' and decision='approved')), 1, 'HY-a5 the earlier approval is kept');
select extensions.is(((select previous_stage||'>'||next_stage from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000001' and event='resubmitted')), 'reviewer_2>reviewer_2', 'HY-a6 the history stores previous and next stage');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000001',7,'returned','second look',array['q7']::text[]);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000106", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "expectedRevision": 8, "answers": [{"questionId": "q7", "value": ["no"]}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000107", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "expectedRevision": 9}]$j$)::jsonb)->'results'->0->>'status')), 'applied', 'HY-h1 second resubmission is applied');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000001')), 'submitted/reviewer_2', 'HY-h2 only the flagged q7 changed against the latest version: resumes again');
select extensions.is(((select changed_question_ids from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000001' and event='resubmitted' order by revision desc limit 1)), array['q7'], 'HY-h3 changed list is computed against the latest version');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000108", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000002", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000109", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000002", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000110", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000002", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000002',3,'approved',null,null);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000002',4,'returned','please redo',array['q3']::text[]);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000111", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000002", "expectedRevision": 5, "answers": [{"questionId": "q3", "value": 7}, {"questionId": "q7", "value": ["yes"]}]}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000112", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000002", "expectedRevision": 6}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000002')), 'submitted/reviewer_1', 'HY-b flagged q3 plus unflagged q7 changed: restart at stage 1');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000113", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000003", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000114", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000003", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000115", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000003", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000003',3,'approved',null,null);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000003',4,'returned','look again',array['q3']::text[]);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000116", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000003", "expectedRevision": 5}]$j$)::jsonb)->'results'->0->>'reason')), 'reply_required_when_unchanged', 'HY-c1 nothing changed and no reply is refused');
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000117", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000003", "expectedRevision": 5, "reply": "123456789"}]$j$)::jsonb)->'results'->0->>'reason')), 'reply_required_when_unchanged', 'HY-c2 a 9 character reply is refused');
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000118", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000003", "expectedRevision": 5, "reply": "\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9"}]$j$)::jsonb)->'results'->0->>'reason')), 'reply_required_when_unchanged', 'HY-c3 9 code points (not bytes) are still refused');
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000119", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000003", "expectedRevision": 5, "reply": "\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9"}]$j$)::jsonb)->'results'->0->>'status')), 'applied', 'HY-c4 10 code points are accepted');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000003')), 'submitted/reviewer_2', 'HY-c5 nothing changed: resumes at the returning stage');
select extensions.is(((select no_change and reason='éééééééééé' from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000003' and event='resubmitted')), true, 'HY-c6 history flags resubmitted without change and stores the reply');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000120", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000004", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000121", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000004", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000122", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000004", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000004',3,'approved',null,null);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000004',4,'returned','no flags here',null);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000123", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000004", "expectedRevision": 5, "answers": [{"questionId": "q3", "value": 2}]}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000124", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000004", "expectedRevision": 6}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000004')), 'submitted/reviewer_1', 'HY-d no flags and an answer changed: restart at stage 1');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000125", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000005", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000126", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000005", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000127", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000005", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000005',3,'returned','back it goes',array['q3']::text[]);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000128", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000005", "expectedRevision": 4, "answers": [{"questionId": "q1", "value": "yes"}]}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000129", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000005", "expectedRevision": 5, "answers": [{"questionId": "q1", "value": "no"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000130", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000005", "expectedRevision": 6, "reply": "unchanged for sure"}]$j$)::jsonb)->'results'->0->>'status')), 'applied', 'HY-e1 change then change back is accepted');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select no_change from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000005' and event='resubmitted')), true, 'HY-e2 a change that was changed back is not a change');
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000005')), 'submitted/reviewer_1', 'HY-e3 returned at reviewer_1: resumes there');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000131", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000006", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000132", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000006", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000133", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000006", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000006',3,'returned','order only',array['q3']::text[]);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000134", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000006", "expectedRevision": 4, "answers": [{"questionId": "q7", "value": ["no", "yes"]}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000135", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000006", "expectedRevision": 5, "reply": "same content other order"}]$j$)::jsonb)->'results'->0->>'status')), 'applied', 'HY-f1 resubmit with the same choices in another order is accepted');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select no_change from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000006' and event='resubmitted')), true, 'HY-f2 the same content in a different order is not a change');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000136", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000007", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000137", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000007", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000138", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000007", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000007',3,'approved',null,null);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000007',4,'approved',null,null);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000007',5,'returned','final stage return',array['q3']::text[]);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000139", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000007", "expectedRevision": 6, "answers": [{"questionId": "q3", "value": 3}]}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000140", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000007", "expectedRevision": 7}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000007')), 'submitted/final_reviewer', 'HY-g1 returned at the final stage, flagged change: resumes at the final stage');
select extensions.is(((select count(*)::int from hse.inspection_reviews where inspection_id='e4000000-0000-0000-0000-000000000007' and decision='approved')), 2, 'HY-g2 the approvals of stages 1 and 2 are kept');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000141", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000008", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000142", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000008", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000143", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000008", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000008',3,'returned','claims ignored',array['q3']::text[]);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000144", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000008", "expectedRevision": 4, "answers": [{"questionId": "q1", "value": "yes"}]}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000145", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000008", "expectedRevision": 5, "changed": ["q3"], "flags": ["q1"], "changedQuestionIds": ["q3"]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000008')), 'submitted/reviewer_1', 'HY-i the server ignores the client claim: q1 changed but only q3 was flagged, so restart at stage 1');
select extensions.is(((select changed_question_ids from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000008' and event='resubmitted')), array['q1','q2'], 'HY-i2 the changed list comes from the stored answers (q1 changed, q2 dropped by the rule)');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000146", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000009", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000147", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000009", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000148", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000009", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000009',3,'returned','hide rule case',array['q3','q8']::text[]);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000149", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000009", "expectedRevision": 4, "answers": [{"questionId": "q3", "value": 9}]}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000150", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000009", "expectedRevision": 5}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000009')), 'submitted/reviewer_1', 'HY-k1 flagged q3 and the flagged q8 (hidden by the rule at q3 > 8): resumes at the returning stage');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000151", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000040", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000152", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000040", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000153", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000040", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000040',3,'approved',null,null);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000040',4,'approved',null,null);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000040',5,'returned','flag and hide',array['q3','q8']::text[]);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000154", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000040", "expectedRevision": 6, "answers": [{"questionId": "q3", "value": 9}, {"questionId": "q7", "value": ["yes"]}]}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000155", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000040", "expectedRevision": 7}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000040')), 'submitted/reviewer_1', 'RR-l flagged q3 (hides flagged q8) plus an unflagged q7 change: restarts at stage 1, not at the returning stage final_reviewer');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000156", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000041", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000157", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000041", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000158", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000041", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000041',3,'approved',null,null);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000041',4,'returned','no flags at all',null);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000159", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000041", "expectedRevision": 5, "reply": "ten chars!!"}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000041')), 'submitted/reviewer_2', 'RR-m no flags, nothing changed, reply of 10: resumes at the returning stage (decision 27729263)');
select extensions.is(((select no_change and reason='ten chars!!' from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000041' and event='resubmitted')), true, 'RR-m2 the history says resubmitted without change and stores the reply');
select extensions.is(((select string_agg(event, ',' order by revision) from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000040')), 'submitted,stage_approved,stage_approved,returned,resubmitted', 'HI-1 one history row per action (submit, 2 approvals, return, resubmit)');
select extensions.is(((select count(*)::int from (select revision, lag(revision) over (order by revision) p, created_at, lag(created_at) over (order by revision) pt from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000040') s where p is not null and (revision <= p or created_at < pt))), 0, 'HI-3 revisions only go up and times never go backwards');
select extensions.is(((select actor_user_id::text from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000040' and event='returned')), 'e0000000-0000-0000-0000-000000000002', 'HI-2 the actor of a return is the session user (reviewer)');
select extensions.is(((select actor_user_id::text from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000040' and event='submitted')), 'e0000000-0000-0000-0000-000000000005', 'HI-2b the actor of the submit is the inspector');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000006',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((select count(*)::int from api.v_inspection_history where "inspectionId"='e4000000-0000-0000-0000-000000000040')), 0, 'HI-4 a user of another company sees no history rows');
select extensions.throws_ok($$select api.inspection_resubmit('e4000000-0000-0000-0000-000000000040',99,'ten chars!!')$$, '22023', 'inspection_not_found', 'IS-3 an inspector of another company gets inspection_not_found');
select extensions.throws_ok($$select api.inspection_resubmit('e4999999-0000-0000-0000-000000000999',99,'ten chars!!')$$, '22023', 'inspection_not_found', 'IS-3b the same answer for an unknown id (no existence leak)');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.throws_ok($$update hse.inspection_history set reason='x' where inspection_id='e4000000-0000-0000-0000-000000000001'$$, '42501', 'audit events are append-only', 'HY-j1 history cannot be updated');
select extensions.throws_ok($$delete from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000001'$$, '42501', 'audit events are append-only', 'HY-j2 history cannot be deleted');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000160", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000010", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000161", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000010", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000162", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000010", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000010',3,'returned','direct resubmit',array['q3']::text[]);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.inspection_resubmit('e4000000-0000-0000-0000-000000000010',4,null)$$, '23514', 'reply_required_when_unchanged', 'RS1 api.inspection_resubmit needs a reply when nothing changed');
select extensions.throws_ok($$select api.inspection_resubmit('e4000000-0000-0000-0000-000000000010',9,'long enough reply')$$, 'P0409', 'inspection_revision_conflict', 'RS2 a stale revision is refused with a non retryable code');
select extensions.is(((api.inspection_resubmit('e4000000-0000-0000-0000-000000000010',4,'long enough reply'))->>'status'), 'submitted', 'RS3 a long enough reply resubmits');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.inspection_resubmit('e4000000-0000-0000-0000-000000000001',10,'long enough reply')$$, '23514', 'inspection_not_returned', 'RS4 resubmit of an inspection that is not returned is refused');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000163", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000011", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000164", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000011", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000165", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000011", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.inspection_review_decide('e4000000-0000-0000-0000-000000000011',3,'returned','four',null)$$, '23514', 'reason_too_short', 'RV1 a return reason of 4 characters is refused');
select extensions.throws_ok($$select api.inspection_review_decide('e4000000-0000-0000-0000-000000000011',3,'returned','long enough',array['nope']::text[])$$, '22023', 'flag_unknown_question', 'RV2 a flag on an unknown question is refused');
select extensions.throws_ok($$select api.inspection_review_decide('e4000000-0000-0000-0000-000000000011',3,'approved',null,array['q3']::text[])$$, '22023', 'flags_only_on_return', 'RV3 flags on an approval are refused');
select extensions.throws_ok($$select api.inspection_review_decide('e4000000-0000-0000-0000-000000000011',3,'maybe',null,null)$$, '22023', 'invalid_decision', 'RV4 an unknown decision is refused');
select extensions.throws_ok($$select api.inspection_review_decide('e4000000-0000-0000-0000-000000000011',99,'approved',null,null)$$, 'P0409', 'inspection_revision_conflict', 'RV5 a stale revision is refused with a non retryable code');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000004',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.inspection_review_decide('e4000000-0000-0000-0000-000000000011',3,'approved',null,null)$$, '22023', 'inspection_not_found', 'RV6 an employee without access cannot see the inspection to review it');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.inspection_review_decide('e4000000-0000-0000-0000-000000000011',3,'approved',null,null)$$, 'RV7 positive control: the same call by a reviewer works');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000166", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000012", "templateId": "$j$||(current_setting('t62.t1'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000167", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000012", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000168", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000012", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000012')), 'submitted/final_reviewer', 'CH1 a 1 stage chain enters the final reviewer');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000012',3,'approved',null,null);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000012')), 'approved/final_reviewer', 'CH2 one approval ends it');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000169", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000013", "templateId": "$j$||(current_setting('t62.t2'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000170", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000013", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000171", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000013", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000013',3,'approved',null,null);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000013')), 'in_review/final_reviewer', 'CH3 a 2 stage chain goes from reviewer_1 to the final reviewer');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000172", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000014", "templateId": "$j$||(current_setting('t62.t0'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000173", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000014", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000174", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000014", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000014')), 'approved/-', 'CH4 a 0 stage chain approves at submit');
select extensions.is(((select string_agg(event,',' order by event) from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000014')), 'approved,submitted', 'CH5 the history shows submitted and approved');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000175", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000015", "templateId": "$j$||(current_setting('t62.tl'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000176", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000015", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000177", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000015", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000015')), 'submitted/reviewer_1', 'CH6 a template without reviewStages keeps 3 stages');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000178", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000016", "templateId": "$j$||(current_setting('t62.t0'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000179", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000016", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
insert into hse.findings(id,tenant_id,site_id,inspection_id,title,created_by,priority,question_id) values ('e6000000-0000-0000-0000-000000000002','e1000000-0000-0000-0000-00000000000a','e3000000-0000-0000-0000-0000000000a1','e4000000-0000-0000-0000-000000000016','Crit','e0000000-0000-0000-0000-000000000005','critical','q3');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000180", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000016", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000016')), 'submitted/final_reviewer', 'CH7 a critical finding on a 0 stage template forces the final reviewer stage');
select extensions.is(((select forced_review from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000016' and event='submitted')), true, 'CH8 the history says the review was forced');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000181", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000017", "templateId": "$j$||(current_setting('t62.t0'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000182", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000017", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
insert into hse.findings(id,tenant_id,site_id,inspection_id,title,created_by,priority,question_id) values ('e6000000-0000-0000-0000-000000000003','e1000000-0000-0000-0000-00000000000a','e3000000-0000-0000-0000-0000000000a1','e4000000-0000-0000-0000-000000000017','Med','e0000000-0000-0000-0000-000000000005','medium','q3');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000183", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000017", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000017')), 'approved/-', 'CH9 negative control: a medium finding does not force a stage');
select extensions.throws_ok($$update hse.inspections set title='x' where id='e4000000-0000-0000-0000-000000000012'$$, '23514', 'approved inspection is immutable', 'IM1 an approved inspection cannot be updated, even by the database owner');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$update hse.inspections set title='x' where id='e4000000-0000-0000-0000-000000000014'$$, '23514', 'approved inspection is immutable', 'IM2 nor by a company superadmin');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,status,current_stage,answers,submitted_at) select 'e4000000-0000-0000-0000-000000000018','e1000000-0000-0000-0000-00000000000a','e3000000-0000-0000-0000-0000000000a1',v.template_id,v.id,'D',private.current_membership_id('e1000000-0000-0000-0000-00000000000a'),'submitted','reviewer_1','[]',now() from hse.form_versions v where v.template_id=current_setting('t62.t1')::uuid;
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000018')), 'submitted/final_reviewer', 'IN1 a direct insert as submitted enters a 1 stage chain correctly');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
insert into hse.inspections(id,tenant_id,site_id,template_id,form_version_id,title,inspector_membership_id,status,current_stage,answers,submitted_at) select 'e4000000-0000-0000-0000-000000000019','e1000000-0000-0000-0000-00000000000a','e3000000-0000-0000-0000-0000000000a1',v.template_id,v.id,'D',private.current_membership_id('e1000000-0000-0000-0000-00000000000a'),'submitted','reviewer_1','[]',now() from hse.form_versions v where v.template_id=current_setting('t62.t0')::uuid;
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000019')), 'approved/-', 'IN2 a direct insert as submitted enters a 0 stage chain correctly');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select count(*)::int from api.v_inspection_history where "inspectionId"='e4000000-0000-0000-0000-000000000001')), (select count(*)::int from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000001'), 'VW the history view shows the same rows (as the database owner, security invoker)');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is((has_table_privilege('authenticated','hse.inspections','update')), true, 'DT0 authenticated can update hse.inspections directly, so the guard must carry the submit checks');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000184", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000021", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000185", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000021", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000186", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000021", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000021',3,'returned','direct path',array['q3']::text[]);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$update hse.inspections set status='submitted', revision=5 where id='e4000000-0000-0000-0000-000000000021'$$, '23514', 'reply_required_when_unchanged', 'DT1 a direct update that resubmits unchanged answers without a reply is refused');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$update hse.inspections set status='submitted', revision=5 where id='e4000000-0000-0000-0000-000000000021'$$, '42501', 'inspection fields or transition are restricted', 'DT2 a company superadmin cannot submit for the assigned inspector (direct update)');
select extensions.throws_ok($$select api.inspection_resubmit('e4000000-0000-0000-0000-000000000021',4,'long enough reply here')$$, '42501', 'inspection_not_permitted', 'DT3 api.inspection_resubmit is for the assigned inspector only (manager refused)');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.inspection_resubmit('e4000000-0000-0000-0000-000000000021',4,'long enough reply here')$$, 'DT4 positive control: the assigned inspector can resubmit');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000187", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000022", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000188", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000022", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "yes"}, {"questionId": "q2", "value": "x"}, {"questionId": "q3", "value": 5}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
insert into hse.findings(id,tenant_id,site_id,inspection_id,title,created_by,priority,question_id) values ('e6000000-0000-0000-0000-000000000101','e1000000-0000-0000-0000-00000000000a','e3000000-0000-0000-0000-0000000000a1','e4000000-0000-0000-0000-000000000022','F','e0000000-0000-0000-0000-000000000005','medium','q2');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$update hse.inspections set status='submitted', revision=3 where id='e4000000-0000-0000-0000-000000000022'$$, '22023', 'validation_failed', 'DT5 a direct submit with a finding on a hidden question is refused');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000189", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000023", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000190", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000023", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "yes"}, {"questionId": "q2", "value": "x"}, {"questionId": "q3", "value": 5}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
update hse.inspections set status='submitted', revision=3 where id='e4000000-0000-0000-0000-000000000023';
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select count(*)::int from hse.inspections i, jsonb_array_elements(i.answers) x where i.id='e4000000-0000-0000-0000-000000000023' and x->>'questionId'='q2')), 0, 'DT6 a direct submit drops the hidden answer (q2) as the RPC does');
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000023')), 'submitted/reviewer_1', 'DT7 the direct submit enters reviewer_1');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000191", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000024", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000192", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000024", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$update hse.inspections set status='submitted', revision=3 where id='e4000000-0000-0000-0000-000000000024'$$, '22023', 'validation_failed', 'DT8 a direct submit with a missing required answer is refused');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000193", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000025", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000194", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000025", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
insert into hse.findings(id,tenant_id,site_id,inspection_id,title,created_by,priority,question_id) values ('e6000000-0000-0000-0000-000000000102','e1000000-0000-0000-0000-00000000000a','e3000000-0000-0000-0000-0000000000a1','e4000000-0000-0000-0000-000000000025','F','e0000000-0000-0000-0000-000000000005','critical','q3');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000195", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000025", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000025')), 'submitted/reviewer_1', 'CR1 critical finding on a 3 stage chain: normal entry at reviewer_1 (stages are not skipped)');
select extensions.is(((select forced_review from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000025' and event='submitted')), false, 'CR2 not marked as forced when the chain has stages');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000196", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000026", "templateId": "$j$||(current_setting('t62.t1'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000197", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000026", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
insert into hse.findings(id,tenant_id,site_id,inspection_id,title,created_by,priority,question_id) values ('e6000000-0000-0000-0000-000000000103','e1000000-0000-0000-0000-00000000000a','e3000000-0000-0000-0000-0000000000a1','e4000000-0000-0000-0000-000000000026','F','e0000000-0000-0000-0000-000000000005','critical','q3');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000198", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000026", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000026')), 'submitted/final_reviewer', 'CR3 critical finding on a 1 stage chain enters the final reviewer');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000199", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000027", "templateId": "$j$||(current_setting('t62.t2'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000200", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000027", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
insert into hse.findings(id,tenant_id,site_id,inspection_id,title,created_by,priority,question_id) values ('e6000000-0000-0000-0000-000000000104','e1000000-0000-0000-0000-00000000000a','e3000000-0000-0000-0000-0000000000a1','e4000000-0000-0000-0000-000000000027','F','e0000000-0000-0000-0000-000000000005','critical','q3');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000201", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000027", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000027',3,'approved',null,null);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000027')), 'in_review/final_reviewer', 'CR4 critical finding on a 2 stage chain still needs both stages');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000202", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000028", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000203", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000028", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000204", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000028", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
insert into hse.findings(id,tenant_id,site_id,inspection_id,title,created_by,priority,question_id) values ('e6000000-0000-0000-0000-000000000105','e1000000-0000-0000-0000-00000000000a','e3000000-0000-0000-0000-0000000000a1','e4000000-0000-0000-0000-000000000028','F','e0000000-0000-0000-0000-000000000005','critical','q3');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000028',3,'approved',null,null);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000028')), 'in_review/reviewer_2', 'CR5 a critical finding added after submit does not shorten the chain');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000205", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000029", "templateId": "$j$||(current_setting('t62.t0'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000206", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000029", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
insert into hse.findings(id,tenant_id,site_id,inspection_id,title,created_by,priority,question_id) values ('e6000000-0000-0000-0000-000000000106','e1000000-0000-0000-0000-00000000000a','e3000000-0000-0000-0000-0000000000a1','e4000000-0000-0000-0000-000000000029','F','e0000000-0000-0000-0000-000000000005','critical','q3');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000207", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000029", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_review_decide('e4000000-0000-0000-0000-000000000029',3,'returned','forced return',array['q3']::text[]);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000208", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000029", "expectedRevision": 4, "answers": [{"questionId": "q3", "value": 2}]}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000209", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000029", "expectedRevision": 5}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000029')), 'submitted/final_reviewer', 'CR6 a forced review that was returned and resubmitted resumes at the final reviewer');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000210", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000030", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000211", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000030", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$update hse.inspections set status='approved', current_stage='final_reviewer', revision=revision+1 where id='e4000000-0000-0000-0000-000000000030'$$, '42501', null, 'MG1 a manager cannot jump a draft to approved by direct update');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000212", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000030", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$update hse.inspections set status='approved', revision=revision+1 where id='e4000000-0000-0000-0000-000000000030'$$, '42501', null, 'MG2 a manager cannot jump a submitted inspection to approved by direct update (a review decision is required)');
select extensions.throws_ok($$update hse.inspections set answers='[]'::jsonb where id='e4000000-0000-0000-0000-000000000030'$$, '42501', null, 'MG3 a manager cannot edit the answers of a submitted inspection');
select extensions.throws_ok($$update hse.inspections set current_stage='final_reviewer' where id='e4000000-0000-0000-0000-000000000030'$$, '42501', null, 'MG4 a manager cannot move the stage directly (a review decision is required)');
select extensions.throws_ok($$update hse.inspections set inspector_membership_id=private.current_membership_id('e1000000-0000-0000-0000-00000000000a') where id='e4000000-0000-0000-0000-000000000030'$$, '42501', null, 'MG5 a manager cannot change the inspector directly');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$update hse.inspections set inspector_membership_id=private.current_membership_id('e1000000-0000-0000-0000-00000000000a') where id='e4000000-0000-0000-0000-000000000030'$$, '42501', null, 'MG6 the inspector cannot change the assignment either');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000030')), 'submitted/reviewer_1', 'MG7 the inspection is unchanged after the refused updates');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.inspection_review_decide('e4000000-0000-0000-0000-000000000030',3,'approved',null,null)$$, 'MG8 a manager with the review key still decides through api.inspection_review_decide');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000213", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000031", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000214", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000031", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.is(((api.inspection_reassign('e4000000-0000-0000-0000-000000000031',2,(select id from iam.memberships where user_id='e0000000-0000-0000-0000-000000000008' and tenant_id='e1000000-0000-0000-0000-00000000000a')))->>'inspectorMembershipId' = (select id::text from iam.memberships where user_id='e0000000-0000-0000-0000-000000000008' and tenant_id='e1000000-0000-0000-0000-00000000000a')), true, 'RA1 a manager reassigns the inspector through api.inspection_reassign');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select count(*)::int from audit.events where action_key='hse.inspection.reassign' and record_id='e4000000-0000-0000-0000-000000000031')), 1, 'RA2 the reassign is audited');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.inspection_reassign('e4000000-0000-0000-0000-000000000031',3,(select id from iam.memberships where user_id='e0000000-0000-0000-0000-000000000008' and tenant_id='e1000000-0000-0000-0000-00000000000a'))$$, '23514', 'inspector_unchanged', 'RA3 reassigning to the same inspector is refused');
select extensions.throws_ok($$select api.inspection_reassign('e4000000-0000-0000-0000-000000000031',99,(select id from iam.memberships where user_id='e0000000-0000-0000-0000-000000000005' and tenant_id='e1000000-0000-0000-0000-00000000000a'))$$, 'P0409', 'inspection_revision_conflict', 'RA4 stale revision is P0409');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000004',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.inspection_reassign('e4000000-0000-0000-0000-000000000031',3,(select id from iam.memberships where user_id='e0000000-0000-0000-0000-000000000005' and tenant_id='e1000000-0000-0000-0000-00000000000a'))$$, '22023', 'inspection_not_found', 'RA5 a non manager cannot reassign');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.inspection_reassign('e4000000-0000-0000-0000-000000000012',4,(select id from iam.memberships where user_id='e0000000-0000-0000-0000-000000000005' and tenant_id='e1000000-0000-0000-0000-00000000000a'))$$, '23514', 'approved inspection is immutable', 'RA6 an approved inspection cannot be reassigned');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000215", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000032", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000216", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000032", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000217", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000032", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$update hse.inspections set status='in_review', current_stage='reviewer_2', revision=revision+1 where id='e4000000-0000-0000-0000-000000000032'$$, '42501', null, 'AV1 a plain UPDATE that is a legal stage advance is refused without a review decision');
select extensions.throws_ok($$update hse.inspections set status='returned', revision=revision+1 where id='e4000000-0000-0000-0000-000000000032'$$, '42501', null, 'AV2 a plain UPDATE that returns the inspection is refused without a review decision');
select extensions.lives_ok($$select api.inspection_review_decide('e4000000-0000-0000-0000-000000000032',3,'approved',null,null)$$, 'AV3 positive control: the decision RPC advances the stage');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000032')), 'in_review/reviewer_2', 'AV4 the stage advanced once, through the decision');
select extensions.is(((select count(*)::int from private.inspection_review_ok)), 0, 'AV5 the registry is empty after the decision');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select count(*)::int from hse.inspection_history where inspection_id='e4000000-0000-0000-0000-000000000031' and event='reassigned' and to_membership_id is not null and from_membership_id is not null)), 1, 'RA7 the reassign is in the history (from and to)');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000218", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000033", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000219", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000033", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000220", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000033", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.inspection_reassign('e4000000-0000-0000-0000-000000000033',3,(select id from iam.memberships where user_id='e0000000-0000-0000-0000-000000000008' and tenant_id='e1000000-0000-0000-0000-00000000000a'))$$, '23514', 'inspection_not_reassignable', 'RA8 a submitted inspection cannot be reassigned (draft and returned only)');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000221", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000034", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000222", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000034", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.inspection_reassign('e4000000-0000-0000-0000-000000000034',2,(select id from iam.memberships where user_id='e0000000-0000-0000-0000-000000000008' and tenant_id='e1000000-0000-0000-0000-00000000000a'))$$, '42501', 'cannot_reassign_own_inspection', 'RA9 a manager who is the current inspector cannot reassign their own inspection');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000223", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000035", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000224", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000035", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.inspection_reassign('e4000000-0000-0000-0000-000000000035',2,(select id from iam.memberships where user_id='e0000000-0000-0000-0000-000000000004' and tenant_id='e1000000-0000-0000-0000-00000000000a'))$$, '22023', 'inspector_no_site_access', 'RA10 the new inspector needs the create key at the site (employee without it refused)');
select extensions.lives_ok($$select api.inspection_reassign('e4000000-0000-0000-0000-000000000035',2,(select id from iam.memberships where user_id='e0000000-0000-0000-0000-000000000003' and tenant_id='e1000000-0000-0000-0000-00000000000a'))$$, 'RA11 positive control: a member with site access can be the new inspector');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000225", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000036", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000226", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000036", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000227", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000036", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$select api.inspection_review_decide('e4000000-0000-0000-0000-000000000036',3,'approved',null,null)$$, '42501', 'self_review_not_allowed', 'D10-1 the inspector cannot approve their own inspection through the review RPC');
select extensions.throws_ok($$select api.inspection_review_decide('e4000000-0000-0000-0000-000000000036',3,'returned','not mine ok',null)$$, '42501', 'self_review_not_allowed', 'D10-2 nor return it');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.lives_ok($$select api.inspection_review_decide('e4000000-0000-0000-0000-000000000036',3,'approved',null,null)$$, 'D10-3 positive control: another reviewer can decide');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$update hse.inspections set status='in_review', current_stage='final_reviewer', revision=revision+1 where id='e4000000-0000-0000-0000-000000000036'$$, '42501', null, 'D10-4 the inspector (also a manager) cannot move the stage of their own inspection by a plain update');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000036')), 'in_review/reviewer_2', 'D10-5 the stage is unchanged');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select count(*)::int from api.v_inspection_history where "toMembershipId" is not null and event='reassigned')), (select count(*)::int from hse.inspection_history where to_membership_id is not null and event='reassigned'), 'VW2 the history view exposes from and to membership for a reassign');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000228", "op": "start", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000037", "templateId": "$j$||(current_setting('t62.t3'))||$j$", "siteId": "e3000000-0000-0000-0000-0000000000a1", "title": "J"}]$j$)::jsonb);
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000229", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000037", "expectedRevision": 1, "answers": [{"questionId": "q1", "value": "no"}, {"questionId": "q2", "value": "a"}, {"questionId": "q3", "value": 5}, {"questionId": "q7", "value": ["yes", "no"]}, {"questionId": "q8", "value": "x"}]}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync(($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000230", "op": "submit", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000037", "expectedRevision": 2}]$j$)::jsonb);
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$insert into hse.inspection_reviews(tenant_id, inspection_id, stage, decision, actor_membership_id, actor_user_id, reason, revision, flagged_question_ids) values ('e1000000-0000-0000-0000-00000000000a','e4000000-0000-0000-0000-000000000037','reviewer_1','approved',private.current_membership_id('e1000000-0000-0000-0000-00000000000a'),auth.uid(),null,3,'{}')$$, '42501', 'self_review_not_allowed', 'DI1 a plain INSERT of own approval is refused (inspector, direct)');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$insert into hse.inspection_reviews(tenant_id, inspection_id, stage, decision, actor_membership_id, actor_user_id, reason, revision, flagged_question_ids) values ('e1000000-0000-0000-0000-00000000000a','e4000000-0000-0000-0000-000000000037','reviewer_1','returned',private.current_membership_id('e1000000-0000-0000-0000-00000000000a'),auth.uid(),null,3,'{}')$$, '23514', 'reason_too_short', 'DI2 a plain INSERT of a return with no reason is refused');
select extensions.throws_ok($$insert into hse.inspection_reviews(tenant_id, inspection_id, stage, decision, actor_membership_id, actor_user_id, reason, revision, flagged_question_ids) values ('e1000000-0000-0000-0000-00000000000a','e4000000-0000-0000-0000-000000000037','reviewer_1','returned',private.current_membership_id('e1000000-0000-0000-0000-00000000000a'),auth.uid(),'abcd',3,'{}')$$, '23514', 'reason_too_short', 'DI3 a plain INSERT of a return with a 4 character reason is refused');
select extensions.throws_ok($$insert into hse.inspection_reviews(tenant_id, inspection_id, stage, decision, actor_membership_id, actor_user_id, reason, revision, flagged_question_ids) values ('e1000000-0000-0000-0000-00000000000a','e4000000-0000-0000-0000-000000000037','reviewer_1','returned',private.current_membership_id('e1000000-0000-0000-0000-00000000000a'),auth.uid(),'good reason',3,'{nope}')$$, '22023', 'flag_unknown_question', 'DI4 a plain INSERT with an unknown flag is refused');
select extensions.throws_ok($$insert into hse.inspection_reviews(tenant_id, inspection_id, stage, decision, actor_membership_id, actor_user_id, reason, revision, flagged_question_ids) values ('e1000000-0000-0000-0000-00000000000a','e4000000-0000-0000-0000-000000000037','reviewer_1','approved',private.current_membership_id('e1000000-0000-0000-0000-00000000000a'),auth.uid(),null,3,'{q3}')$$, '22023', 'flags_only_on_return', 'DI5 a plain INSERT of an approval with flags is refused');
select extensions.throws_ok($$insert into hse.inspection_reviews(tenant_id, inspection_id, stage, decision, actor_membership_id, actor_user_id, reason, revision, flagged_question_ids) values ('e1000000-0000-0000-0000-00000000000a','e4000000-0000-0000-0000-000000000037','reviewer_2','approved',private.current_membership_id('e1000000-0000-0000-0000-00000000000a'),auth.uid(),null,3,'{}')$$, '42501', 'new row violates row-level security policy for table "inspection_reviews"', 'DI6 a plain INSERT for a stage that is not the current stage is refused (policy)');
select extensions.lives_ok($$insert into hse.inspection_reviews(tenant_id, inspection_id, stage, decision, actor_membership_id, actor_user_id, reason, revision, flagged_question_ids) values ('e1000000-0000-0000-0000-00000000000a','e4000000-0000-0000-0000-000000000037','reviewer_1','returned',private.current_membership_id('e1000000-0000-0000-0000-00000000000a'),auth.uid(),'good reason',3,'{q3}')$$, 'DI7 positive control: a valid plain INSERT of a return works');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000006',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$insert into hse.inspection_reviews(tenant_id, inspection_id, stage, decision, actor_membership_id, actor_user_id, reason, revision, flagged_question_ids) values ('e1000000-0000-0000-0000-00000000000a','e4000000-0000-0000-0000-000000000037','reviewer_1','returned',null,auth.uid(),'good reason',1,'{nope}')$$, '42501', 'new row violates row-level security policy for table "inspection_reviews"', 'DI9 a user with no membership in the tenant gets the policy error, not a rule error (no probing of ids)');
reset role; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000002',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select extensions.throws_ok($$insert into hse.inspection_reviews(tenant_id, inspection_id, stage, decision, actor_membership_id, actor_user_id, reason, revision, flagged_question_ids) values ('e1000000-0000-0000-0000-00000000000a','e4999999-0000-0000-0000-000000000999','reviewer_1','returned',private.current_membership_id('e1000000-0000-0000-0000-00000000000a'),auth.uid(),'good reason',1,'{nope}')$$, '42501', 'new row violates row-level security policy for table "inspection_reviews"', 'DI10 an unknown inspection id gives the same policy error as an id in another tenant');
reset role; select set_config('request.jwt.claim.sub','',true); select set_config('request.jwt.claims','',true);
select extensions.is(((select status||'/'||coalesce(current_stage,'-') from hse.inspections where id='e4000000-0000-0000-0000-000000000037')), 'returned/reviewer_1', 'DI8 the valid direct insert moved the inspection through the same trigger chain');
-- BEGIN EMBEDDED 062 ROLLBACK
-- Rollback of 062. Drops the inspection history and the review flags (their data is lost) and restores the 061 functions.
drop trigger if exists a_inspection_review_rules on hse.inspection_reviews;
drop function if exists private.guard_inspection_review_rules();
drop function if exists api.inspection_reassign(uuid, integer, uuid);
drop view if exists api.v_inspection_history;
drop function if exists api.inspection_review_decide(uuid, integer, text, text, text[]);
drop function if exists api.inspection_resubmit(uuid, integer, text);
drop trigger if exists z_inspection_history on hse.inspections;
drop function if exists private.inspection_history_write();
CREATE OR REPLACE FUNCTION private.guard_inspection_update()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_is_inspector boolean; v_is_reviewer boolean; v_is_manager boolean;
begin
 v_is_manager:=exists(select 1 from iam.memberships m where m.tenant_id=old.tenant_id
   and m.user_id=auth.uid() and m.member_role='company_superadmin' and m.status='active')
   and private.can_access_hse(old.tenant_id,'hse.inspections.create',old.site_id,true);
 if v_is_manager then return new; end if;
 v_is_inspector:=old.inspector_membership_id=private.current_membership_id(old.tenant_id)
   and private.can_access_hse(old.tenant_id,'hse.inspections.create',old.site_id,true);
 v_is_reviewer:=old.current_stage is not null
   and (private.can_access_hse(old.tenant_id,'hse.inspections.review',old.site_id,true,'review',old.id)
     or private.can_access_hse(old.tenant_id,'hse.inspections.review.'||old.current_stage,old.site_id,true,'review',old.id));
 if v_is_inspector then
  if (to_jsonb(new)-array['answers','title','status','revision','updated_at']) is distinct from (to_jsonb(old)-array['answers','title','status','revision','updated_at'])
   or not ((old.status in ('draft','returned') and new.status='submitted') or new.status=old.status)
   or (old.status not in ('draft','returned') and (new.answers is distinct from old.answers or new.title is distinct from old.title))
   or (new.current_stage is distinct from old.current_stage and not(old.status in ('draft','returned') and new.status='submitted' and new.current_stage='reviewer_1'))
   or new.revision<>old.revision+1 then raise exception 'inspection fields or transition are restricted' using errcode='42501'; end if;
  if old.status in ('draft','returned') and new.status='submitted' then new.current_stage:='reviewer_1'; new.submitted_at:=now(); end if;
 elsif v_is_reviewer then
  if (to_jsonb(new)-array['status','current_stage','revision','updated_at']) is distinct from (to_jsonb(old)-array['status','current_stage','revision','updated_at']) then
    raise exception 'reviewers can only change workflow state' using errcode='42501'; end if;
  if new.revision<>old.revision+1 or not (
   (old.status='submitted' and old.current_stage='reviewer_1' and new.status='in_review' and new.current_stage='reviewer_2')
   or (old.status in ('submitted','in_review') and new.status='returned' and new.current_stage=old.current_stage)
   or (old.status='in_review' and ((old.current_stage='reviewer_2' and new.status='in_review' and new.current_stage='final_reviewer')
      or (old.current_stage='final_reviewer' and new.status='approved' and new.current_stage=old.current_stage)))) then
   raise exception 'invalid inspection workflow transition' using errcode='23514'; end if;
 else raise exception 'insufficient_privilege' using errcode='42501'; end if;
 return new;
end $function$
;
CREATE OR REPLACE FUNCTION private.apply_inspection_review()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare v_rows integer;
begin
  update hse.inspections set
    status=case when new.decision='returned' then 'returned'
      when new.stage='final_reviewer' then 'approved' else 'in_review' end,
    current_stage=case when new.decision='returned' or new.stage='final_reviewer' then new.stage
      when new.stage='reviewer_1' then 'reviewer_2' else 'final_reviewer' end,
    revision=revision+1, updated_at=now()
  where tenant_id=new.tenant_id and id=new.inspection_id
    and current_stage=new.stage and status in ('submitted','in_review') and revision=new.revision;
  get diagnostics v_rows = row_count;
  if v_rows<>1 then raise exception 'inspection review is stale' using errcode='40001'; end if;
  return new;
end $function$
;
CREATE OR REPLACE FUNCTION private.guard_inspection_insert()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
begin
 if new.status='draft' and (new.current_stage is not null or new.submitted_at is not null) then
   raise exception 'draft inspection has invalid workflow fields' using errcode='23514';
 elsif new.status='submitted' and (new.current_stage is distinct from 'reviewer_1' or new.submitted_at is null) then
   raise exception 'submitted inspection must enter reviewer_1' using errcode='23514';
 elsif new.status not in ('draft','submitted') then
   raise exception 'inspection must start as draft or submitted' using errcode='23514';
 end if;
 if new.revision<>1 then raise exception 'new inspection revision must be 1' using errcode='23514'; end if;
 if not private.can_access_hse(new.tenant_id,'hse.inspections.create',new.site_id,true)
   or (new.inspector_membership_id is distinct from private.current_membership_id(new.tenant_id)
       and not private.can_manage_tenant(new.tenant_id)) then
   raise exception 'inspection_create_not_allowed' using errcode='42501';
 end if;
 return new;
end $function$
;
CREATE OR REPLACE FUNCTION private.sync_apply_op(p_op jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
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
end $function$
;
drop function if exists private.inspection_submit_apply(uuid, uuid, text, text[]);
drop function if exists private.inspection_plan_for(uuid, uuid);
drop function if exists private.inspection_plan(hse.inspections, jsonb);
drop function if exists private.inspection_norm(jsonb);
drop table if exists hse.inspection_history;
alter table hse.inspection_reviews drop column if exists flagged_question_ids;
drop function if exists private.validate_form_definition(jsonb, text[], jsonb);
alter function private.validate_form_definition_base(jsonb, text[], jsonb) rename to validate_form_definition;
drop function if exists private.inspection_chain(jsonb);
drop table if exists private.inspection_reassign_ok;
drop table if exists private.inspection_review_ok;
-- END EMBEDDED 062 ROLLBACK
select extensions.is((to_regclass('hse.inspection_history') is null), true, 'R01 rollback drops the history');
select extensions.is((to_regprocedure('api.inspection_resubmit(uuid,integer,text)') is null), true, 'R02 rollback drops the resubmit function');
select extensions.is(((select count(*)::int from hse.inspections)>=19), true, 'R03 rollback keeps the inspections');
select extensions.is((to_regprocedure('private.inspection_chain(jsonb)') is null), true, 'R04 rollback drops the chain helper and restores the validator');
select * from extensions.finish();
rollback;
